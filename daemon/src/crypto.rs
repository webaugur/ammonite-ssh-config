//! Primitives for pairing and the authenticated channel.
use crate::Result;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub type Key = Zeroizing<[u8; 32]>;

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("no system randomness");
    b
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Malformed data.".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

pub fn unhex32(s: &str) -> Result<[u8; 32]> {
    unhex(s)?
        .try_into()
        .map_err(|_| "Malformed key.".to_string())
}

/// SHA-256 over length-prefixed parts.
pub fn hash(label: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in std::iter::once(&label.as_bytes()).chain(parts) {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

pub fn derive(ikm: &[u8], salt: &[u8], info: &str) -> Key {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(format!("ammonite-link v1 {info}").as_bytes(), &mut out[..])
        .expect("valid length");
    out
}

pub fn mac(key: &[u8], label: &str) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
    m.update(label.as_bytes());
    m.finalize().into_bytes().into()
}

pub fn mac_ok(key: &[u8], label: &str, tag: &[u8]) -> bool {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
    m.update(label.as_bytes());
    m.verify_slice(tag).is_ok()
}

/// Uniform six-digit number.
pub fn six_digits(mut next: impl FnMut() -> u32) -> String {
    loop {
        let n = next();
        if n < 4_294_000_000 {
            return format!("{:06}", n % 1_000_000);
        }
    }
}

pub fn sas(secret: &[u8], transcript: &[u8]) -> String {
    let mut i = 0u32;
    six_digits(|| {
        i += 1;
        let k = derive(secret, transcript, &format!("sas {i}"));
        u32::from_be_bytes([k[0], k[1], k[2], k[3]])
    })
}

pub fn new_pin() -> String {
    six_digits(|| u32::from_be_bytes(random::<4>()))
}

pub struct Dh(StaticSecret);

impl Dh {
    pub fn generate() -> Self {
        Self(StaticSecret::from(random::<32>()))
    }
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(StaticSecret::from(b))
    }
    pub fn secret(&self) -> Key {
        Zeroizing::new(self.0.to_bytes())
    }
    pub fn public(&self) -> [u8; 32] {
        PublicKey::from(&self.0).to_bytes()
    }
    pub fn agree(&self, other: &[u8; 32]) -> Result<Key> {
        let s = self.0.diffie_hellman(&PublicKey::from(*other));
        if !s.was_contributory() {
            return Err("Invalid key from peer.".into());
        }
        Ok(Zeroizing::new(s.to_bytes()))
    }
}

pub fn fingerprint(public: &[u8; 32]) -> String {
    hex(&hash("ammonite-link identity", &[public]))
}

/// The peer id is bound to the identity key.
pub fn id_of(public: &[u8; 32]) -> String {
    fingerprint(public)[..32].to_string()
}

/// One direction of an AEAD stream with counter nonces.
pub struct Half {
    cipher: Aes256Gcm,
    n: u64,
}

impl Half {
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: Aes256Gcm::new(key.into()),
            n: 0,
        }
    }
    fn nonce(&mut self) -> [u8; 12] {
        let mut b = [0u8; 12];
        b[4..].copy_from_slice(&self.n.to_be_bytes());
        self.n += 1;
        b
    }
    pub fn seal(&mut self, data: &[u8]) -> Vec<u8> {
        let n = self.nonce();
        self.cipher
            .encrypt(Nonce::from_slice(&n), data)
            .expect("encrypt")
    }
    pub fn open(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let n = self.nonce();
        self.cipher
            .decrypt(Nonce::from_slice(&n), data)
            .map_err(|_| "Authentication failed.".to_string())
    }
}

pub struct Cipher {
    pub tx: Half,
    pub rx: Half,
}

impl Cipher {
    pub fn new(secret: &[u8], transcript: &[u8], initiator: bool) -> Self {
        let a = Half::new(&derive(secret, transcript, "a->b"));
        let b = Half::new(&derive(secret, transcript, "b->a"));
        if initiator {
            Self { tx: a, rx: b }
        } else {
            Self { tx: b, rx: a }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_rejects_tamper_and_replay() {
        let mut a = Cipher::new(b"k", b"t", true);
        let mut b = Cipher::new(b"k", b"t", false);
        let m = a.tx.seal(b"hi");
        assert_eq!(b.rx.open(&m).unwrap(), b"hi");
        assert!(b.rx.open(&m).is_err());
        let mut c = Cipher::new(b"other", b"t", false);
        assert!(c.rx.open(&m).is_err());
    }

    #[test]
    fn codes_and_keys() {
        assert_eq!(sas(b"k", b"t").len(), 6);
        assert_eq!(sas(b"k", b"t"), sas(b"k", b"t"));
        assert_ne!(sas(b"k", b"t"), sas(b"k", b"u"));
        assert!(Dh::generate().agree(&[0; 32]).is_err());
        assert_eq!(unhex(&hex(&[1, 255])).unwrap(), vec![1, 255]);
        assert!(unhex("+f").is_err());
    }
}
