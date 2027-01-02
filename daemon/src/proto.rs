//! Pairing handshake and the authenticated channel between paired daemons.
use crate::crypto::{self, hex, unhex32, Cipher, Dh, Key};
use crate::discovery::{clean, VERSION};
use crate::wire::{decode, Wire};
use crate::Result;
use ammonite_ssh_config::link::CAPS;
use serde::{Deserialize, Serialize};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use std::time::Instant;
use zeroize::Zeroizing;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Hello {
    pub v: u32,
    pub key: String,
    pub eph: String,
    pub name: String,
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "lowercase")]
pub enum First {
    Pair {
        hello: Hello,
        commit: String,
        caps: Vec<String>,
    },
    Open {
        v: u32,
        from: String,
        to: String,
        eph: String,
        nonce: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "lowercase")]
pub enum Msg {
    Reply { hello: Hello, nonce: String },
    Reveal { nonce: String },
    Method { pin: bool, secs: u32 },
    Pake { data: String },
    Confirm { tag: String },
    Refused { why: String },
    Accepted { data: String },
    Opened { eph: String, nonce: String },
}

/// Exchanged inside the channel after acceptance.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Material {
    pub user: String,
    pub ssh_key: String,
    pub host_key: Option<String>,
    pub lan_mouse: Option<String>,
    pub rdp: Option<String>,
    pub user_ca_pub: Option<String>,
    pub host_ca_pub: Option<String>,
    pub user_ssh_key: Option<String>,
    pub addresses: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_error: Option<String>,
    pub rollback: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_principals: Vec<String>,
}

/// Certificates exchanged over the authenticated channel after pairing acceptance.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CertExchange {
    pub bootstrap_cert: Option<String>,
    pub cert: Option<String>,
    pub serial: u64,
    pub valid_until: u64,
}

pub fn hello(id: &Dh, eph: &Dh, name: &str, host: &str, port: u16) -> Hello {
    Hello {
        v: VERSION,
        key: hex(&id.public()),
        eph: hex(&eph.public()),
        name: name.into(),
        host: host.into(),
        port,
    }
}

pub fn check_caps(caps: &[String]) -> Result<()> {
    if caps.is_empty() || caps.len() > CAPS.len() {
        return Err("Choose what to share.".into());
    }
    for (i, c) in caps.iter().enumerate() {
        if !CAPS.contains(&c.as_str()) || caps[..i].contains(c) {
            return Err("That cannot be requested when pairing.".into());
        }
    }
    Ok(())
}

pub fn refused(why: &str) -> String {
    match why {
        "declined" => "The request was declined.".into(),
        "timeout" => "Nobody accepted in time.".into(),
        "busy" => "The other computer is busy with another request.".into(),
        "pin" => "The PIN did not match.".into(),
        "paired" => "These computers are already paired.".into(),
        _ => "The other computer is not accepting pairing requests now.".into(),
    }
}

pub fn expect(w: &mut Wire, until: Instant) -> Result<(Msg, Vec<u8>)> {
    match w.recv::<Msg>(until)? {
        (Msg::Refused { why }, _) => Err(refused(&why)),
        m => Ok(m),
    }
}

pub fn refuse(w: &mut Wire, why: &str) {
    let _ = w.send(&Msg::Refused { why: why.into() });
}

pub struct Agreed {
    pub peer: Hello,
    pub peer_key: [u8; 32],
    pub caps: Vec<String>,
    pub transcript: [u8; 32],
    pub secret: Key,
    pub code: String,
}

fn commit(nonce: &[u8]) -> String {
    hex(&crypto::hash("commit", &[nonce]))
}

fn agree(
    id: &Dh,
    eph: &Dh,
    mut peer: Hello,
    caps: Vec<String>,
    frames: [&[u8]; 3],
    initiator: bool,
) -> Result<Agreed> {
    let (pk, pe) = (unhex32(&peer.key)?, unhex32(&peer.eph)?);
    if peer.v != VERSION || pk == id.public() {
        return Err("Cannot pair with this computer.".into());
    }
    let transcript = crypto::hash("ammonite-link pair v1", &frames);
    let (x, y) = (eph.agree(&pk)?, id.agree(&pe)?);
    let (x, y) = if initiator { (x, y) } else { (y, x) };
    let mut ikm = Zeroizing::new(Vec::with_capacity(128));
    for k in [&eph.agree(&pe)?, &x, &y, &id.agree(&pk)?] {
        ikm.extend_from_slice(&k[..]);
    }
    let secret = crypto::derive(&ikm, &transcript, "pair");
    peer.name = clean(&peer.name, 48);
    peer.host = clean(&peer.host, 64);
    if peer.name.is_empty() {
        peer.name = "Unnamed computer".into();
    }
    Ok(Agreed {
        code: crypto::sas(&secret[..], &transcript),
        peer,
        peer_key: pk,
        caps,
        transcript,
        secret,
    })
}

pub fn initiate(
    w: &mut Wire,
    id: &Dh,
    name: &str,
    host: &str,
    port: u16,
    caps: Vec<String>,
    want_fp: &str,
    until: Instant,
) -> Result<Agreed> {
    check_caps(&caps)?;
    let eph = Dh::generate();
    let nonce = crypto::random::<32>();
    let f1 = w.send(&First::Pair {
        hello: hello(id, &eph, name, host, port),
        commit: commit(&nonce),
        caps: caps.clone(),
    })?;
    let (
        Msg::Reply {
            hello: peer,
            nonce: n2,
        },
        f2,
    ) = expect(w, until)?
    else {
        return Err("Unexpected reply.".into());
    };
    unhex32(&n2)?;
    if !crypto::fingerprint(&unhex32(&peer.key)?).starts_with(want_fp) {
        return Err("The computer that answered is not the one announced.".into());
    }
    let f3 = w.send(&Msg::Reveal { nonce: hex(&nonce) })?;
    agree(id, &eph, peer, caps, [&f1, &f2, &f3], true)
}

pub fn respond(
    w: &mut Wire,
    first: &[u8],
    id: &Dh,
    name: &str,
    host: &str,
    port: u16,
    until: Instant,
) -> Result<Agreed> {
    let First::Pair {
        hello: peer,
        commit: c,
        caps,
    } = decode(first)?
    else {
        return Err("Unexpected message.".into());
    };
    check_caps(&caps)?;
    if peer.v != VERSION {
        return Err("Unsupported version.".into());
    }
    let eph = Dh::generate();
    let f2 = w.send(&Msg::Reply {
        hello: hello(id, &eph, name, host, port),
        nonce: hex(&crypto::random::<32>()),
    })?;
    let (Msg::Reveal { nonce }, f3) = expect(w, until)? else {
        return Err("Unexpected message.".into());
    };
    if commit(&unhex32(&nonce)?) != c {
        return Err("Commitment mismatch.".into());
    }
    agree(id, &eph, peer, caps, [first, &f2, &f3], false)
}

fn pake(pin: &str, t: &[u8], initiator: bool) -> (Spake2<Ed25519Group>, Vec<u8>) {
    let p = Password::new(pin);
    let (a, b) = (
        Identity::new(&crypto::hash("a", &[t])),
        Identity::new(&crypto::hash("b", &[t])),
    );
    if initiator {
        Spake2::<Ed25519Group>::start_a(&p, &a, &b)
    } else {
        Spake2::<Ed25519Group>::start_b(&p, &a, &b)
    }
}

fn mix(a: &mut Agreed, k: &[u8]) {
    let mut ikm = Zeroizing::new(a.secret.to_vec());
    ikm.extend_from_slice(k);
    a.secret = crypto::derive(&ikm, &a.transcript, "pair+pin");
}

/// Initiator side of the PIN exchange. One attempt.
pub fn pin_initiate(w: &mut Wire, a: &mut Agreed, pin: &str, until: Instant) -> Result<()> {
    let (s, m) = pake(pin, &a.transcript, true);
    w.send(&Msg::Pake { data: hex(&m) })?;
    let (Msg::Pake { data }, _) = expect(w, until)? else {
        return Err("Unexpected reply.".into());
    };
    let k = s
        .finish(&crypto::unhex(&data)?)
        .map_err(|_| refused("pin"))?;
    mix(a, &k);
    w.send(&Msg::Confirm {
        tag: hex(&crypto::mac(&a.secret[..], "pin a")),
    })?;
    Ok(())
}

/// Responder side. Ok(false) on a wrong PIN.
pub fn pin_respond(
    w: &mut Wire,
    a: &mut Agreed,
    pin: &str,
    first: Msg,
    until: Instant,
) -> Result<bool> {
    let Msg::Pake { data } = first else {
        return Err("Unexpected message.".into());
    };
    let (s, m) = pake(pin, &a.transcript, false);
    let k = s
        .finish(&crypto::unhex(&data)?)
        .map_err(|_| refused("pin"))?;
    w.send(&Msg::Pake { data: hex(&m) })?;
    mix(a, &k);
    let (Msg::Confirm { tag }, _) = expect(w, until)? else {
        return Err("Unexpected message.".into());
    };
    Ok(crypto::mac_ok(
        &a.secret[..],
        "pin a",
        &crypto::unhex(&tag)?,
    ))
}

pub fn send_accept(w: &mut Wire, a: &Agreed) -> Result<()> {
    let mut c = Cipher::new(&a.secret[..], &a.transcript, false);
    let data = hex(&c.tx.seal(b"accepted"));
    w.cipher = Some(c);
    w.send(&Msg::Accepted { data }).map(|_| ())
}

pub fn recv_accept(w: &mut Wire, a: &Agreed, m: Msg) -> Result<()> {
    match m {
        Msg::Accepted { data } => {
            let mut c = Cipher::new(&a.secret[..], &a.transcript, true);
            if c.rx.open(&crypto::unhex(&data)?)? != b"accepted" {
                return Err("Unexpected reply.".into());
            }
            w.cipher = Some(c);
            Ok(())
        }
        Msg::Refused { why } => Err(refused(&why)),
        _ => Err("Unexpected reply.".into()),
    }
}

fn channel(pair: &[u8], dh: &[u8], f1: &[u8], f2: &[u8], initiator: bool) -> Cipher {
    let t = crypto::hash("ammonite-link open v1", &[f1, f2]);
    let mut ikm = Zeroizing::new(pair.to_vec());
    ikm.extend_from_slice(dh);
    Cipher::new(&crypto::derive(&ikm, &t, "channel")[..], &t, initiator)
}

/// Open an authenticated channel. The first sealed frame proves the key.
pub fn open(w: &mut Wire, from: &str, to: &str, pair: &[u8], until: Instant) -> Result<()> {
    let eph = Dh::generate();
    let f1 = w.send(&First::Open {
        v: VERSION,
        from: from.into(),
        to: to.into(),
        eph: hex(&eph.public()),
        nonce: hex(&crypto::random::<16>()),
    })?;
    let (Msg::Opened { eph: e, .. }, f2) = expect(w, until)? else {
        return Err("Unexpected reply.".into());
    };
    w.cipher = Some(channel(
        pair,
        &eph.agree(&unhex32(&e)?)?[..],
        &f1,
        &f2,
        true,
    ));
    w.seal_raw(b"hello")?;
    w.allow_large();
    Ok(())
}

pub fn accept(w: &mut Wire, first: &[u8], pair: &[u8], until: Instant) -> Result<()> {
    let First::Open { v, eph: e, .. } = decode(first)? else {
        return Err("Unexpected message.".into());
    };
    if v != VERSION {
        return Err("Unsupported version.".into());
    }
    let eph = Dh::generate();
    let dh = eph.agree(&unhex32(&e)?)?;
    let f2 = w.send(&Msg::Opened {
        eph: hex(&eph.public()),
        nonce: hex(&crypto::random::<16>()),
    })?;
    w.cipher = Some(channel(pair, &dh[..], first, &f2, false));
    if w.open_raw(until)? != b"hello" {
        return Err("Authentication failed.".into());
    }
    w.allow_large();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{after, Stream};

    fn pair() -> (Wire, Wire) {
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        (
            Wire::new(Stream::Unix(a)).unwrap(),
            Wire::new(Stream::Unix(b)).unwrap(),
        )
    }

    fn caps() -> Vec<String> {
        vec!["clipboard".into()]
    }

    fn handshake(pin: Option<(&'static str, &'static str)>) -> (Result<String>, Result<String>) {
        let (mut a, mut b) = pair();
        let t = std::thread::spawn(move || -> Result<String> {
            let f = b.recv_raw(after(5))?;
            let mut g = respond(&mut b, &f, &Dh::generate(), "B", "b", 1, after(5))?;
            if let Some((_, p)) = pin {
                let (m, _) = expect(&mut b, after(5))?;
                if !pin_respond(&mut b, &mut g, p, m, after(5))? {
                    refuse(&mut b, "pin");
                    return Err("pin".into());
                }
            }
            send_accept(&mut b, &g)?;
            let m: Material = b.open(after(5))?;
            assert_eq!(m.user, "u");
            Ok(g.code)
        });
        let r = (|| {
            let mut g = initiate(&mut a, &Dh::generate(), "A", "a", 1, caps(), "", after(5))?;
            if let Some((p, _)) = pin {
                pin_initiate(&mut a, &mut g, p, after(5))?;
            }
            let (m, _) = a.recv::<Msg>(after(5))?;
            recv_accept(&mut a, &g, m)?;
            a.seal(&Material {
                user: "u".into(),
                ..Default::default()
            })?;
            Ok(g.code)
        })();
        drop(a);
        (r, t.join().unwrap())
    }

    #[test]
    fn both_sides_agree() {
        let (a, b) = handshake(None);
        assert_eq!(a.unwrap(), b.unwrap());
        let (a, b) = handshake(Some(("123456", "123456")));
        assert_eq!(a.unwrap(), b.unwrap());
        let (a, b) = handshake(Some(("123456", "654321")));
        assert!(a.is_err() && b.is_err());
    }

    #[test]
    fn shell_cannot_be_requested() {
        assert!(check_caps(&["ssh".into()]).is_err());
        assert!(check_caps(&["shell".into()]).is_err());
        assert!(check_caps(&[]).is_err());
    }

    #[test]
    fn wrong_reveal_rejected() {
        let (mut a, mut b) = pair();
        let t = std::thread::spawn(move || {
            let f = b.recv_raw(after(5)).unwrap();
            respond(&mut b, &f, &Dh::generate(), "B", "b", 1, after(5)).err()
        });
        let h = hello(&Dh::generate(), &Dh::generate(), "A", "a", 1);
        a.send(&First::Pair {
            hello: h,
            commit: commit(&[1; 32]),
            caps: caps(),
        })
        .unwrap();
        a.recv_raw(after(5)).unwrap();
        a.send(&Msg::Reveal {
            nonce: hex(&[2; 32]),
        })
        .unwrap();
        assert_eq!(t.join().unwrap().unwrap(), "Commitment mismatch.");
    }

    #[test]
    fn channel_needs_the_pair_secret() {
        for (k, ok) in [([5u8; 32], true), ([6u8; 32], false)] {
            let (mut a, mut b) = pair();
            let t = std::thread::spawn(move || {
                let f = b.recv_raw(after(5)).unwrap();
                accept(&mut b, &f, &[5; 32], after(5))?;
                b.open_raw(after(5))
            });
            open(&mut a, "a", "b", &k, after(5)).unwrap();
            let _ = a.seal_raw(&vec![1u8; 100_000]);
            assert_eq!(t.join().unwrap().is_ok(), ok);
        }
    }
}
