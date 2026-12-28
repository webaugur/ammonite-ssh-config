use crate::Result;
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine,
};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub key_type: String,
    pub data: String,
    pub comment: String,
    pub options: String,
    pub fingerprint: String,
    /// Byte range of "<type> <base64>" within the parsed line.
    pub start: usize,
    pub end: usize,
}

impl PublicKey {
    pub fn to_openssh(&self) -> String {
        if self.comment.is_empty() {
            format!("{} {}", self.key_type, self.data)
        } else {
            format!("{} {} {}", self.key_type, self.data, self.comment)
        }
    }

    pub fn same_key(&self, other: &PublicKey) -> bool {
        self.key_type == other.key_type && self.data == other.data
    }
}

pub fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(blob)))
}

fn blob_for(key_type: &str, data: &str) -> Option<Vec<u8>> {
    let blob = STANDARD.decode(data).ok()?;
    if blob.len() < 4 {
        return None;
    }
    let n = u32::from_be_bytes(blob[..4].try_into().ok()?) as usize;
    let end = 4usize.checked_add(n)?;
    if blob.get(4..end)? != key_type.as_bytes() || end == blob.len() {
        return None;
    }
    Some(blob)
}

fn is_ws(c: char) -> bool {
    c == ' ' || c == '\t'
}

fn token(s: &str, from: usize, quoted: bool) -> Option<(usize, usize)> {
    let mut start = from;
    for (i, c) in s[from..].char_indices() {
        if !is_ws(c) {
            start = from + i;
            break;
        }
        start = from + i + c.len_utf8();
    }
    if start >= s.len() {
        return None;
    }
    let mut in_quote = false;
    let mut escaped = false;
    for (off, c) in s[start..].char_indices() {
        if quoted {
            if escaped {
                escaped = false;
                continue;
            }
            if c == '\\' && in_quote {
                escaped = true;
                continue;
            }
            if c == '"' {
                in_quote = !in_quote;
                continue;
            }
        }
        if is_ws(c) && !in_quote {
            return Some((start, start + off));
        }
    }
    Some((start, s.len()))
}

fn build(s: &str, options: &str, ty: (usize, usize)) -> Option<PublicKey> {
    let data = token(s, ty.1, false)?;
    let key_type = &s[ty.0..ty.1];
    let encoded = &s[data.0..data.1];
    let blob = blob_for(key_type, encoded)?;
    Some(PublicKey {
        key_type: key_type.to_string(),
        data: encoded.to_string(),
        comment: s[data.1..].trim().to_string(),
        options: options.to_string(),
        fingerprint: fingerprint(&blob),
        start: ty.0,
        end: data.1,
    })
}

/// Parse an OpenSSH public key or an authorized_keys line.
pub fn parse_line(line: &str, allow_options: bool) -> Option<PublicKey> {
    let s = line.trim_end_matches(['\r', '\n']);
    if s.trim_start().starts_with('#') {
        return None;
    }
    let first = token(s, 0, false)?;
    if let Some(k) = build(s, "", first) {
        return Some(k);
    }
    if !allow_options {
        return None;
    }
    let opts = token(s, 0, true)?;
    let ty = token(s, opts.1, false)?;
    build(s, &s[opts.0..opts.1], ty)
}

pub fn parse_single(text: &str, allow_options: bool) -> Result<PublicKey> {
    let t = text.trim();
    if t.contains("PRIVATE KEY-----") {
        return Err("This is a private key. Paste or choose a public key instead.".into());
    }
    if t.lines().count() != 1 {
        return Err("Enter exactly one OpenSSH public key.".into());
    }
    parse_line(t, allow_options).ok_or_else(|| "This is not a valid OpenSSH public key.".into())
}

/// Recover the public part stored in the unencrypted header of an OpenSSH
/// private key. This lets encrypted keys without a .pub file still be listed.
pub fn from_openssh_private(data: &[u8]) -> Option<PublicKey> {
    let text = std::str::from_utf8(data).ok()?;
    let text = text.trim();
    let body = text
        .strip_prefix("-----BEGIN OPENSSH PRIVATE KEY-----")?
        .strip_suffix("-----END OPENSSH PRIVATE KEY-----")?;
    let compact: zeroize::Zeroizing<String> =
        zeroize::Zeroizing::new(body.chars().filter(|c| !c.is_whitespace()).collect());
    let raw = zeroize::Zeroizing::new(STANDARD.decode(compact.as_bytes()).ok()?);
    let mut rest = raw.strip_prefix(b"openssh-key-v1\0")?;

    fn take<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
        if rest.len() < 4 {
            return None;
        }
        let n = u32::from_be_bytes(rest[..4].try_into().ok()?) as usize;
        let end = 4usize.checked_add(n)?;
        let out = rest.get(4..end)?;
        *rest = &rest[end..];
        Some(out)
    }
    let _cipher = take(&mut rest)?;
    let _kdf = take(&mut rest)?;
    let _kdf_options = take(&mut rest)?;
    if rest.len() < 4 {
        return None;
    }
    let count = u32::from_be_bytes(rest[..4].try_into().ok()?);
    rest = &rest[4..];
    if count != 1 {
        return None;
    }
    let public = take(&mut rest)?;
    let mut p = public;
    let ty = std::str::from_utf8(take(&mut p)?).ok()?;
    parse_line(&format!("{} {}", ty, STANDARD.encode(public)), false)
}
