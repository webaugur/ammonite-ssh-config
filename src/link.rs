//! Sharing settings attached to a host entry.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub type Extra = BTreeMap<String, serde_json::Value>;

pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Audio {
    #[default]
    Off,
    Receive,
    Send,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    #[default]
    Auto,
    Direct,
    Ssh,
}

/// Screen edge that leads to a controlled host.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Edge {
    #[default]
    Right,
    Left,
    Top,
    Bottom,
}

impl Edge {
    pub const ALL: [Edge; 4] = [Edge::Right, Edge::Left, Edge::Top, Edge::Bottom];
    pub fn as_str(self) -> &'static str {
        match self { Edge::Right => "right", Edge::Left => "left", Edge::Top => "top", Edge::Bottom => "bottom" }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.as_str() == s)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sharing {
    pub input: bool,
    pub clipboard: bool,
    pub audio: Audio,
    pub screen: bool,
    pub remote_workspace: bool,
    #[serde(flatten)]
    pub extra: Extra,
}

/// Present only on paired hosts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Link {
    pub peer_id: String,
    pub sharing: Sharing,
    pub transport: Transport,
    /// Power-button pairing enables mutual SSH shell access by default.
    pub ssh_shell_access: bool,
    /// Optional per-host source-address pin on normal SSH user certificates (off by default so VPN works).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ssh_restrict_ip: bool,
    /// Peer's SSH user CA public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_user_ca: Option<String>,
    /// Peer's SSH host CA public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_host_ca: Option<String>,
    /// Expiry (Unix seconds) of our user certificate signed by this peer.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cert_valid_until: u64,
    /// Serial of our user certificate signed by this peer.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cert_serial: u64,
    /// True once a certificate SSH login with this peer has been verified.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ssh_cert_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lan_mouse_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdp_fingerprint: Option<String>,
    /// SHA-256 fingerprint of the peer's long-term identity key.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
    /// Capabilities approved in the pairing prompt.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub granted: Vec<String>,
    /// The peer's public key that this machine authorizes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_ssh_key: Option<String>,
    /// known_hosts alias holding the SSH host key received during pairing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_host_alias: Option<String>,
    /// TCP port of the peer's daemon.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub link_port: u16,
    /// This machine controls the peer: it started the pairing.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub input_control: bool,
    #[serde(skip_serializing_if = "is_right")]
    pub input_edge: Edge,
    /// The peer's Lan Mouse UDP port.
    #[serde(skip_serializing_if = "is_zero")]
    pub lan_mouse_port: u16,
    /// The peer's hostname, from pairing.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub peer_host: String,
    /// Name of an entry in the separate secrets store, never the secret itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

fn is_right(e: &Edge) -> bool {
    *e == Edge::Right
}

fn is_zero(n: &u16) -> bool {
    *n == 0
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

pub const DEFAULT_PORT: u16 = 47820;
pub const CAPS: [&str; 5] = ["input", "clipboard", "audio", "screen", "workspace"];
/// Capabilities that work in this version.
pub const AVAILABLE: [&str; 2] = ["input", "clipboard"];

pub fn cap_label(c: &str) -> &'static str {
    match c {
        "input" => "Mouse and keyboard",
        "clipboard" => "Clipboard",
        "audio" => "Audio",
        "screen" => "Screen",
        "workspace" => "Remote workspace",
        _ => "Unknown",
    }
}

/// A host announced on the LAN. Nothing in it is trusted.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Peer {
    pub id: String,
    pub name: String,
    pub host: String,
    pub address: String,
    pub port: u16,
    pub version: u32,
    pub caps: Vec<String>,
    pub fingerprint: String,
    /// Public SSH host key, used only to combine duplicate menu entries.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ssh_host_key: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Blocked {
    pub id: String,
    pub address: String,
    pub name: String,
}

/// State of the current or most recent pairing attempt.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Pairing {
    pub request: String,
    pub outgoing: bool,
    /// connecting, waiting, paired, declined, timeout, cancelled, failed
    pub state: String,
    /// "button" or "pin"
    pub method: String,
    pub code: String,
    /// Only set on the receiving side in PIN mode.
    pub pin: String,
    pub peer_name: String,
    pub peer_host: String,
    pub caps: Vec<String>,
    pub seconds: u32,
    pub message: String,
    pub host_id: String,
    pub title: String,
    pub body: String,
}

impl Pairing {
    pub fn active(&self) -> bool {
        self.state == "connecting" || self.state == "waiting"
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    pub id: String,
    pub name: String,
    pub fingerprint: String,
    pub sharing: bool,
    pub receive: bool,
    pub listening: bool,
    pub port: u16,
    pub announced: bool,
    pub available: Vec<String>,
    pub peers: Vec<Peer>,
    pub blocked: Vec<Blocked>,
    pub pairing: Option<Pairing>,
    pub dropped: u64,
    pub error: String,
    /// Host id of the peer sharing input right now.
    pub active_input: String,
    /// "outgoing" while controlling it, "incoming" while controlled by it.
    pub input_direction: String,
    pub input_error: String,
}

impl Link {
    /// A newly paired host: sharing only.
    pub fn paired(peer_id: &str, sharing: Sharing) -> Self {
        Self {
            peer_id: peer_id.into(),
            sharing,
            ..Default::default()
        }
    }
}
