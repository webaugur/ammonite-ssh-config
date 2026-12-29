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
    /// Separate per-host opt-in. Pairing never turns this on.
    pub ssh_shell_access: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lan_mouse_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdp_fingerprint: Option<String>,
    /// Name of an entry in the separate secrets store, never the secret itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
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
