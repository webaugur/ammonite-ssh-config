//! Client for the privileged SSH CA helper (and local in-process backend for tests).
use crate::bus;
use crate::Result;
use ammonite_ssh_config::ca::{CaPaths, CaPublicKeys, SignedCert, UserSignRequest};
use gio::prelude::*;

const NAME: &str = "com.webaugur.AmmoniteLink.PowerKey";
const PATH: &str = "/com/webaugur/AmmoniteLink/PowerKey";
const IFACE: &str = "com.webaugur.AmmoniteLink.SshCa1";

pub trait CaClient: Send + Sync {
    fn ensure_ca(&self) -> Result<CaPublicKeys>;
    fn sign_user_key(&self, req: &UserSignRequest) -> Result<SignedCert>;
    fn sign_host_key(&self, principals: &[String], validity_secs: u64) -> Result<SignedCert>;
    fn set_peer_access(
        &self,
        peer_id: &str,
        local_user: &str,
        shell: bool,
        enabled: bool,
        revoke_pubkey: Option<&str>,
    ) -> Result<()>;
    fn set_password_auth(&self, enabled: bool) -> Result<()>;
    fn passwords_disabled(&self) -> Result<bool>;
}

pub struct HelperCa {
    conn: gio::DBusConnection,
}

impl HelperCa {
    pub fn new(addr: &str) -> Result<Self> {
        Ok(Self {
            conn: bus::connect(addr)?,
        })
    }
}

impl CaClient for HelperCa {
    fn ensure_ca(&self) -> Result<CaPublicKeys> {
        let r = bus::call(&self.conn, NAME, PATH, IFACE, "EnsureCa", None, 10000)?;
        let (user_ca_pub, host_ca_pub) = r
            .get::<(String, String)>()
            .ok_or("Bad CA helper reply.")?;
        Ok(CaPublicKeys {
            user_ca_pub,
            host_ca_pub,
        })
    }

    fn sign_user_key(&self, req: &UserSignRequest) -> Result<SignedCert> {
        let args = (
            req.peer_id.as_str(),
            req.pubkey.as_str(),
            req.validity_secs,
            req.source_addresses.clone(),
            req.forced_command.as_deref().unwrap_or(""),
        )
            .to_variant();
        let r = bus::call(&self.conn, NAME, PATH, IFACE, "SignUserKey", Some(args), 10000)?;
        let (cert, serial, valid_until) = r
            .get::<(String, u64, u64)>()
            .ok_or("Bad CA sign reply.")?;
        Ok(SignedCert {
            cert,
            serial,
            valid_until,
        })
    }

    fn sign_host_key(&self, principals: &[String], validity_secs: u64) -> Result<SignedCert> {
        let args = (principals.to_vec(), validity_secs).to_variant();
        let r = bus::call(&self.conn, NAME, PATH, IFACE, "SignHostKey", Some(args), 10000)?;
        let (cert, serial, valid_until) = r
            .get::<(String, u64, u64)>()
            .ok_or("Bad CA host sign reply.")?;
        Ok(SignedCert {
            cert,
            serial,
            valid_until,
        })
    }

    fn set_peer_access(
        &self,
        peer_id: &str,
        local_user: &str,
        shell: bool,
        enabled: bool,
        revoke_pubkey: Option<&str>,
    ) -> Result<()> {
        let args = (
            peer_id,
            local_user,
            shell,
            enabled,
            revoke_pubkey.unwrap_or(""),
        )
            .to_variant();
        bus::call(&self.conn, NAME, PATH, IFACE, "SetPeerAccess", Some(args), 15000)?;
        Ok(())
    }

    fn set_password_auth(&self, enabled: bool) -> Result<()> {
        let args = (enabled,).to_variant();
        bus::call(&self.conn, NAME, PATH, IFACE, "SetPasswordAuth", Some(args), 15000)?;
        Ok(())
    }

    fn passwords_disabled(&self) -> Result<bool> {
        let r = bus::call(&self.conn, NAME, PATH, IFACE, "CaStatus", None, 5000)?;
        r.get::<(bool,)>()
            .map(|x| x.0)
            .ok_or_else(|| "Bad CA status reply.".into())
    }
}

/// Direct filesystem CA client for tests (never touches /etc).
pub struct LocalCa(pub CaPaths);

impl CaClient for LocalCa {
    fn ensure_ca(&self) -> Result<CaPublicKeys> {
        self.0.ensure_ca()
    }
    fn sign_user_key(&self, req: &UserSignRequest) -> Result<SignedCert> {
        self.0.sign_user_key(req)
    }
    fn sign_host_key(&self, principals: &[String], validity_secs: u64) -> Result<SignedCert> {
        self.0.sign_host_key(principals, validity_secs)
    }
    fn set_peer_access(
        &self,
        peer_id: &str,
        local_user: &str,
        shell: bool,
        enabled: bool,
        revoke_pubkey: Option<&str>,
    ) -> Result<()> {
        self.0
            .set_peer_access(peer_id, local_user, shell, enabled, revoke_pubkey)
    }
    fn set_password_auth(&self, enabled: bool) -> Result<()> {
        self.0.set_password_auth(enabled)
    }
    fn passwords_disabled(&self) -> Result<bool> {
        Ok(self.0.passwords_disabled())
    }
}
