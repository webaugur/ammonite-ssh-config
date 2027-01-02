//! Local SSH key storage. Later milestones (remote sync and ZeroTier) can build
//! on `Store` without changing how key files are written.
pub mod account;
pub mod authorized;
pub mod ca;
pub mod discovery;
pub mod hosts;
pub mod link;
pub mod mac_config;
pub mod public_key;
pub mod remote;
pub mod store;
pub mod wake;

pub type Result<T> = std::result::Result<T, String>;

pub(crate) trait Context<T> {
    fn ctx(self, what: &str) -> Result<T>;
}

impl<T, E: std::fmt::Display> Context<T> for std::result::Result<T, E> {
    fn ctx(self, what: &str) -> Result<T> {
        self.map_err(|e| format!("{what}: {e}"))
    }
}
