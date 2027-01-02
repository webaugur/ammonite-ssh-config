//! Ammonite Link daemon modules. No GTK.
pub mod bus;
pub mod ca_client;
pub mod clipboard;
pub mod confirm;
pub mod crypto;
pub mod discovery;
pub mod firstboot;
pub mod fsutil;
pub mod input;
pub mod limits;
pub mod manager;
pub mod notify;
pub mod proto;
pub mod search;
pub mod secrets;
pub mod transport;
pub mod wire;

pub type Result<T> = std::result::Result<T, String>;
