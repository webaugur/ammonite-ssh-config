//! Ammonite Link daemon modules. No GTK.
pub mod clipboard;
pub mod fsutil;
pub mod search;
pub mod transport;

pub type Result<T> = std::result::Result<T, String>;
