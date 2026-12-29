//! Client for the privileged power-button helper.
use crate::bus;
use crate::Result;
use gio::prelude::*;
use std::sync::mpsc;

const NAME: &str = "com.webaugur.AmmoniteLink.PowerKey";
const PATH: &str = "/com/webaugur/AmmoniteLink/PowerKey";
const IFACE: &str = "com.webaugur.AmmoniteLink.PowerKey1";

#[derive(Clone, Debug)]
pub struct Probe {
    pub headless: bool,
    pub button: bool,
}

pub trait Confirmer: Send + Sync {
    fn probe(&self) -> Result<Probe>;
    /// Start waiting. The channel yields "pressed", "timeout" or "cancelled".
    fn start(
        &self,
        id: &str,
        secs: u32,
        button: bool,
        prompt: &str,
    ) -> Result<mpsc::Receiver<Result<String>>>;
    fn cancel(&self, id: &str);
}

pub struct Helper {
    conn: gio::DBusConnection,
}

impl Helper {
    pub fn new(addr: &str) -> Result<Self> {
        Ok(Self {
            conn: bus::connect(addr)?,
        })
    }
}

impl Confirmer for Helper {
    fn probe(&self) -> Result<Probe> {
        let r = bus::call(&self.conn, NAME, PATH, IFACE, "Probe", None, 8000)?;
        let (mode, button, _) = r
            .get::<(String, bool, String)>()
            .ok_or("Bad helper reply.")?;
        Ok(Probe {
            headless: mode == "headless",
            button,
        })
    }

    fn start(
        &self,
        id: &str,
        secs: u32,
        button: bool,
        prompt: &str,
    ) -> Result<mpsc::Receiver<Result<String>>> {
        let (tx, rx) = mpsc::channel();
        let c = self.conn.clone();
        let args = (id, secs, prompt).to_variant();
        std::thread::spawn(move || {
            let m = if button {
                "WaitForPress"
            } else {
                "HoldPinPrompt"
            };
            let r = bus::call(
                &c,
                NAME,
                PATH,
                IFACE,
                m,
                Some(args),
                (secs as i32 + 15) * 1000,
            )
            .and_then(|v| {
                v.get::<(String,)>()
                    .map(|x| x.0)
                    .ok_or("Bad helper reply.".to_string())
            });
            let _ = tx.send(r);
        });
        Ok(rx)
    }

    fn cancel(&self, id: &str) {
        let _ = bus::call(
            &self.conn,
            NAME,
            PATH,
            IFACE,
            "Cancel",
            Some((id,).to_variant()),
            3000,
        );
    }
}
