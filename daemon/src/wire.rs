//! A framed connection whose incoming frames arrive on a channel, so a session
//! can wait for the peer and for local decisions at the same time.
use crate::crypto::Cipher;
use crate::transport::{Framed, MAX_FRAME};
use crate::Result;
use serde::{de::DeserializeOwned, Serialize};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

pub const SMALL: usize = 8 * 1024;

pub enum Stream {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl Stream {
    fn dup(&self) -> io::Result<Stream> {
        Ok(match self {
            Stream::Tcp(s) => Stream::Tcp(s.try_clone()?),
            Stream::Unix(s) => Stream::Unix(s.try_clone()?),
        })
    }
    fn close(&self) {
        let _ = match self {
            Stream::Tcp(s) => s.shutdown(Shutdown::Both),
            Stream::Unix(s) => s.shutdown(Shutdown::Both),
        };
    }
}
impl Read for Stream {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.read(b),
            Stream::Unix(s) => s.read(b),
        }
    }
}
impl Write for Stream {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.write(b),
            Stream::Unix(s) => s.write(b),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub enum Got {
    Frame(Vec<u8>),
    Idle,
    Closed,
}

pub struct Wire {
    out: Framed<io::Empty, Stream>,
    ctl: Stream,
    rx: mpsc::Receiver<Vec<u8>>,
    limit: Arc<AtomicUsize>,
    gate: mpsc::Sender<()>,
    asked: bool,
    pub cipher: Option<Cipher>,
}

impl Wire {
    pub fn new(s: Stream) -> Result<Self> {
        let t = Some(Duration::from_secs(10));
        let _ = match &s {
            Stream::Tcp(x) => x.set_write_timeout(t),
            Stream::Unix(x) => x.set_write_timeout(t),
        };
        let e = |e: io::Error| e.to_string();
        let (r, ctl) = (s.dup().map_err(e)?, s.dup().map_err(e)?);
        let (tx, rx) = mpsc::channel();
        let (gate, turn) = mpsc::channel::<()>();
        let limit = Arc::new(AtomicUsize::new(SMALL));
        let lim = limit.clone();
        // The reader takes one frame per credit, so the limit in force when the
        // session asks for a frame is the one applied.
        std::thread::spawn(move || {
            let mut f = Framed::new(r, io::sink());
            while turn.recv().is_ok() {
                match f.recv_max(lim.load(Ordering::SeqCst)) {
                    Ok(Some(b)) => {
                        if tx.send(b).is_err() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        });
        Ok(Self {
            out: Framed::new(io::empty(), s),
            ctl,
            rx,
            limit,
            gate,
            asked: false,
            cipher: None,
        })
    }

    /// Allow large frames from now on, after authentication.
    pub fn allow_large(&self) {
        self.limit.store(MAX_FRAME, Ordering::SeqCst);
    }

    pub fn send_raw(&mut self, b: &[u8]) -> Result<()> {
        self.out
            .send(b)
            .map_err(|e| format!("Connection lost: {e}"))
    }

    pub fn poll(&mut self, wait: Duration) -> Got {
        if !self.asked {
            let _ = self.gate.send(());
            self.asked = true;
        }
        match self.rx.recv_timeout(wait) {
            Ok(b) => {
                self.asked = false;
                Got::Frame(b)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => Got::Idle,
            Err(_) => Got::Closed,
        }
    }

    pub fn recv_raw(&mut self, until: Instant) -> Result<Vec<u8>> {
        match self.poll(until.saturating_duration_since(Instant::now())) {
            Got::Frame(b) => Ok(b),
            Got::Idle => Err("The other computer did not answer in time.".into()),
            Got::Closed => Err("The other computer closed the connection.".into()),
        }
    }

    pub fn send<T: Serialize>(&mut self, v: &T) -> Result<Vec<u8>> {
        let b = serde_json::to_vec(v).map_err(|e| e.to_string())?;
        self.send_raw(&b)?;
        Ok(b)
    }

    pub fn recv<T: DeserializeOwned>(&mut self, until: Instant) -> Result<(T, Vec<u8>)> {
        let b = self.recv_raw(until)?;
        Ok((decode(&b)?, b))
    }

    pub fn seal_raw(&mut self, b: &[u8]) -> Result<()> {
        let s = self.cipher.as_mut().ok_or("No secure channel.")?.tx.seal(b);
        self.send_raw(&s)
    }

    pub fn open_raw(&mut self, until: Instant) -> Result<Vec<u8>> {
        let b = self.recv_raw(until)?;
        self.cipher
            .as_mut()
            .ok_or("No secure channel.")?
            .rx
            .open(&b)
    }

    pub fn seal<T: Serialize>(&mut self, v: &T) -> Result<()> {
        let b = serde_json::to_vec(v).map_err(|e| e.to_string())?;
        self.seal_raw(&b)
    }

    pub fn open<T: DeserializeOwned>(&mut self, until: Instant) -> Result<T> {
        decode(&self.open_raw(until)?)
    }
}

impl Drop for Wire {
    fn drop(&mut self) {
        self.ctl.close();
    }
}

pub fn decode<T: DeserializeOwned>(b: &[u8]) -> Result<T> {
    serde_json::from_slice(b).map_err(|_| "Unexpected message from the other computer.".to_string())
}

pub fn after(secs: u64) -> Instant {
    Instant::now() + Duration::from_secs(secs)
}
