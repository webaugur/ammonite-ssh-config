//! Length-prefixed frames over any byte stream, so the same protocol can run
//! over a direct TCP connection or the pipes of an ssh child process.
use ammonite_ssh_config::link::Transport;
use std::io::{self, Read, Write};

pub const MAX_FRAME: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Direct,
    Ssh,
}

pub fn choose(policy: Transport, direct_reachable: bool) -> Route {
    match policy {
        Transport::Direct => Route::Direct,
        Transport::Ssh => Route::Ssh,
        Transport::Auto if direct_reachable => Route::Direct,
        Transport::Auto => Route::Ssh,
    }
}

pub struct Framed<R, W> {
    reader: R,
    writer: W,
}

impl<S: Read + Write + TryClone> Framed<S, S> {
    pub fn from_stream(s: S) -> io::Result<Self> {
        let r = s.try_clone_stream()?;
        Ok(Self::new(r, s))
    }
}

pub trait TryClone: Sized {
    fn try_clone_stream(&self) -> io::Result<Self>;
}
impl TryClone for std::net::TcpStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }
}
impl TryClone for std::os::unix::net::UnixStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }
}

impl<R: Read, W: Write> Framed<R, W> {
    pub fn new(reader: R, writer: W) -> Self {
        Self { reader, writer }
    }

    pub fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        if frame.len() > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "frame too large",
            ));
        }
        self.writer.write_all(&(frame.len() as u32).to_be_bytes())?;
        self.writer.write_all(frame)?;
        self.writer.flush()
    }

    /// None on a clean end of stream.
    pub fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.recv_max(MAX_FRAME)
    }

    /// Like recv, with a tighter limit for unauthenticated peers.
    pub fn recv_max(&mut self, max: usize) -> io::Result<Option<Vec<u8>>> {
        let mut len = [0u8; 4];
        loop {
            match self.reader.read(&mut len[..1]) {
                Ok(0) => return Ok(None),
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        self.reader.read_exact(&mut len[1..])?;
        let n = u32::from_be_bytes(len) as usize;
        if n > max.min(MAX_FRAME) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame too large",
            ));
        }
        let mut buf = vec![0; n];
        self.reader.read_exact(&mut buf)?;
        Ok(Some(buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        assert_eq!(choose(Transport::Auto, true), Route::Direct);
        assert_eq!(choose(Transport::Auto, false), Route::Ssh);
        assert_eq!(choose(Transport::Ssh, true), Route::Ssh);
        assert_eq!(choose(Transport::Direct, false), Route::Direct);
    }

    #[test]
    fn tcp_and_pipes() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut a =
            Framed::from_stream(std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap())
                .unwrap();
        let mut b = Framed::from_stream(l.accept().unwrap().0).unwrap();
        a.send(b"hello").unwrap();
        drop(a);
        assert_eq!(b.recv().unwrap().unwrap(), b"hello");
        assert!(b.recv().unwrap().is_none());

        let mut c = std::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut f = Framed::new(c.stdout.take().unwrap(), c.stdin.take().unwrap());
        f.send(b"pipe").unwrap();
        assert_eq!(f.recv().unwrap().unwrap(), b"pipe");
        drop(f);
        c.wait().unwrap();
    }

    #[test]
    fn rejects_oversized() {
        let mut f = Framed::new(&[0xffu8; 4][..], Vec::new());
        assert!(f.recv().is_err());
    }
}
