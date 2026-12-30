use anyhow::Context as _;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

#[cfg(unix)]
pub type Stream = tokio::net::UnixStream;
#[cfg(windows)]
pub type Stream = tokio::net::windows::named_pipe::NamedPipeServer;

#[cfg(unix)]
pub type Listener = tokio::net::UnixListener;
#[cfg(windows)]
pub type Listener = rbw::win::PipeListener;

pub struct Sock(Stream);

impl Sock {
    pub fn new(s: Stream) -> Self {
        Self(s)
    }

    pub async fn send(
        &mut self,
        res: &rbw::protocol::Response,
    ) -> anyhow::Result<()> {
        if let rbw::protocol::Response::Error { error } = res {
            log::warn!("{error}");
        }

        let Self(sock) = self;
        sock.write_all(
            serde_json::to_string(res)
                .context("failed to serialize message")?
                .as_bytes(),
        )
        .await
        .context("failed to write message to socket")?;
        sock.write_all(b"\n")
            .await
            .context("failed to write message to socket")?;
        Ok(())
    }

    pub async fn recv(
        &mut self,
    ) -> anyhow::Result<std::result::Result<rbw::protocol::Request, String>>
    {
        let Self(sock) = self;
        let mut buf = tokio::io::BufStream::new(sock);
        let mut line = String::new();
        buf.read_line(&mut line)
            .await
            .context("failed to read message from socket")?;
        Ok(serde_json::from_str(&line)
            .map_err(|e| format!("failed to parse message '{line}': {e}")))
    }
}

/// The connections `listener` accepts, one after the other.
#[cfg(unix)]
pub fn incoming(
    listener: Listener,
) -> impl futures_util::Stream<Item = std::io::Result<Stream>> + Send {
    tokio_stream::wrappers::UnixListenerStream::new(listener)
}

/// The connections `listener` accepts, one after the other.
#[cfg(windows)]
pub fn incoming(
    listener: Listener,
) -> impl futures_util::Stream<Item = std::io::Result<Stream>> + Send {
    futures_util::stream::unfold(listener, |mut listener| async move {
        Some((listener.accept().await, listener))
    })
}

#[cfg(windows)]
pub fn listen() -> anyhow::Result<Listener> {
    let path = rbw::dirs::socket_file();
    let listener = rbw::win::PipeListener::bind(path.clone())
        .context("failed to listen on named pipe")?;
    log::debug!("listening on named pipe {}", path.to_string_lossy());
    Ok(listener)
}

#[cfg(unix)]
pub fn listen() -> anyhow::Result<Listener> {
    let path = rbw::dirs::socket_file();
    // if the socket already doesn't exist, that's fine
    let _ = std::fs::remove_file(&path);
    let sock = tokio::net::UnixListener::bind(&path)
        .context("failed to listen on socket")?;
    log::debug!("listening on socket {}", path.to_string_lossy());
    Ok(sock)
}
