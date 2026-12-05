//! Transport ownership around russh's detached server task.

use std::net::Shutdown;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::sync::watch;

struct ConnectionGuard {
	stream: std::net::TcpStream,
	// Only receiver: dropping it tells callbacks that their connection is gone.
	_alive: watch::Receiver<()>,
}

impl Drop for ConnectionGuard {
	fn drop(&mut self) {
		// Close both directions even though russh still owns another descriptor.
		// This runs before _alive is dropped and before admission guards release.
		if let Err(error) = self.stream.shutdown(Shutdown::Both)
			&& error.kind() != std::io::ErrorKind::NotConnected
		{
			tracing::warn!(?error, "cannot shut down SSH transport");
		}
	}
}

/// Run SSH with a transport guard that survives until completion or cancellation.
///
/// russh 0.65.2 detaches its session task. Dropping this future shuts down TCP
/// and notifies cancellation-aware callbacks, but does not join that inner task.
/// Async callbacks must race their work against the supplied sender's `closed()`.
pub async fn run_ssh<H, F>(
	config: Arc<russh::server::Config>,
	stream: TcpStream,
	make_handler: F,
) -> Result<(), russh::Error>
where
	H: russh::server::Handler<Error = russh::Error> + Send + 'static,
	F: FnOnce(watch::Sender<()>) -> H,
{
	// Establish ownership before the first await, including SSH identification.
	let stream = stream.into_std()?;
	let (cancelled, alive) = watch::channel(());
	let _guard = ConnectionGuard {
		stream: stream.try_clone()?,
		_alive: alive,
	};
	let stream = TcpStream::from_std(stream)?;
	let handler = make_handler(cancelled);
	let session = russh::server::run_stream(config, stream, handler).await?;
	session.await
}
