use super::*;
use crate::common::conn::{ServerLimits, run_ssh, serve_until};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, oneshot};
use tokio::time::timeout;

// Public loopback-only fixture; never used by the servers outside these tests.
const HOST_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACAXSlyj7AGKa2dmzW7KyjEELafIG95GZ57DVGq2RgnWRgAAAJikxkT2pMZE
9gAAAAtzc2gtZWQyNTUxOQAAACAXSlyj7AGKa2dmzW7KyjEELafIG95GZ57DVGq2RgnWRg
AAAECCJPIIWcR6Nc5uK1IG2gNPEGKlGWfUJD9znT211yQMLxdKXKPsAYprZ2bNbsrKMQQt
p8gb3kZnnsNUarZGCdZGAAAAEWxva2lAbml4cmljZS1yZWFsAQIDBA==
-----END OPENSSH PRIVATE KEY-----";

fn config() -> Arc<russh::server::Config> {
	Arc::new(russh::server::Config {
		keys: vec![russh::keys::decode_secret_key(HOST_KEY, None).unwrap()],
		..Default::default()
	})
}

#[derive(Default)]
struct Events {
	entered: Notify,
	handler_dropped: Notify,
	callback_dropped: AtomicBool,
}

struct State(Arc<Events>);

impl Drop for State {
	fn drop(&mut self) {
		self.0.handler_dropped.notify_one();
	}
}

struct CallbackDrop(Arc<Events>);

impl Drop for CallbackDrop {
	fn drop(&mut self) {
		self.0.callback_dropped.store(true, Ordering::SeqCst);
	}
}

struct Client;

impl russh::client::Handler for Client {
	type Error = russh::Error;

	async fn check_server_key(
		&mut self,
		_key: &russh::keys::PublicKeyOrCertificate,
	) -> Result<bool, Self::Error> {
		Ok(true)
	}
}

struct Server {
	address: SocketAddr,
	stop: oneshot::Sender<()>,
	task: tokio::task::JoinHandle<()>,
	events: Arc<Events>,
}

async fn start(max_connection: Duration, block_callback: bool) -> Server {
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let address = listener.local_addr().unwrap();
	let (stop, shutdown) = oneshot::channel();
	let events = Arc::new(Events::default());
	let captured = events.clone();
	let config = config();
	let task = tokio::spawn(async move {
		serve_until(
			listener,
			&ServerLimits {
				max_connections: 1,
				max_per_ip: 1,
				max_connection,
			},
			b"BUSY\n",
			move |stream, _| {
				let events = captured.clone();
				let config = config.clone();
				async move {
					let process: RequestHandler<State> = Arc::new(move |_, state| {
						Box::pin(async move {
							let _drop = CallbackDrop(state.0.clone());
							state.0.entered.notify_one();
							if block_callback {
								std::future::pending::<()>().await;
							}
							b"response".to_vec()
						})
					});
					run_ssh(config, stream, |cancelled| {
						SshHandler::new(Arc::new(State(events)), process, 1024, cancelled)
					})
					.await?;
					Ok(())
				}
			},
			shutdown,
		)
		.await
		.unwrap();
	});
	Server {
		address,
		stop,
		task,
		events,
	}
}

async fn connect(address: SocketAddr) -> (russh::client::Handle<Client>, TcpStream) {
	let stream = TcpStream::connect(address)
		.await
		.unwrap()
		.into_std()
		.unwrap();
	// Observe actual TCP EOF independently of SSH's channel-close messages.
	let observer = TcpStream::from_std(stream.try_clone().unwrap()).unwrap();
	let mut client = russh::client::connect_stream(
		Arc::new(Default::default()),
		TcpStream::from_std(stream).unwrap(),
		Client,
	)
	.await
	.unwrap();
	assert!(
		client
			.authenticate_none("lifecycle-test")
			.await
			.unwrap()
			.success()
	);
	(client, observer)
}

async fn assert_closed(mut observer: TcpStream, events: &Events, callback: bool) {
	timeout(
		Duration::from_secs(3),
		observer.read_to_end(&mut Vec::new()),
	)
	.await
	.expect("peer must see TCP EOF")
	.unwrap();
	timeout(Duration::from_secs(1), events.handler_dropped.notified())
		.await
		.expect("russh must release the handler");
	if callback {
		assert!(
			events.callback_dropped.load(Ordering::SeqCst),
			"request future must be dropped"
		);
	}
}

async fn expires(shutdown: bool, callback: bool) {
	timeout(Duration::from_secs(22), async {
		let server = start(
			if shutdown {
				Duration::from_secs(60)
			} else {
				Duration::from_secs(1)
			},
			callback,
		)
		.await;
		let (client, observer) = connect(server.address).await;
		let channel = client.channel_open_session().await.unwrap();
		if callback {
			channel.data(&b"GET / TMUTP/2.0\n\n"[..]).await.unwrap();
			server.events.entered.notified().await;
		}
		if shutdown {
			server.stop.send(()).unwrap();
			server.task.await.unwrap();
			assert_closed(observer, &server.events, callback).await;
		} else {
			let mut busy = TcpStream::connect(server.address).await.unwrap();
			let mut reply = Vec::new();
			busy.read_to_end(&mut reply).await.unwrap();
			assert_eq!(
				reply, b"BUSY\n",
				"admission slot must remain held before deadline"
			);
			assert_closed(observer, &server.events, callback).await;
			let (next, _) = connect(server.address).await;
			next.disconnect(russh::Disconnect::ByApplication, "done", "")
				.await
				.unwrap();
			server.stop.send(()).unwrap();
			server.task.await.unwrap();
		}
		drop(channel);
		drop(client);
	})
	.await
	.expect("SSH lifecycle scenario must terminate");
}

#[tokio::test]
async fn deadline_closes_idle_ssh_and_drops_handler() {
	expires(false, false).await;
}

#[tokio::test]
async fn deadline_cancels_request_and_drops_handler() {
	expires(false, true).await;
}

#[tokio::test]
async fn shutdown_closes_idle_ssh_and_drops_handler() {
	expires(true, false).await;
}

#[tokio::test]
async fn shutdown_cancels_request_and_drops_handler() {
	expires(true, true).await;
}

#[tokio::test]
async fn deadline_before_identification_closes_transport() {
	timeout(Duration::from_secs(5), async {
		let server = start(Duration::from_millis(100), false).await;
		let mut peer = TcpStream::connect(server.address).await.unwrap();
		let mut banner = [0; 4];
		peer.read_exact(&mut banner).await.unwrap();
		assert_eq!(&banner, b"SSH-");
		assert_closed(peer, &server.events, false).await;
		server.stop.send(()).unwrap();
		server.task.await.unwrap();
	})
	.await
	.unwrap();
}

#[tokio::test]
async fn deadline_during_key_exchange_closes_transport_and_drops_handler() {
	timeout(Duration::from_secs(5), async {
		let server = start(Duration::from_secs(1), false).await;
		let mut peer = BufReader::new(TcpStream::connect(server.address).await.unwrap());
		peer.get_mut()
			.write_all(b"SSH-2.0-lifecycle-test\r\n")
			.await
			.unwrap();
		let mut banner = String::new();
		peer.read_line(&mut banner).await.unwrap();
		assert!(banner.starts_with("SSH-2.0-"));
		// Reading a packet header establishes that run_stream spawned the
		// session and started KEX; the client deliberately never answers it.
		let mut packet_header = [0; 5];
		peer.read_exact(&mut packet_header).await.unwrap();
		assert!(u32::from_be_bytes(packet_header[..4].try_into().unwrap()) > 0);
		peer.read_to_end(&mut Vec::new()).await.unwrap();
		server.events.handler_dropped.notified().await;
		server.stop.send(()).unwrap();
		server.task.await.unwrap();
	})
	.await
	.expect("KEX must not outlive the connection deadline");
}

#[tokio::test]
async fn invalid_identification_releases_transport_and_handler() {
	timeout(Duration::from_secs(5), async {
		let server = start(Duration::from_secs(60), false).await;
		let mut peer = TcpStream::connect(server.address).await.unwrap();
		peer.write_all(b"SSH-1.0-unsupported\r\n").await.unwrap();
		assert_closed(peer, &server.events, false).await;
		server.stop.send(()).unwrap();
		server.task.await.unwrap();
	})
	.await
	.expect("invalid SSH identification must not leak its handler");
}

#[tokio::test]
async fn normal_request_and_disconnect_release_handler() {
	timeout(Duration::from_secs(5), async {
		let server = start(Duration::from_secs(60), false).await;
		let (client, _) = connect(server.address).await;
		let mut channel = client.channel_open_session().await.unwrap();
		channel.data(&b"GET / TMUTP/2.0\n\n"[..]).await.unwrap();
		match channel.wait().await.unwrap() {
			russh::ChannelMsg::Data { data } => assert_eq!(&data[..], b"response"),
			other => panic!("expected response, got {other:?}"),
		}
		client
			.disconnect(russh::Disconnect::ByApplication, "done", "")
			.await
			.unwrap();
		let _ = client.await;
		server.events.handler_dropped.notified().await;
		assert!(server.events.callback_dropped.load(Ordering::SeqCst));
		server.stop.send(()).unwrap();
		server.task.await.unwrap();
	})
	.await
	.expect("normal SSH completion must not hang");
}
