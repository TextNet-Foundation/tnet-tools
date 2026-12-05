use super::*;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn state() -> AppState {
	AppState {
		protocols: Arc::new(Vec::new()),
		explore_nodes: Arc::new(Vec::new()),
		support_first_version: true,
		enabled_security: Vec::new(),
		require_secure: false,
	}
}

async fn tcp(request: &[u8], expected: &[u8], pipeline: bool) {
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let address = listener.local_addr().unwrap();
	let server = async {
		let (socket, _) = listener.accept().await.unwrap();
		stream::serve_stream(socket, state(), false).await.unwrap();
	};
	let client = async {
		let mut socket = TcpStream::connect(address).await.unwrap();
		let mut payload = request.to_vec();
		if pipeline {
			payload.extend_from_slice(request);
		}
		socket.write_all(&payload).await.unwrap();
		// Keep the write side open: the server must terminate the response itself.
		let mut response = Vec::new();
		socket.read_to_end(&mut response).await.unwrap();
		assert_eq!(response, expected, "must receive exactly one response");
	};
	time::timeout(Duration::from_secs(1), async {
		tokio::join!(server, client)
	})
	.await
	.expect("UTNP TCP response must end with prompt EOF without client half-close");
}

struct Client;

impl russh::client::Handler for Client {
	type Error = russh::Error;

	async fn check_server_key(
		&mut self,
		_key: &russh::keys::PublicKeyOrCertificate,
	) -> std::result::Result<bool, Self::Error> {
		Ok(true)
	}
}

// Public test fixture only; never used outside these loopback sessions.
const HOST_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACAXSlyj7AGKa2dmzW7KyjEELafIG95GZ57DVGq2RgnWRgAAAJikxkT2pMZE
9gAAAAtzc2gtZWQyNTUxOQAAACAXSlyj7AGKa2dmzW7KyjEELafIG95GZ57DVGq2RgnWRg
AAAECCJPIIWcR6Nc5uK1IG2gNPEGKlGWfUJD9znT211yQMLxdKXKPsAYprZ2bNbsrKMQQt
p8gb3kZnnsNUarZGCdZGAAAAEWxva2lAbml4cmljZS1yZWFsAQIDBA==
-----END OPENSSH PRIVATE KEY-----";

async fn ssh(request: &[u8], expected: &[u8], pipeline: bool) {
	time::timeout(Duration::from_secs(2), async {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let address = listener.local_addr().unwrap();
		let config = Arc::new(russh::server::Config {
			keys: vec![russh::keys::decode_secret_key(HOST_KEY, None).unwrap()],
			..Default::default()
		});
		let server = async {
			let (socket, peer) = listener.accept().await.unwrap();
			dispatch_connection(socket, peer, state(), None, Some(config))
				.await
				.unwrap();
		};
		let client = async {
			let mut client = russh::client::connect(Arc::new(Default::default()), address, Client)
				.await
				.unwrap();
			assert!(
				client
					.authenticate_none("utnp-test")
					.await
					.unwrap()
					.success()
			);
			let mut channel = client.channel_open_session().await.unwrap();
			let mut payload = request.to_vec();
			if pipeline {
				payload.extend_from_slice(request);
			}
			channel.data(&payload[..]).await.unwrap();
			let mut response = Vec::new();
			let mut eof = false;
			let mut closed = false;
			while let Some(message) = channel.wait().await {
				match message {
					russh::ChannelMsg::Data { data } => {
						assert!(!eof, "response data must precede EOF");
						response.extend_from_slice(&data);
					}
					russh::ChannelMsg::Eof => eof = true,
					russh::ChannelMsg::Close => {
						closed = true;
						break;
					}
					_ => {}
				}
			}
			assert!(eof, "UTNP SSH channel must send EOF");
			assert!(closed, "UTNP SSH channel must send Close");
			assert_eq!(response, expected, "must receive exactly one response");
			client
				.disconnect(russh::Disconnect::ByApplication, "done", "")
				.await
				.unwrap();
		};
		tokio::join!(server, client);
	})
	.await
	.expect("UTNP SSH response must end with prompt EOF/Close without client EOF");
}

#[tokio::test]
async fn ssh_lifecycle_deadline_closes_transport_and_releases_utnp_state() {
	time::timeout(Duration::from_secs(5), async {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let address = listener.local_addr().unwrap();
		let config = Arc::new(russh::server::Config {
			keys: vec![russh::keys::decode_secret_key(HOST_KEY, None).unwrap()],
			..Default::default()
		});
		let app = state();
		let released = Arc::downgrade(&app.protocols);
		let server = async {
			let (socket, peer) = listener.accept().await.unwrap();
			assert!(
				time::timeout(
					Duration::from_secs(1),
					dispatch_connection(socket, peer, app, None, Some(config)),
				)
				.await
				.is_err()
			);
		};
		let client = async {
			let socket = TcpStream::connect(address)
				.await
				.unwrap()
				.into_std()
				.unwrap();
			let mut observer = TcpStream::from_std(socket.try_clone().unwrap()).unwrap();
			let mut client = russh::client::connect_stream(
				Arc::new(Default::default()),
				TcpStream::from_std(socket).unwrap(),
				Client,
			)
			.await
			.unwrap();
			assert!(
				client
					.authenticate_none("utnp-test")
					.await
					.unwrap()
					.success()
			);
			let _channel = client.channel_open_session().await.unwrap();
			// No request and no client EOF: the connection owner must close TCP.
			observer.read_to_end(&mut Vec::new()).await.unwrap();
			let _ = client.await;
		};
		tokio::join!(server, client);
		time::timeout(Duration::from_secs(1), async {
			while released.strong_count() != 0 {
				tokio::task::yield_now().await;
			}
		})
		.await
		.expect("UTNP SSH handler must release its AppState");
	})
	.await
	.expect("UTNP SSH must not outlive its connection deadline");
}

macro_rules! close_cases {
	($transport:ident, $success_v1:ident, $error_v1:ident, $success_v2:ident, $error_v2:ident) => {
		#[tokio::test]
		async fn $success_v1() {
			for pipeline in [false, true] {
				$transport(b"UTNP/1.0 LIST\n", b"UTNP/1.0 AVAILABLE\n", pipeline).await;
			}
		}
		#[tokio::test]
		async fn $error_v1() {
			for pipeline in [false, true] {
				$transport(
					b"UTNP/1.0 INVALID\n",
					b"UTNP/1.0 ERROR Invalid request\n",
					pipeline,
				)
				.await;
			}
		}
		#[tokio::test]
		async fn $success_v2() {
			for pipeline in [false, true] {
				$transport(b"UTNP/2.0 LIST\n\n", b"UTNP/2.0 AVAILABLE\n", pipeline).await;
			}
		}
		#[tokio::test]
		async fn $error_v2() {
			for pipeline in [false, true] {
				$transport(
					b"UTNP/2.0 INVALID\n\n",
					b"UTNP/2.0 ERROR Invalid request\n",
					pipeline,
				)
				.await;
			}
		}
	};
}

close_cases!(
	tcp,
	tcp_success_v1,
	tcp_error_v1,
	tcp_success_v2,
	tcp_error_v2
);
close_cases!(
	ssh,
	ssh_success_v1,
	ssh_error_v1,
	ssh_success_v2,
	ssh_error_v2
);

async fn tls(request: &[u8], expected: &[u8], pipeline: bool) {
	use tokio_rustls::rustls::{
		self,
		pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
	};
	// Public, self-signed localhost fixture and its test-only private key.
	let certificate = CertificateDer::from_pem_slice(
		b"-----BEGIN CERTIFICATE-----
MIIBkDCCATagAwIBAgIUbSBkgAFnJxXmH9O3SZpryWd9fSQwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIwNTExMjEyMVoXDTM2MTIwMjEx
MjEyMVowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEGGwpaqZGp++0ejQqvR3QjBSznHxlfQRup14sryCs6L+dieOkE1aZBq4V
S1qrqp9We+OVxfGFDHQKcizc2rxkxKNmMGQwHQYDVR0OBBYEFFx8DGWlYpCSPk9C
pPE9DVpTa5y8MB8GA1UdIwQYMBaAFFx8DGWlYpCSPk9CpPE9DVpTa5y8MBQGA1Ud
EQQNMAuCCWxvY2FsaG9zdDAMBgNVHRMBAf8EAjAAMAoGCCqGSM49BAMCA0gAMEUC
IC0WEKju1PVm8p/R2JmsoOvo+da/kSyHz7S5SuO+CqPsAiEA/OYeYIj9lpUYhBXU
eQxA+R17JuzmUtld/x4YXd1NmBA=
-----END CERTIFICATE-----",
	)
	.unwrap();
	let key = PrivateKeyDer::from_pem_slice(
		b"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgGyPx/PC99gdUqR1N
AMgMoQZ3i2XgxGNe4KC+m+pt432hRANCAAQYbClqpkan77R6NCq9HdCMFLOcfGV9
BG6nXiyvIKzov52J46QTVpkGrhVLWquqn1Z745XF8YUMdApyLNzavGTE
-----END PRIVATE KEY-----",
	)
	.unwrap();
	let server_config = rustls::ServerConfig::builder()
		.with_no_client_auth()
		.with_single_cert(vec![certificate.clone()], key)
		.unwrap();
	let mut roots = rustls::RootCertStore::empty();
	roots.add(certificate).unwrap();
	let client_config = rustls::ClientConfig::builder()
		.with_root_certificates(roots)
		.with_no_client_auth();
	let acceptor = TlsAcceptor::from(Arc::new(server_config));
	let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
	let (server_io, client_io) = tokio::io::duplex(65536);
	let server = async {
		let socket = acceptor.accept(server_io).await.unwrap();
		stream::serve_stream(socket, state(), true).await.unwrap();
	};
	let client = async {
		let mut socket = connector
			.connect("localhost".try_into().unwrap(), client_io)
			.await
			.unwrap();
		let mut payload = request.to_vec();
		if pipeline {
			payload.extend_from_slice(request);
		}
		socket.write_all(&payload).await.unwrap();
		let mut response = Vec::new();
		// rustls reports UnexpectedEof on an unclean TLS drop, so this also checks close_notify.
		socket.read_to_end(&mut response).await.unwrap();
		assert_eq!(response, expected, "must receive exactly one response");
	};
	time::timeout(Duration::from_secs(1), async {
		tokio::join!(server, client)
	})
	.await
	.expect("UTNP TLS response must end with prompt clean EOF without client half-close");
}

close_cases!(
	tls,
	tls_success_v1,
	tls_error_v1,
	tls_success_v2,
	tls_error_v2
);
