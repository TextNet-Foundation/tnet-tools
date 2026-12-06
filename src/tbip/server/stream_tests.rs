use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::AsyncReadExt;

const BODY: &[u8] = b"55 ordinary file content";
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Root(PathBuf);

impl Drop for Root {
	fn drop(&mut self) {
		let _ = std::fs::remove_dir_all(&self.0);
	}
}

async fn state(require_secure: bool, legacy: bool) -> (Root, AppState) {
	let root = std::env::temp_dir().join(format!(
		"tnet-tbip-secure-close-{}-{}",
		std::process::id(),
		NEXT.fetch_add(1, Ordering::Relaxed)
	));
	tokio::fs::create_dir_all(&root).await.unwrap();
	tokio::fs::write(root.join("hello.txt"), BODY)
		.await
		.unwrap();
	let state = AppState {
		root: root.to_string_lossy().into_owned(),
		lua_engine: None,
		rhai_engine: None,
		scripting_config: Default::default(),
		require_secure,
		support_first_version: legacy,
		compression_minimum: 1024,
		compression_cache: root.join("cache"),
		compression_cache_enable: false,
		compression_cache_source_maximum: 0,
	};
	(Root(root), state)
}

async fn response(client: &mut (impl AsyncRead + Unpin)) -> (String, Vec<u8>) {
	let mut header = Vec::new();
	while !header.ends_with(b"\n\n") {
		header.push(client.read_u8().await.expect("response header before EOF"));
		assert!(header.len() < 4096);
	}
	let header = String::from_utf8(header).unwrap();
	let length: usize = header
		.lines()
		.find_map(|line| line.strip_prefix("Content-Length: "))
		.expect("framed response")
		.parse()
		.unwrap();
	let mut body = vec![0; length];
	client.read_exact(&mut body).await.unwrap();
	(header.lines().next().unwrap().to_string(), body)
}

async fn refusal(request: &[u8]) {
	tokio::time::timeout(Duration::from_secs(1), async {
		let (_root, state) = state(true, true).await;
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let (client, server) = tokio::join!(
			tokio::net::TcpStream::connect(listener.local_addr().unwrap()),
			listener.accept()
		);
		let mut client = client.unwrap();
		let (server, _) = server.unwrap();
		client.write_all(request).await.unwrap();
		let server = serve_stream(server, state, false);
		let client = async {
			let (status, body) = response(&mut client).await;
			assert_eq!(status, "TBIP/2.0 55 REQUIRE SECURE");
			assert_eq!(body, b"This server requires an encrypted transport\n");
			let mut extra = Vec::new();
			client.read_to_end(&mut extra).await.unwrap();
			assert!(
				extra.is_empty(),
				"exactly one response, no pipeline processing"
			);
		};
		let (result, ()) = tokio::join!(server, client);
		result.unwrap();
	})
	.await
	.expect("55 must be followed by prompt EOF without client half-close");
}

async fn persistent(secure: bool, require_secure: bool, legacy: bool, version: &str) {
	tokio::time::timeout(Duration::from_secs(1), async {
		let (_root, state) = state(require_secure, legacy).await;
		let (server, mut client) = tokio::io::duplex(65536);
		let server = serve_stream(server, state, secure);
		let client = async {
			for _ in 0..2 {
				client
					.write_all(format!("TBIP/{version} GET /hello.txt\n\n").as_bytes())
					.await
					.unwrap();
				let (status, body) = response(&mut client).await;
				if version == "1.0" && !legacy {
					assert_eq!(status, "TBIP/2.0 51 VERSION NOT SUPPORTED");
				} else {
					assert_eq!(status, format!("TBIP/{version} 20 OK"));
					assert_eq!(body, BODY);
				}
			}
			client.shutdown().await.unwrap();
			assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
		};
		let (result, ()) = tokio::join!(server, client);
		result.unwrap();
	})
	.await
	.expect("both persistent exchanges and server shutdown must complete");
}

#[tokio::test]
async fn plaintext_get_closes_without_halfclose() {
	refusal(b"TBIP/2.0 GET /hello.txt\n\n").await;
}

#[tokio::test]
async fn plaintext_pipeline_gets_only_one_55() {
	refusal(b"TBIP/2.0 GET /hello.txt\n\nTBIP/2.0 GET /hello.txt\n\n").await;
}

#[tokio::test]
async fn plaintext_refuses_before_waiting_for_body() {
	refusal(b"TBIP/2.0 GET /hello.txt\nContent-Length: 1000000\n\n").await;
}

#[tokio::test]
async fn plaintext_legacy_retains_existing_55_version() {
	refusal(b"TBIP/1.0 GET /hello.txt\n\n").await;
}

#[tokio::test]
async fn secure_transport_stays_persistent_with_same_policy() {
	for version in ["2.0", "1.0"] {
		persistent(true, true, true, version).await;
	}
}

#[tokio::test]
async fn allowed_plaintext_stays_persistent() {
	for version in ["2.0", "1.0"] {
		persistent(false, false, true, version).await;
	}
}

#[tokio::test]
async fn disabled_legacy_stays_rejected_without_closing() {
	for secure in [false, true] {
		persistent(secure, secure, false, "1.0").await;
	}
}
