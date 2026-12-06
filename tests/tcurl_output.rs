use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::task::JoinSet;
use tokio::time::timeout;

// Includes bytes that must survive piping without UTF-8 or terminal conversion.
const BODY: &[u8] = b"small file\n\x00\xff\x1b";

async fn check_output(discovery: bool, save_to_file: bool) {
	timeout(Duration::from_secs(5), download(discovery, save_to_file))
		.await
		.expect("download scenario did not finish within five seconds");
}

async fn download(discovery: bool, save_to_file: bool) {
	// Dropping the scenario (on timeout or panic) also cancels its servers.
	let mut servers = JoinSet::new();
	let protocol = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let protocol_port = protocol.local_addr().unwrap().port();
	servers.spawn(async move {
		let (mut stream, _) = protocol.accept().await.unwrap();
		let mut request = Vec::new();
		while !request.ends_with(b"\n\n") {
			request.push(stream.read_u8().await.unwrap());
		}
		let header = format!(
			"TBIP/2.0 20 OK\nContent-Type: application/octet-stream\nContent-Length: {}\n\n",
			BODY.len()
		);
		stream.write_all(header.as_bytes()).await.unwrap();
		stream.write_all(BODY).await.unwrap();
	});

	let uri = if discovery {
		let utnp = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let port = utnp.local_addr().unwrap().port();
		servers.spawn(async move {
			let (mut stream, _) = utnp.accept().await.unwrap();
			let mut request = Vec::new();
			stream.read_to_end(&mut request).await.unwrap();
			let response = format!(
				"UTNP/2.0 START PROTOCOL TBIP 2.0 127.0.0.1 {protocol_port}\nSecurity: none\n\n"
			);
			stream.write_all(response.as_bytes()).await.unwrap();
		});
		format!("tbip://127.0.0.1:u{port}/small.dat")
	} else {
		format!("tbip://127.0.0.1:{protocol_port}/small.dat")
	};

	let output_path = std::env::temp_dir().join(format!(
		"tnet-tcurl-output-{}-{protocol_port}.dat",
		std::process::id()
	));
	let mut command = Command::new(env!("CARGO_BIN_EXE_tcurl"));
	command
		.args(["-t", &uri])
		.stdin(Stdio::null())
		.kill_on_drop(true);
	if save_to_file {
		command.arg("-o").arg(&output_path);
	}
	let output = command.output().await.unwrap();
	let stderr = String::from_utf8_lossy(&output.stderr);
	assert!(output.status.success(), "{stderr}");
	let saved = if save_to_file {
		let bytes = tokio::fs::read(&output_path).await.unwrap();
		tokio::fs::remove_file(&output_path).await.unwrap();
		Some(bytes)
	} else {
		None
	};
	while let Some(result) = servers.join_next().await {
		result.unwrap();
	}
	assert_eq!(output.stdout, if save_to_file { b"" } else { BODY });
	if let Some(saved) = saved {
		assert_eq!(saved, BODY);
	}
	assert!(stderr.contains("Connecting to"), "{stderr}");
	assert_eq!(stderr.contains("Resolving"), discovery, "{stderr}");
}

#[tokio::test]
async fn utnp_download_stdout_contains_only_file_bytes() {
	check_output(true, false).await;
}

#[tokio::test]
async fn utnp_download_to_file_keeps_stdout_empty() {
	check_output(true, true).await;
}

#[tokio::test]
async fn direct_download_stdout_contains_only_file_bytes() {
	check_output(false, false).await;
}

#[tokio::test]
async fn direct_download_to_file_keeps_stdout_empty() {
	check_output(false, true).await;
}
