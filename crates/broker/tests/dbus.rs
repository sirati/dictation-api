#![cfg(target_os = "linux")]

use dictation_api::{ApplicationInfo, Consumer, ConsumerEvent};
use dictation_protocol::{
    constants::{PROTOCOL_MAJOR, PROTOCOL_MINOR},
    provider::{BeginReply, ProviderEvent, ProviderRequest},
    types::Transcript,
    wire::{BrokerMessage, encode_command, parse_broker_message, read_frame},
};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use zbus::zvariant::OwnedFd;

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn control_call(sock: &Path, req: Value) {
    let mut stream = UnixStream::connect(sock).unwrap();
    writeln!(stream, "{req}").unwrap();
    stream.flush().unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    let val: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(val["ok"], json!(true), "control request failed: {val}");
}

fn send_provider_cmd(
    stream: &mut UnixStream,
    reader: &mut BufReader<UnixStream>,
    id: u32,
    req: &ProviderRequest,
) -> Value {
    let encoded = encode_command(id, req).unwrap();
    stream.write_all(&encoded).unwrap();
    stream.flush().unwrap();
    loop {
        let frame = read_frame(reader).unwrap().expect("broker reply frame");
        match parse_broker_message(&frame).unwrap() {
            BrokerMessage::Ok { id: rid, ok } if rid == id => return ok,
            BrokerMessage::Error { id: rid, error } if rid == id => {
                panic!("provider command {id} failed: {error}");
            }
            BrokerMessage::Event { .. } => continue,
            other => panic!("unexpected broker message: {other:?}"),
        }
    }
}

fn read_provider_event(reader: &mut BufReader<UnixStream>) -> ProviderEvent {
    let frame = read_frame(reader).unwrap().expect("provider event frame");
    match parse_broker_message(&frame).unwrap() {
        BrokerMessage::Event { payload, .. } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected provider event, got {other:?}"),
    }
}

#[tokio::test]
async fn dbus_fd_bridge_shares_sessions_with_socket_consumers()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::time::timeout(Duration::from_secs(15), scenario()).await?
}

async fn scenario() -> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let config = home.path().join("bus.conf");
    std::fs::write(
        &config,
        format!(
            "<busconfig><type>session</type><listen>unix:tmpdir={}</listen><auth>EXTERNAL</auth><policy context=\"default\"><allow send_destination=\"*\"/><allow receive_sender=\"*\"/><allow own=\"*\"/></policy></busconfig>",
            home.path().display()
        ),
    )?;
    let mut daemon = Process(
        Command::new("dbus-daemon")
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .spawn()?,
    );
    let mut address = String::new();
    BufReader::new(daemon.0.stdout.take().unwrap()).read_line(&mut address)?;

    let control_sock = home.path().join("control.sock");
    let _broker = Process(
        Command::new(
            std::env::var_os("DICTATION_BROKER_EXE")
                .unwrap_or_else(|| env!("CARGO_BIN_EXE_dictation-broker").into()),
        )
        .arg("run")
        .env("DICTATION_API_HOME", home.path())
        .env("DICTATION_API_NO_NATIVE_FOCUS", "1")
        .env("DICTATION_BROKER_TEST_CONTROL_SOCK", &control_sock)
        .env("DBUS_SESSION_BUS_ADDRESS", address.trim())
        .spawn()?,
    );

    let endpoint = home.path().join("endpoint.json");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !endpoint.exists() || !control_sock.exists() {
        assert!(Instant::now() < deadline, "broker startup timed out");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let connection = zbus::connection::Builder::address(address.trim())?
        .build()
        .await?;
    let prov_proxy = zbus::Proxy::new(
        &connection,
        "org.dictationapi.Broker",
        "/org/dictationapi/Broker",
        "org.dictationapi.Provider",
    )
    .await?;
    let cons_proxy = zbus::Proxy::new(
        &connection,
        "org.dictationapi.Broker",
        "/org/dictationapi/Broker",
        "org.dictationapi.Consumer",
    )
    .await?;

    // Wait for D-Bus bridge registration and obtain Provider FD via org.dictationapi.Provider.Connect().
    let prov_fd: OwnedFd = loop {
        match prov_proxy.call::<_, _, OwnedFd>("Connect", &()).await {
            Ok(fd) => break fd,
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => return Err(e.into()),
        }
    };

    // Also verify org.dictationapi.Consumer.Connect() returns a working DDP Consumer FD.
    let cons_fd: OwnedFd = cons_proxy.call("Connect", &()).await?;
    let mut dbus_cons = UnixStream::from(std::os::fd::OwnedFd::from(cons_fd));
    dbus_cons.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut dbus_cons_reader = BufReader::new(dbus_cons.try_clone()?);
    let hello_bytes = encode_command(
        1,
        &dictation_protocol::ConsumerRequest::Hello {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
            application: ApplicationInfo {
                id: "org.test.dbus_consumer".into(),
                name: "D-Bus FD Consumer".into(),
                icon_png: None,
            },
            features: Vec::new(),
            min_security: None,
        },
    )?;
    dbus_cons.write_all(&hello_bytes)?;
    dbus_cons.flush()?;
    let hello_frame = read_frame(&mut dbus_cons_reader)?.expect("dbus consumer hello reply");
    assert!(matches!(
        parse_broker_message(&hello_frame)?,
        BrokerMessage::Ok { id: 1, .. }
    ));
    drop(dbus_cons_reader);
    drop(dbus_cons);

    // Run a full dictation session between the D-Bus-bridged Provider and a Unix-socket Consumer.
    let mut prov_stream = UnixStream::from(std::os::fd::OwnedFd::from(prov_fd));
    prov_stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut prov_reader = BufReader::new(prov_stream.try_clone()?);

    let _ = send_provider_cmd(
        &mut prov_stream,
        &mut prov_reader,
        1,
        &ProviderRequest::Hello {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
            name: "D-Bus FD Provider".into(),
            role: None,
            features: Vec::new(),
        },
    );

    let consumer = Consumer::connect(
        ApplicationInfo {
            id: "org.test.socket_consumer".into(),
            name: "Socket Consumer".into(),
            icon_png: None,
        },
        Vec::new(),
        Some(&endpoint),
    )?;

    control_call(
        &control_sock,
        json!({ "op": "focus", "pid": std::process::id(), "app": "socket" }),
    );

    let begin_ok = send_provider_cmd(&mut prov_stream, &mut prov_reader, 2, &ProviderRequest::Begin);
    let BeginReply { session } = serde_json::from_value(begin_ok)?;

    assert!(matches!(
        consumer.next_event(Duration::from_secs(2))?,
        Some(ConsumerEvent::Offer { session: s, .. }) if s == session
    ));
    consumer.accept(&session, None)?;

    let updated = read_provider_event(&mut prov_reader);
    assert!(matches!(
        updated,
        ProviderEvent::TargetUpdated {
            session: s,
            captured: true,
            target: Some(app),
            ..
        } if s == session && app.id == "org.test.socket_consumer"
    ));

    let _ = send_provider_cmd(
        &mut prov_stream,
        &mut prov_reader,
        3,
        &ProviderRequest::Complete {
            session: session.clone(),
            transcript: Transcript {
                text: "D-Bus FD transcript".into(),
                submit: true,
                acked_edit_revision: None,
            },
            post_process: None,
        },
    );

    assert!(matches!(
        consumer.next_event(Duration::from_secs(2))?,
        Some(ConsumerEvent::Transcript { transcript, .. })
            if transcript.submit && transcript.text == "D-Bus FD transcript"
    ));
    consumer.ack(&session, true, None)?;

    let finished = read_provider_event(&mut prov_reader);
    assert!(matches!(
        finished,
        ProviderEvent::Finished {
            session: s,
            applied: true,
            ..
        } if s == session
    ));

    Ok(())
}
