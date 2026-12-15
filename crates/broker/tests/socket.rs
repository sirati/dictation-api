use dictation_api::{Application, AudioFeatures, Client, Event, Provider};
use std::{
    process::{Child, Command},
    time::{Duration, Instant},
};
struct Broker(Child);
impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn event_client(client: &Client) -> Event {
    client
        .next_event(Duration::from_secs(3))
        .unwrap()
        .expect("client event")
}
fn event_provider(provider: &Provider) -> Event {
    provider
        .next_event(Duration::from_secs(3))
        .unwrap()
        .expect("provider event")
}
#[test]
fn original_recipient_over_authenticated_socket() {
    let home = tempfile::tempdir().unwrap();
    let _broker = Broker(
        Command::new(
            std::env::var_os("DICTATION_BROKER_EXE")
                .unwrap_or_else(|| env!("CARGO_BIN_EXE_dictation-broker").into()),
        )
        .arg("run")
        .env("DICTATION_API_NO_NATIVE_FOCUS", "1")
        .env("DICTATION_API_NO_DBUS", "1")
        .env("DICTATION_API_HOME", home.path())
        .spawn()
        .unwrap(),
    );
    let endpoint = home.path().join("endpoint.json");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !endpoint.exists() {
        assert!(Instant::now() < deadline, "broker startup");
        std::thread::sleep(Duration::from_millis(20));
    }
    let application = |id: &str| Application {
        id: id.into(),
        name: format!("Application {id}"),
        icon: Some("data:image/png;base64,aA==".into()),
        process_id: std::process::id(),
    };
    let a = Client::connect(application("a"), Some(&endpoint)).unwrap();
    let b = Client::connect(application("b"), Some(&endpoint)).unwrap();
    let provider = Provider::connect("Speech engine", Some(&endpoint)).unwrap();
    let stale = a.activate().unwrap();
    b.activate().unwrap();
    a.deactivate(stale).unwrap();
    let session = provider
        .begin(AudioFeatures {
            level: true,
            spectrum: true,
        })
        .unwrap();
    assert!(matches!(event_client(&b),Event::Offer{session:s,..} if s==session));
    assert!(a.next_event(Duration::from_millis(50)).unwrap().is_none());
    a.activate().unwrap();
    b.respond(
        &session,
        true,
        AudioFeatures {
            level: true,
            spectrum: false,
        },
    )
    .unwrap();
    assert!(
        matches!(event_provider(&provider),Event::Ready{application:Some(app),audio,..} if app.id=="b" && app.icon.is_some() && audio.level && !audio.spectrum)
    );
    provider
        .audio(
            &session,
            dictation_api::AudioFrame {
                level: Some(0.4),
                spectrum: None,
            },
        )
        .unwrap();
    assert!(matches!(event_client(&b),Event::Audio{frame,..} if frame.level==Some(0.4)));
    provider.processing(&session).unwrap();
    assert!(matches!(event_client(&b),Event::Processing{session:s} if s==session));
    provider.processing(&session).unwrap();
    assert!(b.next_event(Duration::from_millis(50)).unwrap().is_none());
    provider
        .complete(&session, "captured selection", true)
        .unwrap();
    assert!(
        matches!(event_client(&b),Event::Transcript{transcript,..} if transcript.text=="captured selection" && transcript.submit)
    );
    b.acknowledge(&session, true, None).unwrap();
    assert!(matches!(
        event_provider(&provider),
        Event::Finished { applied: true, .. }
    ));
}

#[test]
fn offer_timeout_expires_without_polling() {
    let home = tempfile::tempdir().unwrap();
    let _broker = Broker(
        Command::new(
            std::env::var_os("DICTATION_BROKER_EXE")
                .unwrap_or_else(|| env!("CARGO_BIN_EXE_dictation-broker").into()),
        )
        .arg("run")
        .env("DICTATION_API_NO_NATIVE_FOCUS", "1")
        .env("DICTATION_API_NO_DBUS", "1")
        .env("DICTATION_API_HOME", home.path())
        .spawn()
        .unwrap(),
    );
    let endpoint = home.path().join("endpoint.json");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !endpoint.exists() {
        assert!(Instant::now() < deadline, "broker startup");
        std::thread::sleep(Duration::from_millis(20));
    }
    let client = Client::connect(
        Application {
            id: "timeout-client".into(),
            name: "Timeout Client".into(),
            icon: None,
            process_id: std::process::id(),
        },
        Some(&endpoint),
    )
    .unwrap();
    let provider = Provider::connect("Speech engine", Some(&endpoint)).unwrap();
    client.activate().unwrap();
    let started = Instant::now();
    let session = provider.begin(AudioFeatures::default()).unwrap();
    assert!(matches!(event_client(&client), Event::Offer { session: s, .. } if s == session));
    let cancelled = client
        .next_event(Duration::from_secs(8))
        .unwrap()
        .expect("offer timeout cancellation");
    let elapsed = started.elapsed();
    assert!(
        matches!(cancelled, Event::Cancelled { session: s, reason } if s == session && reason == "offer timed out")
    );
    let ready = provider
        .next_event(Duration::from_secs(3))
        .unwrap()
        .expect("provider fallback ready");
    assert!(matches!(
        ready,
        Event::Ready {
            session: s,
            application: None,
            ..
        } if s == session
    ));
    assert!(
        elapsed >= Duration::from_millis(4500) && elapsed <= Duration::from_secs(8),
        "unexpected offer timeout duration: {elapsed:?}"
    );
}

#[cfg(target_os = "linux")]
fn total_context_switches(pid: u32) -> u64 {
    let mut total = 0;
    for entry in std::fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
        let status = std::fs::read_to_string(entry.unwrap().path().join("status")).unwrap();
        for line in status.lines() {
            if let Some(value) = line
                .strip_prefix("voluntary_ctxt_switches:")
                .or_else(|| line.strip_prefix("nonvoluntary_ctxt_switches:"))
            {
                total += value.trim().parse::<u64>().unwrap();
            }
        }
    }
    total
}

#[cfg(target_os = "linux")]
#[test]
fn idle_broker_causes_zero_wakeups() {
    let home = tempfile::tempdir().unwrap();
    let broker = Broker(
        Command::new(
            std::env::var_os("DICTATION_BROKER_EXE")
                .unwrap_or_else(|| env!("CARGO_BIN_EXE_dictation-broker").into()),
        )
        .arg("run")
        .env("DICTATION_API_NO_NATIVE_FOCUS", "1")
        .env("DICTATION_API_NO_DBUS", "1")
        .env("DICTATION_API_HOME", home.path())
        .spawn()
        .unwrap(),
    );
    let endpoint = home.path().join("endpoint.json");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !endpoint.exists() {
        assert!(Instant::now() < deadline, "broker startup");
        std::thread::sleep(Duration::from_millis(20));
    }
    let pid = broker.0.id();

    std::thread::sleep(Duration::from_millis(250));
    let before = total_context_switches(pid);
    std::thread::sleep(Duration::from_millis(1200));
    let after = total_context_switches(pid);
    assert_eq!(after, before, "idle broker woke up without connected peers");

    let client = Client::connect(
        Application {
            id: "idle-client".into(),
            name: "Idle Client".into(),
            icon: None,
            process_id: std::process::id(),
        },
        Some(&endpoint),
    )
    .unwrap();
    let provider = Provider::connect("Idle provider", Some(&endpoint)).unwrap();

    std::thread::sleep(Duration::from_millis(250));
    let before = total_context_switches(pid);
    std::thread::sleep(Duration::from_millis(1200));
    let after = total_context_switches(pid);
    assert_eq!(
        after, before,
        "idle broker woke up with connected peers and no active session"
    );

    client.activate().unwrap();
    let session = provider.begin(AudioFeatures::default()).unwrap();
    assert!(matches!(event_client(&client), Event::Offer { session: s, .. } if s == session));
    client
        .respond(&session, true, AudioFeatures::default())
        .unwrap();
    assert!(matches!(event_provider(&provider), Event::Ready { .. }));
    provider.complete(&session, "done", false).unwrap();
    assert!(matches!(event_client(&client), Event::Transcript { .. }));
    client.acknowledge(&session, true, None).unwrap();
    assert!(matches!(
        event_provider(&provider),
        Event::Finished { applied: true, .. }
    ));

    std::thread::sleep(Duration::from_millis(250));
    let before = total_context_switches(pid);
    std::thread::sleep(Duration::from_millis(1200));
    let after = total_context_switches(pid);
    assert_eq!(
        after, before,
        "idle broker woke up after active session completed"
    );
}
