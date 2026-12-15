use dictation_broker::core::Core;
use dictation_protocol::*;
fn register(core: &mut Core, id: &str) {
    core.request(
        id,
        Request::RegisterClient {
            processing: true,
            application: Application {
                id: id.into(),
                name: id.into(),
                icon: None,
                process_id: 1,
            },
        },
    )
    .unwrap();
}
fn begin(core: &mut Core) -> String {
    match core
        .request(
            "provider",
            Request::Begin {
                audio: AudioFeatures {
                    level: true,
                    spectrum: false,
                },
            },
        )
        .unwrap()
    {
        Reply::Started { session } => session,
        _ => panic!(),
    }
}
#[test]
fn stale_deactivation_and_focus_changes_preserve_session_recipient() {
    let mut core = Core::default();
    register(&mut core, "a");
    register(&mut core, "b");
    core.request(
        "provider",
        Request::RegisterProvider {
            name: "test".into(),
        },
    )
    .unwrap();
    let Reply::Activated { activation } = core.request("a", Request::Activate).unwrap() else {
        panic!()
    };
    core.request("b", Request::Activate).unwrap();
    core.request("a", Request::Deactivate { activation })
        .unwrap();
    let session = begin(&mut core);
    assert!(matches!(&core.events[0],(id,Event::Offer{..}) if id=="b"));
    core.request("a", Request::Activate).unwrap();
    core.request(
        "b",
        Request::Respond {
            session: session.clone(),
            accept: true,
            audio: AudioFeatures {
                level: true,
                spectrum: true,
            },
        },
    )
    .unwrap();
    assert!(
        matches!(&core.events[1],(_,Event::Ready{application:Some(a),audio,..}) if a.id=="b" && audio.level && !audio.spectrum)
    );
    assert!(
        core.request(
            "a",
            Request::Complete {
                session: session.clone(),
                transcript: Transcript {
                    text: "steal".into(),
                    submit: false
                }
            }
        )
        .is_err()
    );
    core.request(
        "provider",
        Request::Complete {
            session: session.clone(),
            transcript: Transcript {
                text: "original target".into(),
                submit: true,
            },
        },
    )
    .unwrap();
    assert!(
        matches!(&core.events[2],(id,Event::Transcript{transcript,..}) if id=="b" && transcript.submit)
    );
    core.request(
        "b",
        Request::Acknowledge {
            session,
            applied: true,
            error: None,
        },
    )
    .unwrap();
    assert!(matches!(&core.events[3],(id,Event::Finished{applied:true,..}) if id=="provider"));
}
#[test]
fn native_focus_on_unregistered_application_clears_recipient() {
    let mut core = Core::default();
    register(&mut core, "a");
    core.request(
        "provider",
        Request::RegisterProvider {
            name: "test".into(),
        },
    )
    .unwrap();
    core.request("a", Request::Activate).unwrap();
    core.observe_activation(999, "other-window".into());
    begin(&mut core);
    assert!(matches!(
        &core.events[0],
        (
            _,
            Event::Ready {
                application: None,
                ..
            }
        )
    ));
}
#[test]
fn stale_native_deactivation_cannot_clear_new_explicit_focus() {
    let mut core = Core::default();
    register(&mut core, "a");
    register(&mut core, "b");
    core.request(
        "provider",
        Request::RegisterProvider {
            name: "test".into(),
        },
    )
    .unwrap();
    core.observe_activation(1, "old".into());
    core.request("b", Request::Activate).unwrap();
    core.observe_deactivation(1, "old");
    begin(&mut core);
    assert!(matches!(&core.events[0],(id,Event::Offer{..}) if id=="b"));
}

#[test]
fn processing_is_owned_idempotent_and_still_targets_the_original_application() {
    let mut core = Core::default();
    register(&mut core, "a");
    register(&mut core, "b");
    core.request(
        "provider",
        Request::RegisterProvider {
            name: "test".into(),
        },
    )
    .unwrap();
    core.request("a", Request::Activate).unwrap();
    let session = begin(&mut core);
    core.request(
        "a",
        Request::Respond {
            session: session.clone(),
            accept: true,
            audio: AudioFeatures::default(),
        },
    )
    .unwrap();
    core.request("b", Request::Activate).unwrap();
    core.events.clear();
    assert!(
        core.request(
            "b",
            Request::Processing {
                session: session.clone()
            }
        )
        .is_err()
    );
    core.request(
        "provider",
        Request::Processing {
            session: session.clone(),
        },
    )
    .unwrap();
    core.request(
        "provider",
        Request::Processing {
            session: session.clone(),
        },
    )
    .unwrap();
    assert_eq!(
        core.events,
        vec![(
            "a".into(),
            Event::Processing {
                session: session.clone()
            }
        )]
    );
    assert!(
        core.request(
            "provider",
            Request::Audio {
                session: session.clone(),
                frame: AudioFrame {
                    level: None,
                    spectrum: None
                }
            }
        )
        .is_err()
    );
    core.request(
        "provider",
        Request::Complete {
            session: session.clone(),
            transcript: Transcript {
                text: "done".into(),
                submit: false,
            },
        },
    )
    .unwrap();
    assert!(matches!(core.events.last(), Some((id, Event::Transcript { .. })) if id == "a"));
    core.request(
        "provider",
        Request::Cancel {
            session: session.clone(),
        },
    )
    .unwrap();
    assert!(core.events.contains(&(
        "a".into(),
        Event::Cancelled {
            session,
            reason: "cancelled by participant".into()
        }
    )));
}

#[test]
fn legacy_consumers_receive_no_unknown_processing_event() {
    let mut core = Core::default();
    let request = serde_json::from_value(serde_json::json!({"op":"register_client", "application":{"id":"old", "name":"old", "icon":null, "process_id":1}})).unwrap();
    core.request("old", request).unwrap();
    core.request(
        "provider",
        Request::RegisterProvider {
            name: "new provider".into(),
        },
    )
    .unwrap();
    core.request("old", Request::Activate).unwrap();
    let session = begin(&mut core);
    core.request(
        "old",
        Request::Respond {
            session: session.clone(),
            accept: true,
            audio: AudioFeatures::default(),
        },
    )
    .unwrap();
    core.events.clear();
    core.request(
        "provider",
        Request::Processing {
            session: session.clone(),
        },
    )
    .unwrap();
    assert!(core.events.is_empty());
    core.request(
        "provider",
        Request::Complete {
            session,
            transcript: Transcript {
                text: "still compatible".into(),
                submit: false,
            },
        },
    )
    .unwrap();
    assert!(matches!(core.events.as_slice(), [(id, Event::Transcript { .. })] if id == "old"));
}

#[test]
fn next_deadline_tracks_earliest_active_session() {
    let mut core = Core::default();
    assert!(core.next_deadline().is_none());
    register(&mut core, "a");
    register(&mut core, "b");
    core.request(
        "provider",
        Request::RegisterProvider {
            name: "test".into(),
        },
    )
    .unwrap();
    let Reply::Activated { activation } = core.request("a", Request::Activate).unwrap() else {
        panic!()
    };
    core.request("provider", Request::Ping).unwrap();
    core.request("a", Request::Deactivate { activation })
        .unwrap();
    assert!(core.next_deadline().is_none());

    core.request("a", Request::Activate).unwrap();
    let first = begin(&mut core);
    let offer_deadline = core.next_deadline().expect("offer deadline");
    core.events.clear();
    core.expire_at(offer_deadline);
    assert!(matches!(
        core.events.as_slice(),
        [
            (target, Event::Cancelled { session: s1, reason }),
            (provider, Event::Ready { session: s2, application: None, .. }),
        ] if target == "a" && provider == "provider" && s1 == &first && s2 == &first && reason == "offer timed out"
    ));
    let recording_deadline = core.next_deadline().expect("recording deadline");
    assert!(recording_deadline > offer_deadline);

    core.request("b", Request::Activate).unwrap();
    let second = begin(&mut core);
    let second_offer_deadline = core.next_deadline().expect("earlier offer deadline");
    assert!(second_offer_deadline < recording_deadline);

    core.request(
        "b",
        Request::Respond {
            session: second.clone(),
            accept: true,
            audio: AudioFeatures::default(),
        },
    )
    .unwrap();
    let second_recording_deadline = core.next_deadline().expect("second recording deadline");
    assert!(second_recording_deadline > second_offer_deadline);
    assert!(second_recording_deadline < recording_deadline);

    core.request(
        "provider",
        Request::Complete {
            session: second.clone(),
            transcript: Transcript {
                text: "delivered".into(),
                submit: false,
            },
        },
    )
    .unwrap();
    assert!(core.next_deadline().unwrap() < second_recording_deadline);

    core.request(
        "b",
        Request::Acknowledge {
            session: second,
            applied: true,
            error: None,
        },
    )
    .unwrap();
    assert_eq!(core.next_deadline(), Some(recording_deadline));

    core.request("provider", Request::Cancel { session: first })
        .unwrap();
    assert!(core.next_deadline().is_none());
}
