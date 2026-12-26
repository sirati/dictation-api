//! Minimal receiving Consumer application. Replace the print with insertion into your target.
use dictation_api::{ApplicationInfo, CORE_FEATURES, Consumer, ConsumerEvent};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let features = CORE_FEATURES.iter().map(|s| (*s).to_string()).collect();
    let consumer = Consumer::connect(
        ApplicationInfo {
            id: "org.example.receiver".into(),
            name: "Example receiver".into(),
            icon_png: None,
        },
        features,
        None,
    )?;
    loop {
        match consumer.next_event(Duration::from_secs(1))? {
            Some(ConsumerEvent::Offer { session, .. }) => {
                println!("capture original document and selection for {session}");
                consumer.accept(&session, None)?;
            }
            Some(ConsumerEvent::Transcript {
                session,
                transcript,
            }) => {
                println!("text={:?}, submit={}", transcript.text, transcript.submit);
                consumer.ack(&session, true, None)?;
                break;
            }
            Some(ConsumerEvent::Disconnected { .. }) => break,
            _ => {}
        }
    }
    Ok(())
}
