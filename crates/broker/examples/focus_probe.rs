//! Probe native focus without using any test control hooks.
use dictation_api::{ApplicationInfo, Consumer, ConsumerEvent, Provider, ProviderEvent, Transcript};
use std::time::{Duration, Instant};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pid = std::process::id();
    let consumer = Consumer::connect(
        ApplicationInfo {
            id: "org.dictationapi.native_focus_probe".into(),
            name: "Native focus fixture".into(),
            icon_png: None,
        },
        Vec::new(),
        None,
    )?;
    let provider = Provider::connect("Native focus validation", Vec::new(), None)?;
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let session = provider.begin()?;
        if let Some(ConsumerEvent::Offer {
            session: offered, ..
        }) = consumer.next_event(Duration::from_millis(150))?
        {
            if offered != session {
                return Err("unexpected offer".into());
            }
            consumer.accept(&session, None)?;
            let updated = provider.next_event(Duration::from_secs(2))?;
            if !matches!(
                updated,
                Some(ProviderEvent::TargetUpdated { captured: true, .. })
            ) {
                return Err("expected captured target_updated".into());
            }
            provider.complete(
                &session,
                Transcript {
                    text: "native focus transcript".into(),
                    submit: false,
                    acked_edit_revision: None,
                },
            )?;
            if !matches!(
                consumer.next_event(Duration::from_secs(2))?,
                Some(ConsumerEvent::Transcript { .. })
            ) {
                return Err("missing native transcript".into());
            }
            consumer.ack(&session, true, None)?;
            if !matches!(
                provider.next_event(Duration::from_secs(2))?,
                Some(ProviderEvent::Finished { applied: true, .. })
            ) {
                return Err("missing acknowledgement".into());
            }
            println!("native-focus-confirmed pid={pid}");
            return Ok(());
        }
        let _ = provider.next_event(Duration::from_secs(1))?;
        provider.cancel(&session, None, None)?;
        let _ = consumer.next_event(Duration::from_millis(50))?;
    }
    Err("native focus not observed within 20 seconds".into())
}
