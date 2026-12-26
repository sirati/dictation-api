use dictation_api::{CORE_FEATURES, Provider, ProviderEvent, Transcript};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let features = CORE_FEATURES.iter().map(|s| (*s).to_string()).collect();
    let provider = Provider::connect("Example speech recognizer", features, None)?;
    let session = provider.begin()?;
    loop {
        match provider.next_event(Duration::from_secs(10))? {
            Some(ProviderEvent::TargetUpdated {
                captured, target, ..
            }) => {
                println!(
                    "captured={captured}, recipient={:?}",
                    target.as_ref().map(|a| &a.name)
                );
                if !captured {
                    provider.cancel(&session, None, None)?;
                    break;
                }
                provider.complete(
                    &session,
                    Transcript {
                        text: std::env::args()
                            .nth(1)
                            .unwrap_or_else(|| "Hello from dictation".into()),
                        submit: false,
                        acked_edit_revision: None,
                    },
                )?;
            }
            Some(ProviderEvent::Finished {
                applied, message, ..
            }) => {
                println!("applied={applied}, message={message:?}");
                break;
            }
            Some(ProviderEvent::Ended { code, message, .. }) => {
                println!("ended: {code} ({message:?})");
                break;
            }
            Some(ProviderEvent::Disconnected { code, .. }) => {
                println!("disconnected: {code}");
                break;
            }
            None => return Err("no broker event within ten seconds".into()),
            _ => {}
        }
    }
    Ok(())
}
