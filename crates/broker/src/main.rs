use dictation_api::{ApplicationInfo, Consumer};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref().unwrap_or("run") {
        "run" => {
            let mut policy_path: Option<std::path::PathBuf> = None;
            while let Some(arg) = args.next() {
                if arg == "--policy" {
                    let path = args
                        .next()
                        .ok_or("missing path argument for --policy")?;
                    if path.is_empty() {
                        return Err("missing path argument for --policy".into());
                    }
                    policy_path = Some(std::path::PathBuf::from(path));
                } else if let Some(path) = arg.strip_prefix("--policy=") {
                    if path.is_empty() {
                        return Err("missing path argument for --policy".into());
                    }
                    policy_path = Some(std::path::PathBuf::from(path));
                } else {
                    return Err(format!("unknown argument for run: {arg}").into());
                }
            }
            let home = dictation_api::default_home();
            let policy = dictation_broker::server::load_policy(&home, policy_path.as_deref())?;
            dictation_broker::server::run_with_policy(&home, policy)
        }
        "install" => {
            println!(
                "{}",
                dictation_broker::service::install(args.next().as_deref() != Some("--no-start"))?
                    .display()
            );
            Ok(())
        }
        "uninstall" => dictation_broker::service::uninstall(),
        "status" => {
            let consumer = Consumer::connect(
                ApplicationInfo {
                    id: "org.dictationapi.broker.status".into(),
                    name: "dictation-broker status".into(),
                    icon_png: None,
                },
                Vec::new(),
                None,
            )?;
            let _ = consumer.close();
            println!("running");
            Ok(())
        }
        "endpoint" => {
            println!("{}", dictation_api::default_endpoint().display());
            Ok(())
        }
        _ => Err(
            "usage: dictation-broker [run [--policy <path>]|install [--no-start]|uninstall|status|endpoint]"
                .into(),
        ),
    }
}
