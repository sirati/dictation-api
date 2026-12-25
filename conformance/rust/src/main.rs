//! CLI entry point for the DDP 1.0 black-box conformance runner (`ddp-conformance`).

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use ddp_conformance::harness::{print_list, run_suite};
use ddp_conformance::schema::SchemaSet;
use ddp_conformance::self_tests::run_all_self_checks;
use ddp_conformance::sut::{run_internal_app_proxy, SutConfig};
use ddp_conformance::tests::all_tests;

fn print_usage() {
    println!(
        "\
ddp-conformance — Black-box conformance suite for Desktop Dictation Protocol (DDP) 1.0

USAGE:
  ddp-conformance [OPTIONS]

MODES:
  --list                     List all conformance test cases, RFC sections, and required hooks
  --self-check               Run offline validator, schema, and loopback socket self-checks

FILTERING:
  --filter <substr>          Run/list only tests matching substring (id, section, title, or RFC ref)
  --section <N>              Run/list only tests for RFC section N (e.g. 2, 5.4, 6.3)

SUT CONNECTION:
  --endpoint <path>          Path to endpoint.json (defaults to $DICTATION_API_HOME/endpoint.json)
  --consumer-sock <path>     Override Consumer AF_UNIX socket path
  --provider-sock <path>     Override Provider AF_UNIX socket path
  --schema-dir <dir>         Validate all wire frames against ddp-*.schema.json (or $DDP_SCHEMA_DIR)

SUT CONTROL HOOKS & TIMEOUTS:
  --focus-cmd <cmd>          Focus control hook (or $DDP_TEST_FOCUS_CMD)
  --policy-cmd <cmd>         Policy control hook (or $DDP_TEST_POLICY_CMD)
  --broker-trigger-cmd <cmd> Broker-initiated dictation trigger hook (or $DDP_TEST_BROKER_TRIGGER_CMD)
  --broker-shutdown-cmd <cmd> Graceful Broker shutdown hook (or $DDP_TEST_BROKER_SHUTDOWN_CMD)
  --run-timeouts             Run protocol timeout tests (1 s - 10 s)
  --run-slow-timeouts        Run all timeout tests including PROVIDER_TIMEOUT (>= 30 s)
  --no-pid-proxy             Connect directly without spawning distinct-PID child proxies

OUTPUT:
  --json                     Emit machine-readable JSON test report
  -h, --help                 Show this help message"
    );
}

fn next_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn main() -> ExitCode {
    match real_main() {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}

fn real_main() -> Result<ExitCode, String> {
    let mut args = env::args().skip(1);
    let mut list_mode = false;
    let mut self_check = false;
    let mut json_output = false;
    let mut filter: Option<String> = None;
    let mut section: Option<String> = None;
    let mut endpoint_path: Option<PathBuf> = None;
    let mut consumer_sock: Option<PathBuf> = None;
    let mut provider_sock: Option<PathBuf> = None;
    let mut schema_dir: Option<PathBuf> = env::var("DDP_SCHEMA_DIR").ok().map(PathBuf::from);
    let mut focus_cmd: Option<String> = env::var("DDP_TEST_FOCUS_CMD").ok();
    let mut policy_cmd: Option<String> = env::var("DDP_TEST_POLICY_CMD").ok();
    let mut broker_shutdown_cmd: Option<String> = env::var("DDP_TEST_BROKER_SHUTDOWN_CMD").ok();
    let mut broker_trigger_cmd: Option<String> = env::var("DDP_TEST_BROKER_TRIGGER_CMD").ok();
    let mut run_timeouts = false;
    let mut run_slow_timeouts = false;
    let mut use_distinct_pid_proxy = true;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--internal-app-proxy" => {
                let bridge = PathBuf::from(next_arg(&mut args, "--internal-app-proxy")?);
                let target = PathBuf::from(next_arg(&mut args, "--internal-app-proxy")?);
                run_internal_app_proxy(&bridge, &target)?;
                return Ok(ExitCode::SUCCESS);
            }
            "-h" | "--help" => {
                print_usage();
                return Ok(ExitCode::SUCCESS);
            }
            "--list" => list_mode = true,
            "--self-check" => self_check = true,
            "--json" => json_output = true,
            "--filter" => filter = Some(next_arg(&mut args, "--filter")?),
            "--section" => section = Some(next_arg(&mut args, "--section")?),
            "--endpoint" => endpoint_path = Some(PathBuf::from(next_arg(&mut args, "--endpoint")?)),
            "--consumer-sock" => {
                consumer_sock = Some(PathBuf::from(next_arg(&mut args, "--consumer-sock")?))
            }
            "--provider-sock" => {
                provider_sock = Some(PathBuf::from(next_arg(&mut args, "--provider-sock")?))
            }
            "--schema-dir" => {
                schema_dir = Some(PathBuf::from(next_arg(&mut args, "--schema-dir")?))
            }
            "--focus-cmd" => focus_cmd = Some(next_arg(&mut args, "--focus-cmd")?),
            "--policy-cmd" => policy_cmd = Some(next_arg(&mut args, "--policy-cmd")?),
            "--broker-shutdown-cmd" => {
                broker_shutdown_cmd = Some(next_arg(&mut args, "--broker-shutdown-cmd")?)
            }
            "--broker-trigger-cmd" => {
                broker_trigger_cmd = Some(next_arg(&mut args, "--broker-trigger-cmd")?)
            }
            "--run-timeouts" => run_timeouts = true,
            "--run-slow-timeouts" => {
                run_timeouts = true;
                run_slow_timeouts = true;
            }
            "--no-pid-proxy" => use_distinct_pid_proxy = false,
            other => return Err(format!("unrecognized argument: {other} (try --help)")),
        }
    }

    let cases = all_tests();

    if list_mode {
        print_list(&cases, filter.as_deref(), section.as_deref());
        return Ok(ExitCode::SUCCESS);
    }

    if self_check {
        let report = run_all_self_checks(schema_dir.as_deref(), true);
        println!(
            "Self-check: {} passed, {} failed{}",
            report.passed,
            report.failed.len(),
            schema_dir
                .as_ref()
                .map(|d| format!(" (with schemas from {})", d.display()))
                .unwrap_or_default()
        );
        for (name, err) in &report.failed {
            eprintln!("FAIL  {name}: {err}");
        }
        return Ok(if report.failed.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    let schemas = match schema_dir {
        Some(ref dir) => Some(SchemaSet::load_from_dir(dir)?),
        None => None,
    };

    let cfg = SutConfig {
        endpoint_path,
        consumer_sock,
        provider_sock,
        schemas,
        focus_cmd,
        policy_cmd,
        broker_shutdown_cmd,
        broker_trigger_cmd,
        run_timeouts,
        run_slow_timeouts,
        use_distinct_pid_proxy,
    };

    let summary = run_suite(
        &cases,
        &cfg,
        filter.as_deref(),
        section.as_deref(),
        json_output,
    )?;

    Ok(if summary.failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
