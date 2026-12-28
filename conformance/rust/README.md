# DDP 0.1 Rust conformance suite

Independent, black-box conformance test runner for the Desktop Dictation Protocol (DDP) 0.1 RFC-Draft.

This suite tests any DDP 0.1 Broker strictly over local `AF_UNIX` `SOCK_STREAM` IPC and `$DICTATION_API_HOME/endpoint.json` (RFC §3). It does not import or depend on any protocol implementation. Each test case constructs raw JSON or raw wire bytes, inspects exact responses and event ordering, and maps directly to an RFC section (§2 through §9).

## Directory layout

- `src/png.rs`: RFC 2083 minimal PNG generator, strict RFC 4648 Base64 codec, and §2.3 `icon_png` validator.
- `src/validate.rs`: Strict I-JSON (RFC 7493 duplicate-key and surrogate checking), UTF-8 octet limit checks, ABNF grammar checks, and wire envelope validators.
- `src/schema.rs`: Zero-dependency JSON Schema Draft 2020-12 evaluator for runtime verification against `ddp-*.schema.json`.
- `src/wire.rs`: Raw byte-level NDJSON line reader and writer over `UnixStream`.
- `src/sut.rs`: Endpoint discovery, external SUT hook execution, and distinct-PID child proxy (`--internal-app-proxy`).
- `src/harness.rs`: Test registry types, requirement gating, and CLI reporting.
- `src/tests/`: Standalone test modules organized by RFC section (`s02_types.rs` through `s08_09_security.rs`).
- `src/self_tests.rs`: Offline unit and loopback socket checks runnable with no external Broker.

## Building and running offline checks

On `papa`, build, test, and lint with `nix-unit-ctl` using `path:.`:

```bash
nix-unit-ctl build -C conformance/rust 'path:.#default'
nix-unit-ctl build -C conformance/rust 'path:.#test.check.ddp-conformance'
nix-unit-ctl build -C conformance/rust 'path:.#clippy.allWorkspaceMembers'
```

List all conformance tests or run offline self-checks against the companion schemas:

```bash
ddp-conformance --list
ddp-conformance --self-check --schema-dir ../../schema
```

## Running against an external Broker

Point the runner at an `endpoint.json` file (or set `DICTATION_API_HOME`, or pass `--consumer-sock` and `--provider-sock` directly):

```bash
ddp-conformance \
  --endpoint "$DICTATION_API_HOME/endpoint.json" \
  --schema-dir ../../schema
```

Filter tests by RFC section or substring, or emit JSON output:

```bash
ddp-conformance --section 4 --endpoint "$DICTATION_API_HOME/endpoint.json"
ddp-conformance --filter claim --endpoint "$DICTATION_API_HOME/endpoint.json"
ddp-conformance --json --endpoint "$DICTATION_API_HOME/endpoint.json"
```

Tests whose required hook or timeout flag is omitted are skipped automatically with an explicit skip reason.

### Protocol timeout tests

- `--run-timeouts`: Enables real-clock tests for `STALL_TIMEOUT` (1 s), `FOCUS_QUERY_WINDOW` (2 s), `HELLO_TIMEOUT` (5 s), `START_TIMEOUT` (5 s), `OFFER_TIMEOUT` (5 s), `END_INTENT_TIMEOUT` (5 s), and `DELIVERY_TIMEOUT` (10 s).
- `--run-slow-timeouts`: Implies `--run-timeouts` and also enables `PROVIDER_TIMEOUT` (30 s) and keep-alive endurance past 30 s.

## External SUT control hooks

All hooks are optional shell commands executed as `sh -c '<cmd> "$@"' -- <action> [args...]`.

Exit codes for every hook:

- `0`: Action succeeded.
- `2`: Action is unsupported by this SUT; the test is skipped using the hook's stderr/stdout message.
- Any other non-zero code: Test fails.

### Focus hook (`--focus-cmd` or `DDP_TEST_FOCUS_CMD`)

By default, the runner spawns a lightweight child process (`--internal-app-proxy`) per logical Consumer Application Instance (`app_a`, `app_b`) so the Broker observes distinct OS PIDs via `SO_PEERCRED` while sibling connections inside one instance share the same OS PID. Pass `--no-pid-proxy` to disable child proxies.

Actions passed to `--focus-cmd`:

- `focus <app_slot> <pid>`: Focus the Application Instance for `<app_slot>` (such as `app_a` or `app_b`) with OS process ID `<pid>`.
- `refocus_internal <app_slot> <pid>`: Switch focus between two windows within the same Application Instance `<app_slot>` without triggering a new focus acquisition (optional; exit `2` if unsupported).
- `unfocus`: Clear desktop focus or focus an unrelated window with no DDP connection.

### Policy hook (`--policy-cmd` or `DDP_TEST_POLICY_CMD`)

Actions passed to `--policy-cmd`:

- `reset`: Restore default permissive policy, default `["online", "offline"]` security levels, and clear all provider/app security rules.
- `deny_op <role> <op>`: Reject `<op>` with `not_authorized` for `<role>` (`consumer` or `provider`).
- `deny_end_policy`: Reply `{ "accepted": false, "code": "policy" }` directly to Consumer `end`.
- `set_security_levels <comma_separated>`: Configure the Broker's ordered `security_levels` list (for example, `online,self_hosted,offline,enclave`).
- `set_provider_security <provider_name> <security_level>`: Classify Providers matching `<provider_name>` to `<security_level>`.
- `set_app_security <pid> <min_security>`: Set Broker-enforced minimum security level for OS `<pid>` (empty string clears).

### Broker trigger hook (`--broker-trigger-cmd` or `DDP_TEST_BROKER_TRIGGER_CMD`)

- `trigger`: Trigger a Broker-initiated dictation session (`start_session` with `captured: false`, `features: []`).

### Broker shutdown hook (`--broker-shutdown-cmd` or `DDP_TEST_BROKER_SHUTDOWN_CMD`)

- `shutdown`: Trigger a graceful Broker shutdown so the runner can verify `disconnected(code: "broker_shutdown")` followed by EOF.
