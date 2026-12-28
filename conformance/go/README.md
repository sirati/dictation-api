# Desktop Dictation Protocol (DDP) 0.1 Go conformance suite

An independent, black-box, zero-dependency Go conformance test suite for the Desktop Dictation Protocol 0.1 RFC-Draft. It tests any DDP 0.1 implementation (Rust, Go, C, Python, TypeScript, or others) strictly over `AF_UNIX` `SOCK_STREAM` local IPC and `$DICTATION_API_HOME/endpoint.json`.

## Design

- **Zero external dependencies.** Uses only the Go standard library (`net`, `encoding/json`, `encoding/base64`, `encoding/binary`, `image/png`, `regexp`, `testing`, `flag`, `os/exec`, `bufio`, `unicode/utf8`).
- **No hidden protocol state machine.** `wire.go` reads and writes raw NDJSON lines over Unix sockets and enforces RFC 7493 I-JSON rules (UTF-8, unique object keys at every nesting depth, no unpaired UTF-16 surrogates, no raw CR or control bytes). Every test explicitly sends raw JSON frames and asserts wire responses and events.
- **Real multi-process Application Instances.** Because DDP Brokers authenticate peers with kernel credentials (`SO_PEERCRED` / `SO_PEERPIDFD`), dialing twice from one test process shares one OS PID. `PeerProc` in `sut.go` re-executes the test binary as a transparent raw-byte proxy so distinct test Consumers run under distinct live OS PIDs, while sibling connections dialed through the same `PeerProc` share one PID.
- **Direct RFC traceability.** Test files map one-to-one to `RFC-DRAFT.md` sections, and every test doc comment cites the exact section it verifies.

## Layout

- [wire.go](wire.go): Raw NDJSON framing client (`Conn`), `MAX_FRAME_BYTES` enforcement before UTF-8/JSON decoding, envelope classifier, and strict RFC 7493 I-JSON parser.
- [validate.go](validate.go): Pure-stdlib validators for RFC §2–§8 primitives, ABNF grammars, UTF-8 octet bounds, inline PNG/IHDR checks (plus valid and corrupt PNG builders), `Endpoint`, structured `DictationContext`/`ContextItem`, `VisualizationFrame`, `LiveTranscript`, `LiveTranscriptEdit`, `Transcript`, `ProviderStatus`, `SessionStatus`, `SessionSnapshot`, `TargetBinding`, `process_session`, `finished`, `EndedEvent`, and `DisconnectedEvent`.
- [sut.go](sut.go): Black-box SUT discovery (`endpoint.json` or explicit socket paths), optional focus/policy/broker hooks, and the `PeerProc` distinct-PID subprocess proxy.
- [harness_test.go](harness_test.go): `TestMain`, offline/live mode gating, and transparent command helpers.
- [sec2_types_offline_test.go](sec2_types_offline_test.go): Offline self-tests for §2 types, I-JSON, ABNF, UTF-8 octet bounds, PNG/IHDR `65536` vs `65537` byte boundary, `ContextText`, all RFC JSON examples, and Unix socket proxy loopback.
- [sec2_types_live_test.go](sec2_types_live_test.go): Live Broker tests for §2 (`icon_png`, UTF-8 octet bounds, `FeatureList`, no PIDs on wire).
- [sec3_transport_live_test.go](sec3_transport_live_test.go): Live Broker tests for §3 (`endpoint.json` and `0700`/`0600` permissions, raw framing, `MAX_FRAME_BYTES`, `MAX_JSON_DEPTH`, peer non-command envelopes, duplicate in-flight `id`, async out-of-order replies, response-before-event ordering, slow-consumer queue bounds, graceful shutdown).
- [sec4_versioning_live_test.go](sec4_versioning_live_test.go): Live Broker tests for §4 (pre-`hello` `not_authorized`, duplicate `hello` before payload inspection, `HELLO_TIMEOUT`, missing/non-UInt32 `major` retry, `major != 0` before 0.1 schema check, minor negotiation, unknown properties, open enums, unknown `op`, feature intersection and event suppression, `live_transcript_edit` dependency on `live_transcript`).
- [sec5_lifecycle_live_test.go](sec5_lifecycle_live_test.go): Live Broker tests for §5 (concurrency invariant and `>= 8` overlapping sessions, full 4-phase disconnect matrix, visualization bounds and `<= 30 Hz` throttling, monotonic full-replacement `LiveTranscript`, `live_transcript_edit` validation/relay/claim/asymmetric processor storage, `ProviderStatus` vs `SessionStatus`, per-session `heartbeat` and `STALL_TIMEOUT` / `PROVIDER_TIMEOUT`, empty `Transcript` + `submit` rules, structured `DictationContext` bounds and asymmetric processor storage).
- [sec5_security_levels_live_test.go](sec5_security_levels_live_test.go): Live Broker tests for §5.5, §6.1–§6.3, §7.2, and §7.5 (default and custom ordered `security_levels`, unclassified provider fallback, `set_security`, proactive `begin` rejection and automatic `security_switch`, focus isolation, Broker `app_security` on non-DDP PIDs, reactive `decline(min_security)`, `start`/`query_active`/`claim` security gating, and `"processor"` stage security gating).
- [sec6_consumer_live_test.go](sec6_consumer_live_test.go): Live Broker tests for §6 (`start` focus-before-session-state, conflicts, target retention, `START_TIMEOUT`, `offer`/`accept`/`decline` siblings and fast-`complete` buffering, `query_active`/`active_cleared`/`claim` scoping and anti-probing budgets, `end` direct reply and auto-accept ordering, `ack`, `cancel`, `DELIVERY_TIMEOUT`).
- [sec7_provider_live_test.go](sec7_provider_live_test.go): Live Broker tests for §7 (`begin` conflicts and uncaptured flow, `start_session`/`start_result` and Broker-triggered sessions, `resolve_end` unissued and stale rules, Provider session ownership isolation, `role: "processor"` hello/feature filtering/capture-only rejection, single and chained post-processing pipelines, bypass rules, uncaptured post-processing, fail-safe fallback vs semantic abort and disconnects).
- [sec9_policy_security_live_test.go](sec9_policy_security_live_test.go): Live Broker tests for §1.2, §8, and §9 (policy `not_authorized`, feature denial, omitting `target`, direct `policy` end rejection, `limit_exceeded` on sessions and `hello`).
- [peer_blackbox_test.go](peer_blackbox_test.go): Optional black-box tests for external Provider and Consumer binaries using minimal per-test scripted Unix sockets.

## Running

### Offline mode (default)

With no Broker endpoint configured, offline self-tests run and live Broker tests skip cleanly:

```bash
go test -v -race ./...
```

### Live Broker mode

Point the suite at a running DDP 0.1 Broker via flags or environment variables:

```bash
# Via endpoint.json or $DICTATION_API_HOME
go test -v -count=1 ./... -ddp.endpoint /path/to/dictation-api/endpoint.json

# Or via environment variables
DDP_ENDPOINT=/path/to/endpoint.json \
DDP_TEST_FOCUS_CMD='/path/to/focus-hook.sh' \
DDP_TEST_POLICY_CMD='/path/to/policy-hook.sh' \
go test -v -count=1 ./...
```

Pass `-short` to skip `5 s` timeout tests (`HELLO_TIMEOUT`, `START_TIMEOUT`, `OFFER_TIMEOUT`, `END_INTENT_TIMEOUT`), or `-ddp.slow-timeouts` (`DDP_TEST_SLOW_TIMEOUTS=1`) to include `10 s` (`DELIVERY_TIMEOUT`) and `30 s` (`PROVIDER_TIMEOUT` + keepalive survival) tests.

### Flags and environment variables

| Flag | Environment variable | Purpose |
|---|---|---|
| `-ddp.endpoint` | `DDP_ENDPOINT` or `DICTATION_API_HOME` | Path to `endpoint.json` or its containing runtime directory |
| `-ddp.consumer-sock` | `DDP_CONSUMER_SOCK` | Explicit Consumer `AF_UNIX` socket path |
| `-ddp.provider-sock` | `DDP_PROVIDER_SOCK` | Explicit Provider `AF_UNIX` socket path |
| `-ddp.focus-cmd` | `DDP_TEST_FOCUS_CMD` | External command to switch desktop focus in the SUT Broker |
| `-ddp.policy-cmd` | `DDP_TEST_POLICY_CMD` | External command to toggle Broker policy knobs |
| `-ddp.broker-cmd` | `DDP_TEST_BROKER_CMD` | External command for `trigger_start` and `graceful_shutdown` |
| `-ddp.slow-timeouts` | `DDP_TEST_SLOW_TIMEOUTS=1` | Enable `>= 10 s` timeout tests |
| `-ddp.provider-cmd` | `DDP_TEST_PROVIDER_CMD` | External Provider command for black-box Provider tests |
| `-ddp.consumer-cmd` | `DDP_TEST_CONSUMER_CMD` | External Consumer command for black-box Consumer tests |

## SUT hook contract

Each hook runs via `sh -c "<cmd>"` with environment variables describing the requested action. Exit codes:

- `0`: Action applied and visible to the Broker before exiting.
- `77`: Action unsupported by this SUT; the suite skips only that test cleanly.
- Any other non-zero exit code: Fails the test and prints combined stdout/stderr.

### Focus hook (`DDP_TEST_FOCUS_CMD`)

| `DDP_FOCUS_ACTION` | Variables | Meaning |
|---|---|---|
| `focus` | `DDP_FOCUS_PID`, `DDP_FOCUS_APP` | Move desktop focus to the Application Instance owning `DDP_FOCUS_PID` |
| `clear` | *(empty)* | Move desktop focus to a non-Consumer surface |
| `internal_switch` | `DDP_FOCUS_PID`, `DDP_FOCUS_APP` | Switch between two windows of the same focused Application Instance |
| `group` | `DDP_FOCUS_APP`, `DDP_FOCUS_PIDS` | Group comma-separated PIDs into one Application Instance |

### Policy hook (`DDP_TEST_POLICY_CMD`)

| `DDP_POLICY_ACTION` | Variables | Meaning |
|---|---|---|
| `reset` | *(none)* | Restore default test policy, default `["online", "offline"]` security levels, and clear all security rules (called automatically in `t.Cleanup`) |
| `deny_op` | `DDP_POLICY_OP`, `DDP_POLICY_PID` | Reject `start`, `begin`, `query_active`, or `claim` with `not_authorized` |
| `deny_feature` | `DDP_POLICY_FEATURE` | Omit the named feature from `HelloReply.features` |
| `omit_target` | *(none)* | Omit `target` from Provider `start_session` / `target_updated` events |
| `policy_reject_end` | *(none)* | Reply `{ "accepted": false, "code": "policy" }` directly to Consumer `end` |
| `set_max_sessions` | `DDP_POLICY_VALUE` | Cap concurrent non-terminal sessions |
| `set_max_conns` | `DDP_POLICY_VALUE` | Cap concurrent Consumer connections |
| `set_security_levels` | `DDP_POLICY_VALUE` | Configure comma-separated ordered `security_levels` (e.g. `online,self_hosted,offline,enclave`) |
| `set_provider_security` | `DDP_POLICY_PROVIDER`, `DDP_POLICY_VALUE` | Classify Providers matching `DDP_POLICY_PROVIDER` to `DDP_POLICY_VALUE` |
| `set_app_security` | `DDP_POLICY_PID`, `DDP_POLICY_VALUE` | Set Broker-enforced minimum security level for OS PID (empty clears) |

### Broker hook (`DDP_TEST_BROKER_CMD`)

| `DDP_BROKER_ACTION` | Meaning |
|---|---|
| `trigger_start` | Initiate a Broker-triggered `start_session(captured: false)` |
| `graceful_shutdown` | Shut down a disposable test Broker gracefully (`disconnected(broker_shutdown)`) |
