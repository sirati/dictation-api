# Desktop Dictation Protocol: RFC-Draft

- **Status:** Pre-Implementation RFC-Draft
- **Protocol Version:** 0.1 (`major = 0`, `minor = 1`)
- **Date:** 2026-12-26
- **JSON Schemas (Draft 2020-12):** [`ddp-common.schema.json`](./schema/ddp-common.schema.json), [`ddp-consumer.schema.json`](./schema/ddp-consumer.schema.json), [`ddp-provider.schema.json`](./schema/ddp-provider.schema.json), and index [`ddp.schema.json`](./schema/ddp.schema.json)

## Abstract

The Desktop Dictation Protocol connects speech dictation engines and optional transcript post-processors (Providers) with desktop applications (Consumers) through a per-user Broker over authenticated local IPC. It replaces synthetic global keystrokes and clipboard overwriting with explicit session routing, target retention across focus changes, overlapping background transcription and post-processing, non-reconstructable display telemetry, revisable live partial transcripts, structured application context, operational status and stall reporting, provider-confirmed end-of-dictation intent, and focus-gated cross-application session transfer.

Consumers and Providers speak separate protocols over separate local endpoints and meet at a narrow shared relay model. The Broker's sole responsibility in this specification is brokering dictation sessions between Providers and Consumers.

## Table of contents

1. [Introduction](#1-introduction)
2. [Conventions, terminology, and common types](#2-conventions-terminology-and-common-types)
3. [Transport, discovery, and wire framing](#3-transport-discovery-and-wire-framing)
4. [Versioning, forward compatibility, and extensions](#4-versioning-forward-compatibility-and-extensions)
5. [Session lifecycle and shared relay](#5-session-lifecycle-and-shared-relay)
6. [Consumer protocol](#6-consumer-protocol)
7. [Provider protocol](#7-provider-protocol)
8. [Errors, bounds, and timeouts](#8-errors-bounds-and-timeouts)
9. [Security and privacy considerations](#9-security-and-privacy-considerations)
10. [References](#10-references)
- [Appendix A. Informative platform guidance](#appendix-a-informative-platform-guidance)

---

## 1. Introduction

### 1.1. Overview, roles, and architecture

*This section is non-normative.*

Desktop dictation tools usually deliver speech by injecting global keyboard events or overwriting the system clipboard. That breaks whenever the user switches windows during a long dictation or slow upload, prevents applications from showing inline recording indicators or live previews, gives applications no way to signal "finish transcribing" versus "cancel", and conflicts with display servers that block background keystroke injection.

This protocol defines three roles:

- **Broker:** A per-user intermediary that authenticates local peers, tracks desktop focus, arbitrates active capture, monitors Provider liveness, and relays session data.
- **Consumer:** A desktop application (editor, terminal, chat client, or browser) that receives dictated text into a retained local target over the Consumer endpoint.
- **Provider:** A speech capture/recognition engine (`role: "capture"`, default) or an independent transcript post-processing engine (`role: "processor"`, such as a language cleanup or formatting model) connected over the Provider endpoint.

```text
+------------------+                           +------------------+
|     Provider     |                           |     Consumer     |
|  (Speech Engine) |                           |  (Desktop App)   |
+--------+---------+                           +--------+---------+
         |                                              |
         | Provider Endpoint          Consumer Endpoint |
         | (Provider Protocol)      (Consumer Protocol) |
         |                                              |
         |                +------------+                |
         +<-------------->|   Broker   |<-------------->+
                          |  (Relay)   |
                          +------------+

                 Figure 1: Protocol Architecture
```

Schema filenames use the `ddp-` prefix; this protocol is unrelated to the Direct Data Placement protocol of RFC 5041.

### 1.2. Scope and policy boundaries

The Broker may run as a standalone per-user daemon or be embedded inside a display compositor. The following concerns are local deployment policy outside this wire specification:

- How the Broker observes desktop focus and groups OS processes into Application Instances.
- How the OS or compositor grants microphone access or global hotkeys to a Provider.
- How the desktop environment renders system-level dictation indicators.
- Which operations (`start`, `begin`, `query_active`, `claim`) local policy permits per peer, the ordered list of Provider security levels and how each Provider is classified (Section 5.5), how the Broker selects capture Providers and chains zero or more post-processing Providers, and local caps on concurrent sessions.

A stricter Broker (such as a compositor) enforces policy through standard wire mechanisms: rejecting disallowed operations with `not_authorized`, classifying Providers on an ordered security scale and enforcing Consumer security floors (`insufficient_security`), declining optional features such as `"context"` during `hello`, omitting optional `target` metadata from Provider events, or directly replying `{ "accepted": false, "code": "policy" }` to Consumer `end`.

---

## 2. Conventions, terminology, and common types

### 2.1. Conformance keywords and notation

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

Syntax rules use ABNF [RFC5234]. Base64 refers to the standard alphabet in Section 4 of [RFC4648]. All wire messages MUST be valid Internet JSON (I-JSON) [RFC7493], a strict UTF-8 [RFC3629] subset of [RFC8259] requiring unique object member names and forbidding unpaired UTF-16 surrogates. All property names and string values are case sensitive.

On the wire, each message is one single-line JSON object terminated by Line Feed (`%x0A`). Examples in this document use multi-line formatting for readability. Property notations use `T[]` for arrays and `A|B` for unions; omitting an optional property has the same meaning as `null` (when permitted) or the documented default.

### 2.2. Terminology

- **Application Instance:** An OS- or compositor-verified equivalence class of one or more OS processes belonging to one running application (Section 3.4).
- **Captured Session:** A session bound to one owning Consumer (`target != null`).
- **Uncaptured Session:** A session bound to no Consumer (`target == null`).
- **Pending Offer:** An active `offer` sent at session start to one or more Consumer connections in the focused Application Instance, awaiting `accept`, `decline`, or `OFFER_TIMEOUT`.
- **Target Retention:** Once a session is offered or started for a Consumer, subsequent focus changes do not re-route or expire it; ownership changes only on explicit `claim` or termination.
- **Fail-Closed Delivery:** Once a session has been marked `captured: true`, the Provider MUST NOT fall back to global keystroke injection or clipboard pasting upon any cancellation, timeout, disconnect, or `applied: false` result.

### 2.3. Primitive data types and application metadata

- **`UInt32`**: Integer in `0..=4294967295`.
- **`PositiveSafeInt`**: Integer in `1..=9007199254740991` (`2^53 - 1`, exact IEEE 754 binary64 range per Section 6 of [RFC8259]).
- **`NormalizedUnit`**: Finite JSON number in `0.0..=1.0`.
- **`NonEmptyIdentifier`**: UTF-8 string of `1..=256` octets with no ASCII control characters (`%x00-1F`, `%x7F`).
- **`SessionId`**: Broker-assigned opaque UTF-8 string of `1..=128` octets with no ASCII control characters, not reused immediately.
- **`DiagnosticMessage`**: UTF-8 string of `1..=256` octets with no ASCII control characters. Peers MUST NOT parse `message` for control flow.
- **`OpenCode`**: Lowercase ASCII snake_case string of `1..=64` octets (`open-code`).
- **`ExtensionId`**: Collision-resistant versioned extension identifier of at most `128` ASCII octets (`ext-id`).
- **`FeatureId`**: Either an `OpenCode` or an `ExtensionId`.
- **`FeatureList`**: Array (`FeatureId[]`) of at most `64` unique entries.

```abnf
open-code  = lc-alpha *( lc-alpha / DIGIT / "_" )
feature-id = open-code / ext-id
ext-id     = ext-label 1*( "." ext-label ) "@" ext-major
ext-label  = ALPHA *( ALPHA / DIGIT / "-" / "_" )
ext-major  = %x31-39 *8DIGIT ; integer 1..=999999999
lc-alpha   = %x61-7A
```

#### Application metadata (`ApplicationInfo`)

Supplied by Consumers on `hello`:

- **`id`** (`NonEmptyIdentifier`, REQUIRED): Stable application identifier (for example, desktop entry ID or bundle ID).
- **`name`** (`NonEmptyIdentifier`, REQUIRED): Human-readable application name.
- **`icon_png`** (`String|null`, OPTIONAL, default `null`): Standard Base64 (no whitespace, `4..=87384` chars) encoding a self-contained PNG image [RFC2083].

On `hello` with a non-null `icon_png`, the Broker MUST decode it and verify decoded length `<= 65536` octets, the 8-octet PNG signature (`89 50 4E 47 0D 0A 1A 0A`), first chunk length `13` and type `IHDR`, and big-endian `uint32` width and height both in `1..=256` pixels, rejecting any violation with `invalid_argument`. Paths, URIs, URLs, vector formats such as SVG, and OS process IDs are forbidden in `ApplicationInfo`. The Broker MUST NEVER transmit a Consumer's OS PID to a Provider.

### 2.4. Machine-readable schemas

The companion JSON Schema Draft 2020-12 [JSON-SCHEMA] files listed in the header formally define all legal wire frames and nested objects. Because JSON Schema `maxLength` counts Unicode code points rather than UTF-8 octets, implementations MUST also enforce exact UTF-8 octet limits on bounded strings and `MAX_FRAME_BYTES` on full wire frames.

---

## 3. Transport, discovery, and wire framing

### 3.1. Local IPC endpoints and OS peer authentication

The protocol runs exclusively over OS-credentialed local stream transports. Loopback TCP is excluded because it cannot provide kernel-verified peer process identity. The Broker exposes a separate Consumer endpoint and Provider endpoint so sandboxes can expose only the Consumer endpoint to untrusted desktop applications.

| Platform | Stream Transport | User Isolation | Kernel Peer Credentials |
|---|---|---|---|
| Linux / BSD | `AF_UNIX` `SOCK_STREAM` | Dir `0700`, socket `0600`, UID check | `SO_PEERPIDFD` or `SO_PEERCRED` |
| macOS | `AF_UNIX` `SOCK_STREAM` | Dir `0700`, socket `0600`, UID check | `LOCAL_PEERTOKEN` or `LOCAL_PEERPID` and `getpeereid` |
| Windows | Named Pipe (`\\.\pipe\...`) | DACL restricted to current user SID | `GetNamedPipeClientProcessId` and process start time |

Upon accepting a connection, the Broker MUST verify same-user identity before reading bytes and record kernel-verified host process identity (PID-reuse-safe handle or start time where available). Peers MUST NOT self-report PIDs.

### 3.2. Endpoint discovery

The Broker owns a per-user runtime directory selected by `DICTATION_API_HOME`, defaulting to `$XDG_RUNTIME_DIR/dictation-api` (falling back to `$XDG_DATA_HOME/dictation-api` or `$HOME/.local/share/dictation-api`) on Linux/BSD, `$HOME/Library/Caches/dictation-api` on macOS (within the 104-octet `sun_path` limit), or `%LOCALAPPDATA%\dictation-api` on Windows. On Unix, the directory MUST be user-owned with mode `0700` and protected by an exclusive advisory lock while the Broker runs.

The Broker atomically writes `$DICTATION_API_HOME/endpoint.json` (`0600` on Unix) containing `major` (`0`), `minor` (`UInt32`), `transport` (`"unix"` or `"named_pipe"`), and at least one non-null endpoint path in `consumer` or `provider` (`1..=4096` octets, no control characters; starting with `/` for `"unix"` or `\\.\pipe\` for `"named_pipe"`). Sandboxed deployments MAY omit whichever endpoint the peer cannot access.

```json
{
  "major": 0,
  "minor": 1,
  "transport": "unix",
  "consumer": "/run/user/1000/dictation-api/consumer.sock",
  "provider": "/run/user/1000/dictation-api/provider.sock"
}
```

```json
{
  "major": 0,
  "minor": 1,
  "transport": "named_pipe",
  "consumer": "\\\\.\\pipe\\dictation-api-S-1-5-21-1234567890-1001-consumer",
  "provider": "\\\\.\\pipe\\dictation-api-S-1-5-21-1234567890-1001-provider"
}
```

### 3.3. Optional Linux D-Bus file descriptor bridge

On Linux, a Broker MAY expose session D-Bus interfaces `org.dictationapi.Consumer` and `org.dictationapi.Provider` at `/org/dictationapi/Broker`, each with one method `Connect() -> (h unix_fd)`. The Broker authenticates the caller via `org.freedesktop.DBus.GetConnectionCredentials`, creates an `AF_UNIX` socket pair, binds the verified Application Instance from D-Bus credentials to the Broker end (ignoring `SO_PEERCRED` on the pair, which would report the Broker's own PID), and returns the peer descriptor for standard NDJSON framing.

### 3.4. Application instances and multi-process applications

Desktop applications frequently span multiple OS processes (main window, renderers, helpers). The Broker groups processes into **Application Instances** (Appendix A). Multi-process applications outside OS-isolated bundles MAY connect from their window-owning process and pass the descriptor to a helper (`SCM_RIGHTS` on Unix, `DuplicateHandle` on Windows), preserving connect-time kernel credentials. All connections in one Application Instance share a single focus identity and focus-acquisition anti-probing budget (Section 6.3).

### 3.5. NDJSON framing, envelopes, ordering, and tear-down

```abnf
peer-stream   = hello-frame *( frame )   ; peer to Broker
broker-stream = *( frame )               ; Broker to peer
hello-frame   = frame                    ; op MUST be "hello"
frame         = 1*frame-octet LF         ; <= 1048576 octets total
frame-octet   = %x09 / %x20-FF           ; no CR (%x0D) or LF (%x0A)
LF            = %x0A
```

Recipients MUST split frames on raw `%x0A` octets and enforce `MAX_FRAME_BYTES` (`1048576` octets including `LF`) **before** UTF-8 decoding or JSON parsing to prevent frame-boundary smuggling through malformed UTF-8. Each frame MUST then decode as valid UTF-8 without raw `%x0D` and parse as one I-JSON object. Any framing error closes the connection immediately (the Broker MAY send `disconnected(code: "protocol_error")` first).

Every frame uses one of four mutually exclusive flat shapes:

- **Command (peer to Broker):** `{ "id": UInt32, "op": String, ... }`. Any peer-sent frame that lacks a `UInt32` `id` or `String` `op`, includes response or event envelope keys (`ok`, `error`, `event`), or reuses an `id` with a reply still in flight is a protocol error and closes the connection immediately (optionally preceded by `disconnected(code: "protocol_error")`).
- **Success response (Broker to peer):** `{ "id": UInt32, "ok": Object }`.
- **Error response (Broker to peer):** `{ "id": UInt32, "error": { "code": OpenCode, "message": DiagnosticMessage } }`.
- **Event (Broker to peer):** `{ "event": String, ... }` (no `id`, `op`, `ok`, or `error`).

```json
{ "id": 1, "op": "query_active" }
```

```json
{ "id": 1, "ok": { "active": true } }
```

```json
{ "id": 2, "error": { "code": "other_dictation_active", "message": "Another dictation is capturing." } }
```

```json
{ "event": "active_cleared" }
```

The Broker initiates inbound command processing on a connection in FIFO order. Because `start` and `end` wait asynchronously for the Provider, replies on a connection MAY complete out of order if the peer pipelines commands; peers correlate replies by `id`. Outbound events remain FIFO relative to Broker state transitions, and the response to any state-mutating request MUST be enqueued before events caused by that request on the same connection.

The Broker MUST bound per-connection outbound queues. An undelivered `visualization`, `live_transcript`, `live_transcript_edit`, or `context` event MAY be replaced by a newer update for the same session. When `target_updated` is enqueued on `claim`, the Broker MUST drop any undelivered `context` or `live_transcript_edit` event for that session from the prior owner. Control and lifecycle events MUST NEVER be dropped; if a peer fails to drain its queue, the Broker closes the connection (optionally sending `disconnected(code: "slow_consumer")` first). On any deliberate close after writing a final frame, the Broker SHOULD flush and half-close the write side before closing the descriptor completely.

---

## 4. Versioning, forward compatibility, and extensions

Peers implementing different minor versions within `major == 0` MUST interoperate without synchronized upgrades.

### 4.1. Handshake and minor version negotiation

The first command on every connection MUST have `"op": "hello"` and arrive within `HELLO_TIMEOUT` (`5 s`), or the Broker closes the connection. Any other command before a successful `hello` fails with `not_authorized`; a duplicate `hello` after success fails with `invalid_state` before inspecting its payload. If `hello` fails with `invalid_argument`, the connection stays open until `HELLO_TIMEOUT`; if it fails with `limit_exceeded`, the Broker closes the connection after replying.

Before applying the 0.1 schema to an initial `hello`, the Broker MUST inspect `hello.major`. If `major` is missing or not a `UInt32`, it replies `ApiError(code: "invalid_argument")` and leaves the connection open until `HELLO_TIMEOUT`. If `major` is a `UInt32` other than `0`, it MUST reply `ApiError(code: "unsupported_version")` and close the connection. Otherwise it negotiates `effective_minor = min(broker_minor, peer_minor)` and returns `{ "major": 0, "minor": effective_minor, "features": [...] }`.

### 4.2. Forward-compatibility rules

Within `major == 0`, all implementations MUST follow four rules:

1. **Ignore unknown object properties:** Decoders MUST ignore unrecognized properties on every JSON object. Optional properties added in `0.x` MUST have deterministic defaults when omitted.
2. **Open enumerations:** `StatusState`, `SessionStatus.code`, `DictationContext.field_kind`, `DictationContext.language`, `ContextItem.kind`, `StartSession.reason`, `EndReply.code`, `EndedEvent.code`, `DisconnectedEvent.code`, and `ApiError.code` are open `OpenCode` strings. Decoders MUST NOT reject unknown values: treat unknown `DictationContext.field_kind` as generic plain text, ignore unknown `DictationContext.language`, treat unknown `ContextItem.kind` as generic reference text (`"reference"`), ignore unknown `StartSession.reason`, treat unknown `EndReply.code` as rejection, treat unknown `StatusState` or `SessionStatus.code` generically while preserving `phase` and `stalled`, treat unknown `EndedEvent.code` as session termination (discarding previews), and treat unknown `ApiError.code` as command failure without disconnecting. Security levels (`security_levels`, `security_level`, `min_security`) are Broker-defined `OpenCode` values whose ordering is announced in `HelloReply.security_levels` (Section 5.5); Consumers MUST NOT guess unknown levels, and the Broker MUST fail closed (`invalid_argument`) on any `min_security` not in `security_levels`.
3. **Unknown operations:** After `hello`, an unrecognized `op` MUST fail with `ApiError(code: "unsupported_operation")` while leaving the connection open.
4. **Capability-gated events:** The Broker MUST NOT emit events gated by unnegotiated features or extensions; as defense in depth, peers SHOULD ignore unrecognized `event` names.

### 4.3. Optional features and extensions

All optional behavior is negotiated once during `hello` via `features` (`FeatureList`):

- **Core optional features (`OpenCode`):**
  - `"visualization"`: Display-only animation telemetry (`VisualizationFrame`).
  - `"live_transcript"`: Revisable partial transcripts (`LiveTranscript`).
  - `"live_transcript_edit"`: Consumer-to-Provider live edits of an active partial transcript (`LiveTranscriptEdit`); requires `"live_transcript"` (Brokers MUST NOT negotiate `"live_transcript_edit"` unless `"live_transcript"` is also negotiated on that connection).
  - `"end_intent"`: Provider-confirmed non-optimistic Consumer `end`.
  - `"context"`: Consumer-supplied input and view context (`DictationContext`).
- **Versioned extensions (`ExtensionId`):** Reverse-DNS identifiers `<reverse-dns>.<name>@<major>` (for example, `org.example.word_timestamps@1`). Breaking changes increment `@<major>`.

Standard Version 0.1 operations (`start`, `begin`, `query_active`, `claim`, `target_updated`) are governed by Broker policy (`not_authorized` when restricted), not `features`.

During `hello`, each peer advertises supported `features` and the Broker replies with the subset it implements and permits (`consumer_features` or `provider_features`). Brokers MUST NOT advertise extensions they do not implement, MUST NOT grant `"live_transcript_edit"` without `"live_transcript"`, and MUST NOT grant capture-only features (`"visualization"`, `"end_intent"`) to a `"processor"` Provider. For any session:

- When `captured == true`, active capture-stage features are `capture_provider_features ∩ consumer_features`, and active processor-stage features on `process_session` (or `target_updated` sent to a processor) are `processor_features ∩ consumer_features ∩ { "live_transcript", "live_transcript_edit", "context" }` (plus any Broker-implemented extensions valid in `Processing`).
- When `captured == false`, Provider session events (`start_session`, `target_updated`, `process_session`) carry `features: []`. (Each Consumer `offer` carries `capture_provider_features ∩ consumer_features` for that offered connection.)

Extensions define collision-resistant property names (prefixed with their namespace or `ExtensionId`), new `op` values, or new `event` values, and MUST NOT be used unless negotiated. Extensions MUST NOT add fields to `query_active`, its reply, `active_cleared`, or `disconnected`.

---

## 5. Session lifecycle and shared relay

### 5.1. Concurrency rule and session state variables

The Broker enforces **at most one capturing session** (in `Starting` or `Capturing`) across the entire Broker at a time, reflecting the single active microphone stream. Once capture finishes and a session moves to `Processing` or `Delivering`, a new session may immediately enter `Starting` or `Capturing` (from the same or another Consumer or Provider) while earlier sessions finish transcribing or delivering concurrently, up to local Broker resource limits (`limit_exceeded`).

For each non-terminal session, the Broker maintains:

| Variable | Type | Meaning |
|---|---|---|
| `id` | `SessionId` | Unique identifier assigned at creation |
| `capture_provider` | Capture Provider connection | Speech engine owning capture, initial recognition, and final `finished` outcome |
| `active_stage` | Provider connection | Provider currently active on the session (`capture_provider` during `Starting`/`Capturing`/initial `Processing`, or the active `"processor"` Provider during post-processing) |
| `remaining_processors` | List of Processor connections | Ordered remaining `"processor"` stages selected by Broker policy after capture `complete` |
| `stage_transcript` | `Transcript \| null` | Last completed stage's `Transcript` (fallback input while a `"processor"` stage runs) |
| `phase` | `Starting \| Capturing \| Processing \| Delivering` | Current lifecycle phase |
| `target` | Consumer connection or `null` | Owning Consumer (`captured = (target != null)`) |
| `pending_offers` | Set of Consumer connections | Unanswered connections for initial `offer` |
| `pending_transcript` | `Transcript \| null` | Final transcript buffered if delivery begins during `pending_offers` |
| `status` | `SessionStatus` | Current operational status (initialized on entering `Capturing` to `{ phase: "capturing", state: "ok", stalled: false }`) |
| `latest_transcript` | `LiveTranscript \| null` | Most recent valid live preview (for `accept` and `claim` snapshots; tracks `last_revision`) |
| `latest_live_edit` | `LiveTranscriptEdit \| null` | Most recent valid Consumer live transcript edit (stored whenever `consumer_features` includes `"live_transcript_edit"`, cleared on `claim`; tracks monotonic `last_edit_revision`) |
| `latest_context` | `DictationContext \| null` | Most recent valid Consumer-supplied context snapshot (stored whenever `consumer_features` includes `"context"`, so downstream `"processor"` stages receive it even if `capture_provider` did not negotiate `"context"`) |
| `pending_end` | `{ consumer_cmd_id, request_id, deadline } \| null` | Unresolved Consumer `end` command, if any |
| `last_request_id` | Integer (`0..=2^53-1`) | Highest `request_id` issued for `end_requested` (initially `0`) |
| `min_security` | `OpenCode \| null` | Effective minimum security level required for this session (gating Provider selection and downstream `"processor"` stages; Section 5.5) |

### 5.2. State machine and disconnect matrix

```text
  === Exclusive per Broker: at most 1 session in Starting/Capturing ===
  Consumer start / Broker trigger          Provider begin
                |                                 |
                v                                 |
          +-----------+                           |
          | Starting  | (START_TIMEOUT: 5 s)      |
          +-----+-----+                           |
                | start_result(accepted=true)     |
                +----------------+----------------+
                                 v
                          +-------------+
                          |  Capturing  | (pending_offers optional)
                          +------+------+<-- visualization, status,
                                 |           live_transcript, context,
                                 |           heartbeat, end, claim
                                 | status(phase="processing")
                                 | OR resolve_end(accepted=true)
  === Concurrent per Broker: 0..N in Processing / Delivering ========
                                 v
                          +-------------+
                          | Processing  |<-- live_transcript, status,
                          +------+------+    context, heartbeat
                                 |           (optional 0..N processor
                                 |            stages via process_session)
                                 | final complete (also valid from Capturing;
                                 | buffers if pending_offers non-empty;
                                 | uncaptured & no offers -> Terminated)
                                 v
                          +-------------+
                          | Delivering  | (OFFER_TIMEOUT if offers left,
                          +------+------+  then DELIVERY_TIMEOUT: 10 s)
                                 | ack / timeout / Consumer disconnect
                                 v
                           [ Terminated ]

  cancel (in Capturing/Processing), peer disconnects (table below),
  or PROVIDER_TIMEOUT (30 s without active-stage Provider activity in
  Capturing or Processing) terminate a session directly (a processor
  stage timeout or disconnect falls back to stage_transcript; Section 7.5).

              Figure 2: Session Lifecycle State Machine
```

Once captured (`target != null`), a session NEVER reverts to uncaptured (`target == null`). Offer resolution (`pending_offers`) runs orthogonally to `phase`: entering `Capturing` immediately on `begin` lets Providers stream updates while the Consumer answers `offer`, and buffering `complete` during `pending_offers` keeps short dictations from racing offer acceptance.

#### Peer disconnect matrix (applied per affected session)

| Phase | Owning Consumer Disconnects | Capture Provider Disconnects | Active Processor Disconnects |
|---|---|---|---|
| `Starting` | Abort session; emit `ended(consumer_disconnected)` to Capture Provider | Abort session; reply `provider_unavailable` to pending `start` | *(not applicable)* |
| `Capturing` / `Processing` (captured, capture stage) | Abort session (fail-closed); emit `ended(consumer_disconnected)` to Capture Provider | Abort session; reply `invalid_state` to any pending `end`; emit `ended(provider_disconnected)` to Consumer | *(not applicable)* |
| `Processing` (post-processing stage) | Abort session (fail-closed); emit `ended(consumer_disconnected)` to Active Processor and Capture Provider | If `target != null` or `pending_offers` non-empty, keep session running so post-processing delivers to Consumer; if uncaptured with no offers, abort and emit `ended(provider_disconnected)` to Active Processor | Fall back to `stage_transcript` and advance to the next processor or `Delivering`/uncaptured `finished` |
| `Capturing` / `Processing` (uncaptured, capture stage) | Remove from `pending_offers`; if last pending offer, emit `target_updated(captured: false, features: [])` | Abort session; emit `ended(provider_disconnected)` to remaining `pending_offers` | *(not applicable)* |
| `Delivering` | If `target`: terminate and emit `finished(applied: false)` to Capture Provider. If in `pending_offers`: remove; if last offer, terminate and emit `finished(applied: false)` | Keep session in `Delivering` until offer/delivery resolves (Broker already holds final transcript) | *(not applicable)* |

### 5.3. Core protocol flows

```text
  Consumer                      Broker                      Provider
     |                             |                             |
  1. |--- start ------------------>| (Starting)                  |
  2. |                             |--- start_session ---------->|
  3. |                             |<-- start_result(true) ------|
  4. |<-- ok: SessionSnapshot -----| (Capturing)                 |
  5. |                             |<-- visualization / status --|
  6. |<-- relayed updates ---------|    live_transcript, heartbeat |
  7. |                             |<-- complete ----------------|
  8. |<-- transcript --------------| (Delivering)                |
  9. |--- ack(applied=true) ------>|                             |
 10. |                             |--- finished(true) --------->|
     +                             +                             +

         Figure 3: Consumer-Initiated Start and Delivery
```

```text
  Consumer                      Broker                      Provider
     |                             |                             |
  1. |                             |<-- begin -------------------|
  2. |<-- offer -------------------|--- ok: { session } -------->|
     |                             | (Capturing, offer pending)  |
  3. |                             |<-- visualization / status --|
  4. |--- accept ----------------->|    (cached while offered)   |
  5. |<-- ok: SessionSnapshot -----|                             |
  6. |                             |--- target_updated(true) --->|
     +                             +                             +

         Figure 4: Provider-Initiated Session and Offer
```

```text
  Consumer A                Broker                    Consumer B
     | (owns s1, Capturing)    |                           |
  1. |                         |<-- query_active ----------| (gains
  2. |                         |--- ok: { active: true } ->|  focus)
  3. |                         |<-- start -----------------|
  4. |                         |--- error (conflict) ----->|
  5. |                         |<-- claim -----------------| (user
  6. |<-- ended(transferred) --|                           |  clicks)
  7. |                         |--- ok: SessionSnapshot -->|
     +                         +                           +

       Figure 5: Discovery, Conflict Rejection, and Transfer
```

### 5.4. Shared relay payloads and rules

#### 5.4.1. Display visualization (`VisualizationFrame`)

Visualization frames drive UI animations only. Providers MUST NOT send raw audio, PCM samples, phase data, pitch tracks, MFCCs, or spectra capable of reconstructing speech.

- **`level`** (`NormalizedUnit`, REQUIRED): Smoothed amplitude envelope in `0.0..=1.0`.
- **`bands`** (`NormalizedUnit[]|null`, OPTIONAL): `1..=16` heavily smoothed, coarse, log-spaced energy bands from low to high frequency.

Providers SHOULD send frames at 15 to 30 Hz. The Broker rejects out-of-range values or band counts outside `1..=16` with `invalid_argument`, and coalesces/throttles outbound frames to at most `30 Hz` per session.

```json
{ "level": 0.42, "bands": [0.18, 0.35, 0.54, 0.41, 0.22, 0.10] }
```

#### 5.4.2. Live partial transcripts (`LiveTranscript`) and live edits (`LiveTranscriptEdit`)

Non-authoritative full-snapshot preview updates during `Capturing` and `Processing`:

- **`revision`** (`PositiveSafeInt`, REQUIRED): Strictly increasing per session starting at `1` (`revision <= last_revision` fails with `invalid_argument`).
- **`stable`** (`String`, REQUIRED): Higher-confidence prefix for display styling (may be `""`).
- **`tentative`** (`String`, REQUIRED): Lower-confidence trailing hypothesis for display styling (may be `""`).
- **`acked_edit_revision`** (`NonNegativeSafeInt|null`, OPTIONAL): Highest Consumer `edit_revision` already incorporated into this preview (`0` or omitted when none). If non-null and greater than the session's `last_edit_revision`, fails with `invalid_argument`.

Each `LiveTranscript` completely replaces the session's previous preview (`stable + tentative`, with no implicit whitespace added). A higher `revision` MAY rewrite, shorten, or clear **any** text sent in earlier revisions, including text previously sent in `stable` (for example, after punctuation, capitalization, homophone correction, or second-pass rescoring). `stable` and `tentative` are visual-confidence styling hints only (for example, normal contrast versus muted text); neither is append-only or immutable. Consumers MUST keep the entire live preview provisional and replaceable until final `transcript` arrives. Sending empty strings for both fields with a higher `revision` clears the preview; `ended` discards it without committing.

When `"live_transcript_edit"` is negotiated, a Consumer MAY allow the user to edit the active live preview inline during `Capturing` or `Processing` and send full-snapshot `LiveTranscriptEdit` updates (`live_transcript_edit` command):

- **`edit_revision`** (`PositiveSafeInt`, REQUIRED): Strictly increasing per session (`edit_revision <= last_edit_revision` fails with `invalid_argument`).
- **`base_revision`** (`NonNegativeSafeInt`, REQUIRED): The Provider `LiveTranscript.revision` on which the user's edit is based (`0` if before any `LiveTranscript`; `base_revision > last_revision` fails with `invalid_argument`).
- **`text`** (`String`, REQUIRED): Full current user-edited text of the active live transcript span (bounded by `MAX_FRAME_BYTES`; `""` if cleared).

Sending full snapshots avoids cross-language UTF-8/UTF-16 range mismatches and makes rapid keystrokes safely coalescable in the Broker. Providers compare `text` against their own `base_revision` snapshot both to preserve user corrections (setting `acked_edit_revision` on subsequent `LiveTranscript` and final `Transcript` payloads) and as misunderstanding feedback (for example, learning a proper noun or identifier mid-utterance). If a Consumer has sent `local_edit_revision` and receives a `LiveTranscript` or final `Transcript` whose `acked_edit_revision` is absent or less than `local_edit_revision`, the Consumer knows its newer edit raced in flight and SHOULD reconcile locally rather than blindly clobbering the user's typing. If `"live_transcript_edit"` is not active for a session, a Consumer either keeps the live preview read-only or merges local edits strictly client-side.

```json
{ "revision": 4, "stable": "We should ship the draft ", "tentative": "tonight" }
```

```json
{ "edit_revision": 1, "base_revision": 4, "text": "We should ship the RFC-Draft tonight" }
```

```json
{ "revision": 5, "stable": "We should ship the RFC-Draft tonight.", "tentative": "", "acked_edit_revision": 1 }
```

#### 5.4.3. Operational status and per-session keep-alive watchdog

Four failure/status conditions are distinguished unambiguously:

1. **Broker crash or shutdown:** Transport closes (`disconnected` precedes graceful shutdown; bare EOF indicates an abrupt Broker crash).
2. **Provider crash:** Provider transport drops; Broker emits `ended(code: "provider_disconnected")` on every `Capturing`/`Processing` session of that Provider.
3. **Hung or silent Provider session:** Provider stays connected while a session is in `Capturing` or `Processing`, but sends no valid command for that session for `STALL_TIMEOUT` (`1 s`); Broker sets `status.stalled = true` and emits `status` to the owning Consumer. If silence for that session continues for `PROVIDER_TIMEOUT` (`30 s`), the Broker terminates that session with `ended(code: "timeout")`.
4. **Healthy Provider substate or recoverable error:** Provider sends atomic per-session `status` updates (`ProviderStatus`).

`ProviderStatus` (Provider to Broker; `stalled` FORBIDDEN) and `SessionStatus` (Broker to Consumer; `stalled` REQUIRED and Broker-stamped):

- **`phase`** (`String`, REQUIRED): `"capturing"` or `"processing"`. Moving from `"processing"` back to `"capturing"` fails with `invalid_argument`.
- **`state`** (`OpenCode`, REQUIRED): Standard values `"ok"`, `"retrying"`, `"degraded"`, `"error"`.
- **`stalled`** (`Boolean`, REQUIRED in `SessionStatus` only): `true` while the session's `STALL_TIMEOUT` has expired; `false` otherwise, orthogonal to `phase`, `state`, and `code`.
- **`code`** (`OpenCode|null`, OPTIONAL): Standard detail codes `"uploading"`, `"transcribing"`, `"formatting"`, `"model_loading"`, `"queued"`, `"offline"`, `"network_error"`, `"rate_limited"`, `"service_unavailable"`, `"auth_required"`, `"quota_exceeded"`, `"mic_silent"`, `"mic_unavailable"`, `"timeout"`.
- **`retry_after_ms`** (`UInt32|null`, OPTIONAL): Milliseconds until next scheduled retry.
- **`message`** (`DiagnosticMessage|null`, OPTIONAL): Short human-readable diagnostic.

```json
{
  "phase": "processing",
  "state": "retrying",
  "stalled": false,
  "code": "offline",
  "retry_after_ms": 2000,
  "message": "Offline; retrying upload"
}
```

For each session in `Capturing` or `Processing`, the Broker arms a `STALL_TIMEOUT` (`1 s`) timer and a `PROVIDER_TIMEOUT` (`30 s`) timer (both disarmed on entering `Delivering` or `Terminated`). Every valid Provider command targeting that session (`visualization`, `live_transcript`, `status`, `heartbeat`, `resolve_end`, `complete`, `cancel`) resets both timers for that session. Tracking liveness per session guarantees that a leaked or wedged session still stalls and times out even if the Provider connection remains open for other concurrent sessions.

To keep a `Capturing` or `Processing` session alive, the Provider MUST send `heartbeat` (or another valid command for that session) within `PROVIDER_TIMEOUT`, and SHOULD send `heartbeat` roughly every `500 ms` whenever no other commands for that session are flowing to avoid tripping `STALL_TIMEOUT`. As long as the Provider keeps sending keep-alives or other valid commands for the session within `PROVIDER_TIMEOUT`, the session MUST NOT time out regardless of total elapsed duration.

When a valid Provider command arrives for a session whose `stalled` is `true`, the Broker clears `status.stalled = false`: a `status` command emits one combined `status` event, `complete` or `cancel` proceeds directly to `transcript` or `ended`, and any other valid command (`visualization`, `live_transcript`, `heartbeat`, `resolve_end`) emits an updated `status(stalled: false)` event to the owning Consumer before its own effect (if any). If `PROVIDER_TIMEOUT` expires for a session, the Broker terminates that session (failing any `pending_end` with `ApiError(invalid_state)`) and emits `ended(code: "timeout")` to both sides (or remaining `pending_offers`).

#### 5.4.4. Final transcript (`Transcript`)

- **`text`** (`String`, REQUIRED): Final authoritative recognized text, bounded by `MAX_FRAME_BYTES`.
- **`submit`** (`Boolean`, OPTIONAL, default `false`): Advisory signal that the user spoke a submit command (such as "press enter") and the Consumer should submit the target input after inserting `text`.
- **`acked_edit_revision`** (`NonNegativeSafeInt|null`, OPTIONAL): Highest Consumer `LiveTranscriptEdit.edit_revision` incorporated into this final transcript (`0` or omitted when none; `> last_edit_revision` fails with `invalid_argument`).

Empty `text` (`""`) is valid only when `submit` is `true` (a spoken submit command with no preceding words); the Broker MUST reject `text: ""` with `submit` absent or `false` using `invalid_argument`. If capture finishes with zero recognized speech and no submit command, the Provider MUST call `cancel(code: "no_speech")`.

```json
{ "text": "Ship the draft.", "submit": true }
```

#### 5.4.5. Structured application context (`DictationContext`)

When `"context"` is negotiated, a Consumer MAY supply a structured snapshot describing the active text box, current task/document metadata, and typed reference context (on `start`, `accept`, `claim`, or mid-session via `context`). Application identity ("what application is the user in?") is supplied separately by the Broker via `target` (`ApplicationInfo`) on `start_session`, `target_updated`, and `process_session` rather than duplicated inside `DictationContext`.

Text excerpt fields use `ContextText`: a UTF-8 string of at most `MAX_CONTEXT_TEXT_BYTES` (`4096` octets) with no ASCII control characters except HT (`%x09`), LF (`%x0A`), and CR (`%x0D`). Across one `DictationContext`, the combined UTF-8 octet length of `summary`, `before_cursor`, `selected`, `after_cursor`, and every `items[].text` MUST NOT exceed `MAX_CONTEXT_TOTAL_BYTES` (`65536` octets). All properties of `DictationContext` are OPTIONAL:

- **`field_kind`** (`OpenCode|null`): Input surface category. Standard values: `"plain_text"`, `"chat"`, `"email"`, `"code"`, `"terminal"`, `"search"`, `"prompt"`, `"comment"`.
- **`language`** (`OpenCode|null`): Primary programming or natural language of the active input (for example, `"rust"`, `"typescript"`, `"markdown"`, `"en"`).
- **`location`** (`NonEmptyIdentifier|null`): Short human-readable label for the active view, file, thread, or channel (`1..=256` octets, no control characters).
- **`title`** (`NonEmptyIdentifier|null`): Current title of the document, thread, issue, email, or task the user is working on (`1..=256` octets, no control characters).
- **`summary`** (`ContextText|null`): Short human-readable summary of the current task, document, or conversation.
- **`before_cursor`** (`ContextText|null`): Plain text in the active input immediately preceding the cursor or selection (trailing suffix closest to cursor if truncated).
- **`selected`** (`ContextText|null`): Currently selected plain text in the active input.
- **`after_cursor`** (`ContextText|null`): Plain text in the active input immediately following the cursor or selection (leading prefix closest to cursor if truncated).
- **`items`** (`ContextItem[]|null`, `<= MAX_CONTEXT_ITEMS` (`32`) entries): Ordered list of typed context entries outside the active input text box. Each `ContextItem` is an object with:
  - **`kind`** (`OpenCode`, REQUIRED): Semantic category of the excerpt. Standard values:
    - `"surrounding_before"`: Lines or document text immediately preceding the active input/cursor region (for example, the N lines of code above the cursor in an editor).
    - `"surrounding_after"`: Lines or document text immediately following the active input/cursor region (for example, the N lines of code below the cursor in an editor).
    - `"conversation_turn"`: One recent turn or message in an agentic coding, chat, or email transcript (ordered oldest to newest; `role` carries the speaker such as `"user"` or `"assistant"`).
    - `"quoted_excerpt"`: A specific passage the user has quoted, cited, or selected from another message or document and is directly commenting on or replying to.
    - `"reference"`: Any other relevant reference text (such as a diff hunk, error output, or note).
  - **`role`** (`NonEmptyIdentifier|null`, OPTIONAL): Speaker or source role (for example, `"user"`, `"assistant"`, `"system"`, or a participant name).
  - **`label`** (`NonEmptyIdentifier|null`, OPTIONAL): Short human-readable description of the entry (for example, `"Lines 110-140"` or `"Quoted passage being commented on"`).
  - **`language`** (`OpenCode|null`, OPTIONAL): Language hint for this entry when distinct from the active input (for example, `"rust"` or `"diff"`).
  - **`text`** (`ContextText`, REQUIRED): Plain-text content of the entry.
- **`vocabulary`** (`NonEmptyIdentifier[]|null`, `<= 128` unique items): Context-specific terms, symbols, identifiers, or proper nouns to bias recognition and spelling.

For `ContextText` fields, `""` explicitly indicates empty text (such as cursor at the start of an input or no selection), whereas `null` or omission means not supplied. Every `DictationContext` atomically replaces the session's previous context; `null` clears it. Upon receiving `target_updated`, a Provider MUST discard any context from the prior Consumer and replace it with `target_updated.context` (or none if omitted or `null`).

Consumers MUST NOT include passwords, masked secret values, or non-consented private/incognito text, and SHOULD NOT place absolute filesystem paths or credentialed URLs in `location`, `title`, or `label`. Both Broker and Provider MUST treat every field of `DictationContext` as untrusted plain text and MUST NOT perform filesystem reads, network lookups, or markup execution from it.

```json
{
  "field_kind": "comment",
  "location": "Thread: dictation",
  "title": "DDP 0.1 Protocol Revision",
  "summary": "Adding typed context entries and post-processor chaining.",
  "before_cursor": "Please clarify that ",
  "selected": "",
  "after_cursor": "",
  "items": [
    {
      "kind": "conversation_turn",
      "role": "assistant",
      "text": "The Broker enforces at most one capturing session at a time."
    },
    {
      "kind": "quoted_excerpt",
      "role": "assistant",
      "label": "Quoted passage being commented on",
      "text": "at most one capturing session at a time"
    }
  ],
  "vocabulary": ["RFC-Draft", "LiveTranscript", "DictationContext"]
}
```

#### 5.4.6. Feature-filtered relay

Optional streams are checked against the sender's negotiated `hello` features and forwarded only when permitted for the active peer:

- **Provider to Consumer (`visualization`, `live_transcript`):** Accepted in any valid session phase whenever permitted by the active stage's `provider_features`; valid `live_transcript` commands always update `latest_transcript` (and `last_revision`), and events are forwarded only when `target != null` and the feature is also in `consumer_features`.
- **Consumer to Provider (`context`, `live_transcript_edit`):** Non-null `context` on `start`, `accept`, or `claim`, and any `context` command, require `"context"` in `consumer_features` (`unsupported_feature` otherwise); `live_transcript_edit` requires `"live_transcript_edit"` in `consumer_features` (`unsupported_feature` otherwise). The Broker validates and stores `latest_context` and `latest_live_edit` on the session (even if the capture Provider did not negotiate the feature), forwards live commands to `active_stage` whenever that feature is in `active_stage`'s `provider_features`, and includes them on `process_session` for downstream `"processor"` stages that negotiated them.

### 5.5. Provider security levels and automatic switching

The Broker owns an ordered list of security levels `security_levels` (`1..=64` unique `OpenCode` values, ordered from **least secure** at index `0` to **most secure** at index `N - 1`). Deployments MAY configure arbitrary granularity (for example, `["online", "self_hosted", "offline", "hardware_isolated"]`). The default ordered list is `["online", "offline"]`.

The Broker announces `security_levels` in `HelloReply` and classifies every connected Provider (`capture` and `processor`) to a level in `security_levels` via local Broker policy (for example, matching Provider `name`, `role`, and kernel-verified executable identity). Providers MUST NOT self-declare their security level; unclassified Providers fail safe to `security_levels[0]` (the least secure level).

A level `A` satisfies a minimum requirement `B` iff `index(A) >= index(B)` in `security_levels`. Any Consumer-supplied non-null `min_security` not present in `security_levels` MUST fail closed with `ApiError(code: "invalid_argument")`.

- **Focused-application security floor:** While an Application Instance holds OS focus, its effective `min_security` is the highest-ranked `min_security` among Broker local app policy for that instance and the standing `min_security` of connected Consumers in that instance. Unfocused Consumers' `min_security` MUST NOT affect other applications.
- **Proactive rejection and automatic switch on `begin`:** If a Capture Provider `P_insec` calls `begin` while the focused Application Instance's effective `min_security` is `M` and `index(P_insec.security_level) < index(M)`, the Broker MUST reject `begin` with `ApiError(code: "insufficient_security")` without creating an insecure session. If another connected Capture Provider `P_sec` permitted by local policy satisfies `index(P_sec.security_level) >= index(M)`, the Broker automatically initiates a replacement session on `P_sec` via `start_session(captured: false, features: [], reason: "security_switch")` with `session.min_security = M`. When `P_sec` replies `start_result(accepted: true)`, the Broker enters `Capturing` and offers that session to the focused Application Instance.
- **Reactive rejection and automatic switch on `decline`:** Every `offer` and `SessionSnapshot` includes the Broker-verified `security_level` of the session's Capture Provider. An offered Consumer MAY call `decline { session, min_security }` with a level `M` strictly above the offering Provider's level. The Broker aborts the insecure session fail-closed (emitting `ended(code: "insufficient_security")` to `P_insec` in `Capturing`/`Processing`, or `finished(applied: false)` in `Delivering`, never falling back to uncaptured) and, if the declining Consumer's Application Instance still holds OS focus, automatically initiates a replacement session on a qualifying Capture Provider `P_sec` via `start_session(captured: false, features: [], reason: "security_switch")`.
- **Processor stage gating:** Whenever `session.min_security` is `M`, the Broker MUST skip any `"processor"` Provider with `index(processor.security_level) < index(M)` so confidential transcripts are never forwarded to lower-security post-processors.
- **User warning cues:** Audio warning cues and visual notifications are outside the Broker's scope; Providers receiving `insufficient_security` or `start_session(reason: "security_switch")` SHOULD alert the user (for example, by playing a distinct warning sound).

---

## 6. Consumer protocol

Consumers connect to the Consumer endpoint and conform to [`schema/ddp-consumer.schema.json`](./schema/ddp-consumer.schema.json). All session-scoped commands fail with `unknown_session` if `session` does not exist or is not owned by the caller (or, for `accept`/`decline`, not in `pending_offers`).

### 6.1. Handshake (`hello`) and standing security (`set_security`)

First command on every Consumer connection (Section 4.1).

- **Request:** `hello { major: 0, minor: UInt32, application: ApplicationInfo, features?: FeatureList, min_security?: OpenCode|null }` (`features` defaults to `[]` when omitted; `null` fails with `invalid_argument`; non-null `min_security` must exist in `security_levels`, else `invalid_argument`).
- **Reply (`HelloReply`):** `{ major: 0, minor: effective_minor, features: consumer_features, security_levels: [...] }`
- **`set_security { min_security }`:** Valid after `hello`. Atomically replaces (`OpenCode` in `security_levels`) or clears (`null`) this connection's standing `min_security` and replies `{}` (`EmptyOk`). Updates the focused-instance security floor immediately for future `begin`, `start`, `query_active`, and `claim` checks, and raises `session.min_security` (never lowers it) for subsequent `"processor"` stage selection on any session currently owned by this connection.

```json
{
  "id": 1,
  "op": "hello",
  "major": 0,
  "minor": 1,
  "application": { "id": "org.example.editor", "name": "Example Editor" },
  "features": ["visualization", "live_transcript", "end_intent", "context"],
  "min_security": "offline"
}
```

```json
{ "id": 1, "ok": { "major": 0, "minor": 1, "features": ["visualization", "live_transcript", "end_intent", "context"], "security_levels": ["online", "offline"] } }
```

### 6.2. Starting a dictation (`start`) and handling offers (`offer`, `accept`, `decline`)

#### `start`

Expresses explicit user intent to start a new dictation targeting this focused Consumer (for example, an app-local hotkey). Request: `{ "op": "start", "context"?: DictationContext|null, "min_security"?: OpenCode|null }`.

The Broker checks in order (post-`hello` structural and bounds validation returning `invalid_argument` MAY run first):
1. Local policy permits `start` (`not_authorized`).
2. Caller's Application Instance currently holds OS focus (`not_focused`, checked before session state).
3. If `context` is non-null, `"context"` is in `consumer_features` (`unsupported_feature`) and valid (`invalid_argument`); if `min_security` is non-null, it exists in `security_levels` (`invalid_argument`).
4. Local rate and concurrent-session limits (`limit_exceeded`).
5. No session is in `Starting` or `Capturing`: if another Application Instance owns one or it is uncaptured, reject with `other_dictation_active` (never transferring it); if caller's own Application Instance owns one, reject with `invalid_state`. Earlier sessions in `Processing` or `Delivering` do NOT block `start`.
6. A Capture Provider is connected (`provider_unavailable`), and at least one connected Capture Provider satisfies effective `min_security = max(focused_instance_min_security, request.min_security)` (else `insufficient_security`).

Once checks pass, target retention applies even if focus shifts while waiting. The Broker enters `Starting` (`START_TIMEOUT = 5 s`) with `session.min_security` set to the effective requirement and sends `start_session(captured: true, reason: "consumer_start")` to the selected Capture Provider (including `context` only when non-null and `"context"` is in `provider_features ∩ consumer_features`). On `start_result(accepted: true)`, the Broker enters `Capturing` and replies `SessionSnapshot`. If the Provider rejects, disconnects, or times out (`ended(code: "timeout")` sent to Provider), the Broker terminates the session and replies `provider_unavailable`.

#### `offer`, `accept`, and `decline`

When a Provider calls `begin` (or a Broker-triggered `start_session` confirms) while a Consumer Application Instance holds focus, the Broker issues `offer` once at session start (never re-issued on later focus changes). Each `offer` carries `security_level` (the Broker-verified level of the Capture Provider) and `features = provider_features ∩ consumer_features` for that offered connection. If multiple connections belong to that Application Instance and the focused surface does not identify one, the Broker MAY fan out `offer` to all connections in that instance. Focus was verified at session start; subsequent focus changes do NOT expire `offer`.

- **`accept { session, context? }`:** Before calling `accept`, the Consumer MUST bind its local insertion target. Valid while caller is in `pending_offers` (else `unknown_session`, or `invalid_state` if caller already owns `session`). Non-null `context` requires `"context"` in `consumer_features` (`unsupported_feature`) and valid bounds (`invalid_argument`). Sets `target = caller`, emits `ended(code: "offer_expired")` to sibling pending connections, clears `pending_offers`, emits `target_updated(captured: true)` to Provider (including `context` only when non-null, `"context"` is active, and `phase != Delivering`), and replies `SessionSnapshot`. If `complete` already buffered `pending_transcript` (in `Delivering`), the Broker omits `context` from `target_updated`, immediately enqueues `transcript` after the reply, and arms `DELIVERY_TIMEOUT` (`10 s`).
- **`decline { session, min_security? }`:** Valid while caller is in `pending_offers` (else `unknown_session`, or `invalid_state` if caller already owns `session`).
  - When `min_security` is omitted or `null`: replies `{}` (`EmptyOk`), removes caller from `pending_offers`, and if `pending_offers` becomes empty emits `target_updated(captured: false, features: [])` (or terminates with `finished(applied: false)` if already in `Delivering`).
  - When `min_security` is non-null: `min_security` MUST exist in `security_levels` and have strictly higher rank than the session's Capture Provider (else `invalid_argument`). Replies `{}` (`EmptyOk`), aborts the insecure session fail-closed (emitting `ended(code: "insufficient_security")` to the Provider in `Capturing`/`Processing` or `finished(applied: false)` in `Delivering`, and `ended(code: "offer_expired")` to sibling `pending_offers`), and if the caller's Application Instance still holds OS focus automatically switches to a qualifying Capture Provider via `start_session(captured: false, features: [], reason: "security_switch")` (Section 5.5).
- **Offer timeout:** If `OFFER_TIMEOUT` (`5 s`) elapses before any connection accepts, the Broker emits `ended(code: "offer_expired")` to all remaining `pending_offers`, clears `pending_offers`, and emits `target_updated(captured: false, features: [])` (or terminates with `finished(applied: false)` if already in `Delivering`).

### 6.3. Focus-gated discovery and transfer (`query_active`, `active_cleared`, `claim`)

Starting a dictation (`start`) and moving an active dictation (`claim`) are distinct user intents. Discovery and transfer apply strictly to the unique **external capturing session**: a session in `Capturing` with `target != null`, `pending_offers` empty, and `target` outside the caller's Application Instance. Uncaptured sessions and `Processing`/`Delivering` sessions are not claimable.

Per genuine focus acquisition of an Application Instance (not reset by switching internal windows of that same Application Instance), the Broker enforces:

- At most **one** `query_active` within `FOCUS_QUERY_WINDOW` (`2 s`) of focus acquisition.
- At most **one** unsuccessful `claim` probe per focus stay; after one failed probe, further `claim` calls during that stay fail unconditionally with `claim_unavailable` without checking session state.

#### `query_active`

Request: `{ "op": "query_active" }`. Checks policy (`not_authorized`), OS focus (`not_focused`, budget untouched), and unused budget within `FOCUS_QUERY_WINDOW` (`query_unavailable`). Marks the query budget spent unconditionally. If an external capturing session exists AND its Capture Provider satisfies the caller's standing `min_security`, registers a one-shot `active_cleared` notice for this connection and replies `{ "active": true }`; otherwise replies `{ "active": false }`.

#### `active_cleared`

Parameterless event `{ "event": "active_cleared" }` emitted once if a session previously disclosed as `{ "active": true }` leaves `Capturing`, terminates, or is claimed elsewhere while the Consumer stays focused. Focus loss cancels the subscription silently, and Consumers MUST hide their transfer prompt on focus loss. Never sent to the connection whose `claim` succeeded.

#### `claim`

Moves the external capturing session into this Consumer upon explicit user action (either after `query_active` returned `true`, or after `start` returned `other_dictation_active`). Before sending `claim`, the Consumer MUST capture its local insertion target.

Request: `{ "op": "claim", "context"?: DictationContext|null, "min_security"?: OpenCode|null }`. Before inspecting session state or spending the failed-`claim` probe budget, the Broker checks policy (`not_authorized`), OS focus (`not_focused`), non-null `context` feature and bounds (`unsupported_feature` / `invalid_argument`), and non-null `min_security` membership in `security_levels` (`invalid_argument`; structural validation MAY run first after `hello`), then checks the unused failed-`claim` probe (`claim_unavailable`). If no external capturing session exists, the Broker marks the failed-`claim` probe spent and rejects with `claim_unavailable`. If an external capturing session exists but its Capture Provider does not satisfy `max(caller_standing_min_security, request.min_security)`, the Broker marks the failed-`claim` probe spent and rejects with `insufficient_security`. Otherwise it raises `session.min_security` to at least that requirement, atomically rejects any `pending_end` on the prior owner with `ApiError(invalid_state)`, drops any undelivered `context` or `live_transcript_edit` event for the session from the prior owner, clears `latest_live_edit` (preserving monotonic `last_edit_revision`), sets `target = caller`, and emits `ended(code: "transferred")` to the prior owner without identifying the caller. It then emits `target_updated(captured: true)` to the Provider (including caller's `context` only when non-null and `"context"` is active, or omitting/`null` so the Provider clears prior context) and replies `SessionSnapshot`.

### 6.4. Session control (`context`, `live_transcript_edit`, `end`, `ack`, `cancel`) and `SessionSnapshot`

- **`context { session, context }`:** Replaces (`DictationContext`) or clears (`null`) Consumer context for an owned session in `Capturing` or `Processing` (for example, after an intra-app view change or cursor edit). Requires `"context"` in `consumer_features` (`unsupported_feature`) and valid `Capturing`/`Processing` phase (`invalid_state`). Replies `{}` (`EmptyOk`) and emits `context` to `active_stage` only when `"context"` is in `active_stage`'s `provider_features` (Section 5.4.6). Does not reset Provider liveness timers. Consumers SHOULD debounce rapid edits and send updates only on meaningful target or view changes; Brokers MAY rate-limit updates with `limit_exceeded`.
- **`live_transcript_edit { session, edit }`:** Sends a user-edited snapshot (`LiveTranscriptEdit`) of the active live transcript span for an owned session in `Capturing` or `Processing` (`invalid_state` in `Starting`/`Delivering`). Requires `"live_transcript_edit"` in `consumer_features` (`unsupported_feature`), `edit.edit_revision > last_edit_revision`, and `edit.base_revision <= last_revision` (`invalid_argument`). Replies `{}` (`EmptyOk`), stores `latest_live_edit` and `last_edit_revision`, and emits `live_transcript_edit` to `active_stage` when `"live_transcript_edit"` is in `active_stage`'s `provider_features`. Does not reset Provider liveness timers. Late edits during `Processing` are best-effort; if `complete` races an edit, `Transcript.acked_edit_revision` lets the Consumer detect and reconcile the unacknowledged edit. Consumers SHOULD debounce keystrokes; Brokers MAY coalesce or rate-limit updates (`limit_exceeded`).
- **`end { session }`:** Non-optimistic user intent to stop capturing and transcribe (unlike `cancel`, which discards audio). Requires `"end_intent"` in active session features (`unsupported_feature`), `phase == Capturing`, and `pending_end == null` (`invalid_state`; permitted while `stalled == true`). The Broker increments `last_request_id`, sends `end_requested(session, request_id)` to the Provider, arms `END_INTENT_TIMEOUT` (`5 s`), and holds the reply until resolution:
  - Provider `resolve_end(accepted: true)` or Provider `status(phase: "processing")` / `complete`: transitions `phase` and `status.phase` to `"processing"` and replies `{ "accepted": true }`. On `resolve_end(accepted: true)`, a separate `status` event is emitted only if `stalled` also cleared from `true` to `false` (enqueued before `{ "accepted": true }` per Section 5.4.3). On `status(phase: "processing")` or `complete`, `{ "accepted": true }` is enqueued before the forwarded `status` or `transcript` event.
  - Provider `resolve_end(accepted: false, code?, message?)` or local compositor policy rejection: stays in `Capturing` and replies `{ "accepted": false, "code"?: ..., "message"?: ... }` (standard codes `"user_continuing"`, `"busy"`, `"policy"`).
  - `END_INTENT_TIMEOUT` expiry: stays in `Capturing` and replies `{ "accepted": false, "code": "timeout" }`.
  - Session transfer or termination while pending: replies `ApiError(code: "invalid_state")`.
  - **Non-optimistic rule:** Consumers MUST NOT perform any post-dictation action until `end` replies `{ "accepted": true }`.
- **`ack { session, applied, message? }`:** Valid only in `Delivering` (`invalid_state`). Replies `{}`, terminates the session, and emits `finished(session, applied, message?)` to the Provider.
- **`cancel { session, code?, message? }`:** Valid in `Capturing` or `Processing` (`invalid_state` in `Starting`/`Delivering`). Default `code` is `"user_cancelled"`. Replies `{}`, terminates the session (failing any `pending_end` with `invalid_state`), and emits `ended` to the Provider.

```json
{ "id": 10, "op": "end", "session": "s-42" }
```

```json
{ "id": 10, "ok": { "accepted": false, "code": "user_continuing", "message": "Push-to-talk key is held." } }
```

#### `SessionSnapshot` (returned by `start`, `accept`, and `claim`)

Contains `session` (`SessionId`), `provider` (`NonEmptyIdentifier`), optional `security_level` (`OpenCode`, Broker-verified security level of the Capture Provider), `features` (`FeatureList`, equal to `capture_provider_features ∩ consumer_features`), `status` (`SessionStatus`, with `phase: "processing"` if `complete` already buffered during `pending_offers`), optional `latest_transcript` (`LiveTranscript|null`, included only when `"live_transcript"` is active), and optional `last_edit_revision` (`NonNegativeSafeInt`, included when `> 0` or `"live_transcript_edit"` is in `consumer_features` so a claiming Consumer begins `edit_revision` strictly above `last_edit_revision`).

```json
{
  "id": 3,
  "ok": {
    "session": "s-42",
    "provider": "Local ASR",
    "security_level": "offline",
    "features": ["visualization", "live_transcript", "context"],
    "status": { "phase": "capturing", "state": "ok", "stalled": false },
    "latest_transcript": { "revision": 2, "stable": "Hello ", "tentative": "world" }
  }
}
```

### 6.5. Consumer events reference

| `event` | Properties | Meaning |
|---|---|---|
| `offer` | `session`, `provider`, `security_level?`, `features` | Initial session offer to focused Application Instance (Section 6.2) |
| `visualization` | `session`, `frame` (`VisualizationFrame`) | Coarse display animation frame (Section 5.4.1) |
| `live_transcript` | `session`, `transcript` (`LiveTranscript`) | Non-authoritative partial preview (Section 5.4.2) |
| `status` | `session`, `status` (`SessionStatus`) | Operational status or stall update (Section 5.4.3) |
| `transcript` | `session`, `transcript` (`Transcript`) | Final authoritative transcript; Consumer MUST answer with `ack` (Section 5.4.4) |
| `ended` | `session`, `code`, `message?` | Terminal abortion, offer expiry, `no_speech`, or transfer (Section 8.2) |
| `active_cleared` | *(none)* | External capturing session no longer claimable (Section 6.3) |
| `disconnected` | `code`, `message?` | Broker closing connection (Section 8.2) |

---

## 7. Provider protocol

Providers connect to the Provider endpoint and conform to [`schema/ddp-provider.schema.json`](./schema/ddp-provider.schema.json). A Provider declares its `role` during `hello`: `"capture"` (default; captures audio and produces initial speech transcripts) or `"processor"` (post-processes completed transcripts in `Processing`, such as language-model cleanup or formatting). Session-scoped commands fail with `unknown_session` if `session` does not exist or is not assigned to the caller, and fail with `invalid_state` if the caller is not the session's `active_stage` (for example, a capture Provider after handing off to a processor, or a processor calling capture-only commands).

### 7.1. Handshake (`hello`)

First command on every Provider connection (Section 4.1).

- **Request:** `hello { major: 0, minor: UInt32, name: NonEmptyIdentifier, role?: "capture" | "processor", features?: FeatureList }` (`role` defaults to `"capture"` when omitted; `null` or any other value fails with `invalid_argument`; `features` defaults to `[]` when omitted; `null` fails with `invalid_argument`).
- **Reply (`HelloReply`):** `{ major: 0, minor: effective_minor, features: provider_features }` (for `role: "processor"`, capture-only features `"visualization"` and `"end_intent"` are excluded from `provider_features`).

```json
{ "id": 1, "op": "hello", "major": 0, "minor": 1, "name": "Local ASR", "role": "capture", "features": ["visualization", "live_transcript", "end_intent", "context"] }
```

### 7.2. Session initiation (`begin`, `start_session`, `start_result`)

Capture-only (`role: "capture"`). Calling `begin` from a `"processor"` connection fails with `invalid_state`.

#### `begin`

Initiates a capturing session from a Capture Provider trigger. Request: `{ "op": "begin" }`. Fails with `not_authorized` if disallowed by Broker policy, `limit_exceeded` if concurrent-session limits are reached, `invalid_state` if this Provider is a `"processor"` or already owns a session in `Starting`/`Capturing`, `other_dictation_active` if another Provider owns one, or `insufficient_security` if the focused Application Instance requires a higher security level than this Provider's Broker-assigned `security_level` (in which case the Broker automatically switches to a qualifying Capture Provider if one is connected; Section 5.5). Earlier `Processing`/`Delivering` sessions do NOT block `begin`.

On success, creates the session in `Capturing`, replies `{ "session": SessionId }`, and either issues `offer` to the focused Consumer Application Instance or immediately emits `target_updated(captured: false, features: [])`.

#### `start_session` and `start_result`

When a Consumer calls `start`, an external Broker trigger initiates dictation, or an insecure Provider is automatically switched over (Section 5.5), the Broker selects a qualifying `"capture"` Provider and emits `start_session { session, captured, target?, context?, features, reason? }` (`target` and `context` omitted or `null` and `features: []` when `captured: false`; `target` omitted under privacy policy; `context` included only when supplied and `"context"` is active; standard `reason` values are `"consumer_start"`, `"broker_trigger"`, and `"security_switch"`).

The Capture Provider MUST answer within `START_TIMEOUT` (`5 s`) via `start_result { session, accepted, message? }` (`message` ignored when `accepted: true`), replying `{}`. Fails with `invalid_state` outside `Starting`. On a Broker-triggered session (`captured: false`), `start_result(accepted: true)` enters `Capturing` and issues `offer` or `target_updated(captured: false, features: [])` identically to `begin`.

### 7.3. Target updates (`target_updated`)

Emitted as `target_updated { session, captured, target?, context?, features }` when initial `offer` resolution completes or when a focused Consumer claims the session (`target` and `context` MUST be omitted or `null` and `features` MUST be `[]` when `captured: false`). If a `"processor"` stage is already active on the session when an initial offer resolves, the Broker emits `target_updated` to both the Capture Provider and the active Processor (with each stage's permitted `features`). Receiving `target_updated` implicitly supersedes any earlier unanswered `end_requested` and replaces any prior `DictationContext` (clearing it when `context` is absent or `null`).

```json
{
  "event": "target_updated",
  "session": "s-42",
  "captured": true,
  "target": { "id": "org.example.chat", "name": "Example Chat" },
  "context": { "field_kind": "chat", "location": "#engineering", "before_cursor": "Looks good, " },
  "features": ["visualization", "live_transcript", "context"]
}
```

### 7.4. Streaming, liveness, end resolution, completion, and cancellation

Every command below replies `{}` (`EmptyOk`) and resets that session's `STALL_TIMEOUT` and `PROVIDER_TIMEOUT` timers (Section 5.4.3). Capture-only commands (`visualization`, `resolve_end`) fail with `invalid_state` on `"processor"` connections; processing commands (`live_transcript`, `status`, `heartbeat`, `complete`, `cancel`) require the caller to be the session's `active_stage` (else `invalid_state`):

- **`visualization { session, frame }`:** Valid for the Capture Provider in `Capturing` only; requires `"visualization"` in `provider_features` (`unsupported_feature`).
- **`live_transcript { session, transcript }`:** Valid for `active_stage` in `Capturing` or `Processing`; requires `"live_transcript"` in `active_stage`'s `provider_features` (`unsupported_feature`). Revision MUST remain strictly greater than `last_revision` across both capture and post-processing stages.
- **`status { session, status }`:** Valid for `active_stage` in `Capturing` or `Processing`. Atomically replaces the session's `ProviderStatus`. Moving `phase` to `"processing"` auto-accepts any `pending_end`.
- **`heartbeat { session }`:** Per-session keep-alive, valid for `active_stage` in `Capturing` or `Processing` (`invalid_state` in `Starting`/`Delivering`). Resets that session's `STALL_TIMEOUT` and `PROVIDER_TIMEOUT` without modifying session status, keeping the session alive indefinitely; emits no Consumer event unless clearing `stalled: true`.
- **`resolve_end { session, request_id, accepted, code?, message? }`:** Capture-only; answers `end_requested` within `END_INTENT_TIMEOUT` (`5 s`). Fails with `invalid_state` in `Starting` or on `"processor"` connections. Otherwise, if `request_id > last_request_id`, fails with `invalid_argument`. If `request_id` matches `pending_end`, resolves Consumer `end` (Section 6.4; `accepted: true` transitions to `Processing` and ignores `code`/`message`). For stale `request_id <= last_request_id` (after timeout or transfer): `accepted: true` while still in `Capturing` MUST fail with `invalid_state` so the Provider never silently stops its microphone while the Broker stays in `Capturing`; `accepted: false`, or any stale `resolve_end` in `Processing`/`Delivering`, succeeds as a no-op `{}`.
- **`complete { session, transcript, post_process? }`:** Valid for `active_stage` in `Capturing` or `Processing` (auto-accepts any `pending_end`). Optional `post_process` (`Boolean`, default `true`) is honored on the Capture Provider's `complete` and ignored on `"processor"` stages: when `post_process` is `false` (for example, a cloud capture engine that already ran language-model cleanup) or `transcript.text == ""` (a pure submit command), the Broker skips `"processor"` stages unless local policy overrides.
  - **Dispatching to a `"processor"` stage:** If the Broker selects one or more `"processor"` Providers for this session (or more stages remain in `remaining_processors`), the session stays in (or enters) `Processing`, stores `stage_transcript = transcript`, advances `active_stage` to the next `"processor"`, updates `status` to `{ phase: "processing", state: "ok", stalled: false, code: "formatting" }` (emitting `status` to `target` if captured), resets `STALL_TIMEOUT`/`PROVIDER_TIMEOUT`, and emits `process_session` (Section 7.5) to that `"processor"`.
  - **Final stage completion (no more processors):**
    - If `target != null`: moves to `Delivering`, emits `transcript` to Consumer, and arms `DELIVERY_TIMEOUT` (`10 s`). Upon `ack`, Consumer disconnect, or timeout (sending `ended(code: "timeout")` to Consumer), terminates the session and emits `finished` (`applied: false` on disconnect/timeout) to `capture_provider`.
    - If `target == null` and `pending_offers` is non-empty: moves to `Delivering`, sets `status.phase = "processing"`, and buffers `transcript` until `accept` or offer expiry (Section 6.2).
    - If `target == null` and `pending_offers` is empty: terminates immediately and emits `finished(applied: false)` to `capture_provider`, including `"transcript": transcript` if at least one `"processor"` stage ran so `capture_provider` can insert the refined text into the non-DDP surface. (When no post-processing is needed for uncaptured sessions, Capture Providers MAY instead terminate with `cancel` once capture ends to avoid transmitting private text through the Broker.)
- **`cancel { session, code?, message? }`:** Valid for `active_stage` in `Capturing` or `Processing` (`invalid_state` in `Starting`/`Delivering`). Default `code` is `"user_cancelled"`.
  - On the capture stage, terminates the session (failing any `pending_end` with `invalid_state`) and emits `ended` to `target` or remaining `pending_offers`.
  - On a `"processor"` stage: if `code` is `"user_cancelled"` or `"no_speech"`, terminates the session and emits `ended` to `target` (or `pending_offers`) and to `capture_provider`; for any other failure `code` (such as `"error"`), falls back gracefully to `stage_transcript` and advances to the next processor or final delivery (Section 7.5).

### 7.5. Separate post-processing stages (`process_session`)

To support decoupled speech recognition (ASR) and language post-processing (LLM cleanup, punctuation, code/identifier formatting, voice commands) across independent processes, the Broker chains zero or more `role: "processor"` Providers after a Capture Provider calls `complete`.

When dispatching a stage to a `"processor"`, the Broker emits:

```json
{
  "event": "process_session",
  "session": "s-42",
  "transcript": { "text": "um ship the rfc draft tonight", "submit": false },
  "last_revision": 3,
  "captured": true,
  "target": { "id": "org.example.editor", "name": "Example Editor" },
  "context": { "field_kind": "prompt", "title": "DDP 0.1" },
  "latest_edit": { "edit_revision": 1, "base_revision": 3, "text": "ship the RFC-Draft tonight" },
  "features": ["live_transcript", "live_transcript_edit", "context"]
}
```

- `last_revision` (`0..=2^53-1`, REQUIRED) gives the highest `LiveTranscript.revision` already emitted for the session (`0` if none), so a streaming `"processor"` begins at `last_revision + 1`.
- `latest_edit` (`LiveTranscriptEdit|null`, OPTIONAL) carries the Consumer's most recent live transcript edit when `captured == true` and `"live_transcript_edit"` is in the processor's active `features` (omitted or `null` otherwise).
- `target`, `context`, and `features` follow `TargetBinding` and Broker privacy policy (Section 4.3, Section 5.4.6).
- While active, the `"processor"` uses `status`, `heartbeat`, `live_transcript`, `complete`, and `cancel` under the same per-session `STALL_TIMEOUT` (`1 s`) and `PROVIDER_TIMEOUT` (`30 s`) watchdog. Once its `complete` replies `{}`, the `"processor"` is finished with that session (it does not receive `finished`).
- **Fail-safe fallback:** If an active `"processor"` disconnects, expires `PROVIDER_TIMEOUT`, or calls `cancel` with a code other than `"user_cancelled"` or `"no_speech"`, the Broker preserves the user's dictation by falling back to `stage_transcript` (emitted by the previous stage) and advancing to the next `"processor"` or final delivery, emitting `ended(code: "timeout")` to the timed-out `"processor"` if still connected.

```json
{ "id": 5, "op": "status", "session": "s-42", "status": { "phase": "processing", "state": "ok", "code": "uploading" } }
```

```json
{ "id": 6, "op": "heartbeat", "session": "s-42" }
```

### 7.6. Provider events reference

| `event` | Role | Properties | Meaning |
|---|---|---|---|
| `start_session` | `capture` | `session`, `captured`, `target?`, `context?`, `features`, `reason?` | Broker instruction to start capture; answer with `start_result` (Section 7.2) |
| `process_session` | `processor` | `session`, `transcript`, `last_revision`, `captured`, `target?`, `context?`, `latest_edit?`, `features` | Broker dispatch of completed transcript for post-processing (Section 7.5) |
| `target_updated` | both | `session`, `captured`, `target?`, `context?`, `features` | Offer resolved or session claimed by another Consumer (Section 7.3) |
| `context` | both | `session`, `context` (`DictationContext\|null`) | Replaces or clears Consumer-supplied context mid-session (Section 5.4.5) |
| `live_transcript_edit` | both | `session`, `edit` (`LiveTranscriptEdit`) | User edited the active live transcript span mid-session (Section 5.4.2) |
| `end_requested` | `capture` | `session`, `request_id` | Consumer requested end of capture; answer with `resolve_end` (Section 7.4) |
| `finished` | `capture` | `session`, `applied`, `transcript?`, `message?` | Final delivery outcome after `ack`, disconnect, timeout, or uncaptured completion (includes `transcript` on uncaptured post-processed completion; Section 7.4) |
| `ended` | both | `session`, `code`, `message?` | Terminal abortion, disconnect, or timeout (Section 8.2) |
| `disconnected` | both | `code`, `message?` | Broker closing connection (Section 8.2) |

---

## 8. Errors, bounds, and timeouts

### 8.1. Error taxonomy and standard `ApiError` codes

Failures are separated into four layers: **framing/transport errors** (close connection), **request errors** (`ApiError`, leave connection open and state unchanged except `unsupported_version` and `limit_exceeded` on `hello`), **operational status** (`SessionStatus`, non-terminal while session stays open), and **session termination** (`ended`). Peers MUST branch on `code`, never `message`.

| `ApiError.code` | Meaning |
|---|---|
| `unsupported_version` | Initial `hello.major != 0`; Broker closes connection after replying |
| `unsupported_operation` | Unrecognized `op` after `hello`; connection stays open |
| `invalid_argument` | Schema violation, invalid `icon_png`, invalid frame/revision/context, backward `phase`, empty `Transcript` without `submit: true`, or unissued `request_id` |
| `not_authorized` | Pre-`hello` command or operation disallowed by local Broker policy |
| `not_focused` | Caller's Application Instance does not hold desktop focus |
| `other_dictation_active` | `start` or `begin` rejected because another session is in `Starting` or `Capturing` |
| `query_unavailable` | `query_active` budget already spent or `FOCUS_QUERY_WINDOW` elapsed |
| `claim_unavailable` | No external capturing session exists, or failed-`claim` probe limit reached |
| `unknown_session` | `session` does not exist, has terminated, or is not owned/offered to caller |
| `invalid_state` | Operation illegal in current connection or session phase, or interrupted `end` |
| `unsupported_feature` | Feature or extension was not negotiated in `hello` |
| `limit_exceeded` | Connection, concurrent-session, or rate limit exceeded (closes on `hello`) |
| `provider_unavailable` | No Capture Provider connected, or Provider rejected, disconnected during, or timed out `start_session` |
| `insufficient_security` | Provider's Broker-assigned security level does not meet the focused Consumer's or session's `min_security` requirement |

### 8.2. Session termination and disconnect codes

| `ended.code` | Recipient | Meaning |
|---|---|---|
| `user_cancelled` | Peer | Aborted by user or peer `cancel` |
| `transferred` | Prior Consumer | Ownership moved to another focused Consumer via `claim` |
| `provider_disconnected` | Consumer / Offered | Provider dropped during `Capturing` or `Processing` |
| `consumer_disconnected` | Provider | Owning Consumer dropped during `Starting`, `Capturing`, or `Processing` |
| `offer_expired` | Offered Consumer | `offer` timed out or was superseded by a sibling connection |
| `insufficient_security` | Provider | Focused Consumer rejected offer for insufficient Provider security |
| `no_speech` | Consumer | Capture ended with no recognized speech |
| `timeout` | Peer | `START_TIMEOUT` (Provider), `PROVIDER_TIMEOUT` (both, in `Capturing`/`Processing`), or `DELIVERY_TIMEOUT` (Consumer) |
| `error` | Peer | Unrecoverable failure terminated the session |

| `disconnected.code` | Meaning |
|---|---|
| `broker_shutdown` | Broker is shutting down gracefully |
| `protocol_error` | Peer violated framing or reused an in-flight command `id` |
| `slow_consumer` | Peer failed to drain its outbound queue |

Unexpected transport EOF without a preceding `disconnected` event indicates an abrupt Broker crash.

### 8.3. Normative bounds and protocol timeouts

Implementations MUST enforce these ten bounds (identifier and diagnostic string octet limits are defined in Section 2.3 and companion schemas):

| Bound | Limit | Timeout | Duration |
|---|---|---|---|
| `MAX_FRAME_BYTES` | `1048576` octets (1 MiB, incl. `LF`) | `HELLO_TIMEOUT` | `5 s` |
| `MAX_JSON_DEPTH` | `32` nested JSON containers | `START_TIMEOUT` | `5 s` |
| `MAX_ICON_BYTES` | `65536` octets (64 KiB decoded PNG) | `OFFER_TIMEOUT` | `5 s` |
| `MAX_ICON_DIMENSION` | `256` px (`1..=256`, width and height) | `STALL_TIMEOUT` | `1 s` |
| `MAX_VISUALIZATION_BANDS` | `16` bands (`1..=16`) | `PROVIDER_TIMEOUT` | `30 s` |
| `MAX_VISUALIZATION_HZ` | `30` Hz outbound per session | `DELIVERY_TIMEOUT` | `10 s` |
| `MAX_CONTEXT_TEXT_BYTES` | `4096` UTF-8 octets per context text field | `END_INTENT_TIMEOUT` | `5 s` |
| `MAX_CONTEXT_ITEMS` | `32` `ContextItem` entries per `DictationContext` | `FOCUS_QUERY_WINDOW` | `2 s` |
| `MAX_CONTEXT_TOTAL_BYTES` | `65536` UTF-8 octets combined context text | | |
| `MAX_CONTEXT_VOCABULARY` | `128` unique entries per `DictationContext` | | |

A Broker SHOULD permit at least `8` concurrent non-terminal sessions so overlapping `Processing`/`Delivering` sessions work reliably. Brokers MUST NOT enforce an arbitrary wall-clock maximum session lifetime; each `Capturing` or `Processing` session stays open indefinitely as long as the Provider sends valid commands or `heartbeat { session }` for it within `PROVIDER_TIMEOUT`.

---

## 9. Security and privacy considerations

### 9.1. Local IPC isolation and peer authentication

Per-user Unix permissions (`0700`/`0600`), Windows user-SID DACLs, and kernel peer credentials prevent cross-user access and PID spoofing. Splitting Consumer and Provider endpoints allows sandboxes to grant desktop apps Consumer access without allowing arbitrary processes to impersonate speech Providers.

### 9.2. Focus privacy and silent-recording prevention

Background applications MUST NOT learn whether the user is dictating elsewhere. Checking OS focus before session state ensures unfocused callers always receive `not_focused`, while single-use focus-acquisition budgets (`query_active`, failed `claim`), strict `{ "active": true | false }` answers, and `unknown_session` responses prevent multi-process polling and owner-identity leaks.

Because `start` originates from a Consumer, deployments permitting Consumer `start` SHOULD display a trusted, user-visible recording indicator outside Consumer control (long enough to expose start/cancel flapping) with a stop/cancel control. Compositor Brokers may additionally gate `start` on a recent user-input gesture or per-app permission.

### 9.3. Fail-closed delivery and visualization privacy

Fail-closed delivery (Section 2.2) prevents a captured dictation from leaking into an unrelated focused window (such as a password prompt or shell) if the target fails to acknowledge or disconnects. Bounding `VisualizationFrame` to scalar `level` and at most `16` heavily smoothed coarse bands at `<= 30 Hz` prevents speech reconstruction from animation telemetry.

### 9.4. Metadata, context privacy, display sanitization, and parser hardening

Validating `icon_png` as bounded inline PNG bytes prevents local file reads, device-node blocking, SVG script or external-reference attacks, decompression bombs, and IP-leaking URL lookups. Negotiating `"context"` per connection lets a privacy-strict Broker disable context globally or withhold it from untrusted (for example, cloud) Providers while permitting it for local Providers, and Brokers may omit `target` from Provider events. Consumers, Brokers, and Providers MUST follow the secret-exclusion, untrusted-plain-text, and `target_updated` context-clearing requirements of Section 5.4.5.

Following Section 9.2 of [RFC4251], Consumers rendering `LiveTranscript`, `Transcript.text`, or `DiagnosticMessage` in terminals or rich-text surfaces SHOULD sanitize control sequences and bidirectional override characters. Brokers MUST enforce `MAX_FRAME_BYTES` before JSON parsing, reject duplicate keys and malformed UTF-8 [RFC7493], enforce `MAX_JSON_DEPTH` (`32`), and enforce connection, queue, and rate limits (`limit_exceeded`).

---

## 10. References

### 10.1. Normative references

- **[RFC2083]** Boutell, T., "PNG (Portable Network Graphics) Specification Version 1.0", RFC 2083, March 1997.
- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997.
- **[RFC3629]** Yergeau, F., "UTF-8, a transformation format of ISO 10646", STD 63, RFC 3629, November 2003.
- **[RFC4648]** Josefsson, S., "The Base16, Base32, and Base64 Data Encodings", RFC 4648, October 2006.
- **[RFC5234]** Crocker, D., Ed., and P. Overell, "Augmented BNF for Syntax Specifications: ABNF", STD 68, RFC 5234, January 2008.
- **[RFC7493]** Bray, T., Ed., "The I-JSON Message Format", RFC 7493, March 2015.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.
- **[RFC8259]** Bray, T., Ed., "The JavaScript Object Notation (JSON) Data Interchange Format", STD 90, RFC 8259, December 2017.

### 10.2. Informative references

- **[JSON-SCHEMA]** Wright, A., Andrews, H., Hutton, B., and G. Dennis, "JSON Schema: A Media Type for Describing JSON Documents (Draft 2020-12)", June 2022.
- **[RFC4251]** Ylonen, T. and C. Lonvick, Ed., "The Secure Shell (SSH) Protocol Architecture", RFC 4251, January 2006.

---

## Appendix A. Informative platform guidance

*This appendix is non-normative.*

- **Wayland compositors:** Determine focus directly from `wl_seat` keyboard focus (`wl_client` PID/`pidfd` and compositor app identity) without accessibility buses, and optionally gate `start` on a recent input serial via an extension.
- **macOS:** Observe `NSWorkspace` activation notifications, corroborate foreground identity via `frontmostApplication.processIdentifier`, and group app bundles with XPC helpers using responsible PID and `LOCAL_PEERTOKEN`.
- **Linux (standalone Broker):** Group isolated applications via Flatpak instance metadata or per-app systemd scopes (`app-<desktop-id>-<instance>.scope`, avoiding generic `session.slice` or terminal scopes). With asynchronous AT-SPI2 focus, a Consumer receiving `not_focused` on `query_active` right after toolkit `focus-in` (leaving its budget untouched) may retry once after a short delay within `FOCUS_QUERY_WINDOW`.
- **Windows:** Monitor `EVENT_SYSTEM_FOREGROUND`, corroborate with `GetForegroundWindow`, and associate `ApplicationFrameHost.exe` windows with their hosted `CoreWindow` child process.
- **Idle behavior:** Wait on OS IPC and focus events with zero periodic wakeups while no session is active, arming timers only while sessions exist.
