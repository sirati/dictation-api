# Desktop Dictation Protocol: RFC-Draft

- **Status:** Pre-Implementation RFC-Draft
- **Protocol Version:** 1.0 (`major = 1`, `minor = 0`)
- **Date:** 2026-12-24
- **JSON Schemas (Draft 2020-12):** [`ddp-common.schema.json`](./schema/ddp-common.schema.json), [`ddp-consumer.schema.json`](./schema/ddp-consumer.schema.json), [`ddp-provider.schema.json`](./schema/ddp-provider.schema.json), and index [`ddp.schema.json`](./schema/ddp.schema.json)

## Abstract

The Desktop Dictation Protocol connects speech dictation engines (Providers) and desktop applications (Consumers) through a per-user Broker over authenticated local IPC. It replaces synthetic global keystrokes and clipboard overwriting with explicit session routing, target retention across focus changes, overlapping background transcription, non-reconstructable display telemetry, live partial transcripts, operational status and stall reporting, provider-confirmed end-of-dictation intent, and focus-gated cross-application session transfer.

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
- **Provider:** A speech recognition or dictation engine that captures speech and produces transcripts over the Provider endpoint.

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
- Which operations (`start`, `begin`, `query_active`, `claim`) local policy permits per peer, how the Broker selects among multiple Providers, and local caps on concurrent sessions or total session lifetime.

A stricter Broker (such as a compositor) enforces policy through standard wire mechanisms: rejecting disallowed operations with `not_authorized`, omitting optional `target` metadata from Provider events, or directly replying `{ "accepted": false, "code": "policy" }` to Consumer `end`.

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

The Broker atomically writes `$DICTATION_API_HOME/endpoint.json` (`0600` on Unix) containing `major` (`1`), `minor` (`UInt32`), `transport` (`"unix"` or `"named_pipe"`), and at least one non-null endpoint path in `consumer` or `provider` (`1..=4096` octets, no control characters; starting with `/` for `"unix"` or `\\.\pipe\` for `"named_pipe"`). Sandboxed deployments MAY omit whichever endpoint the peer cannot access.

```json
{
  "major": 1,
  "minor": 0,
  "transport": "unix",
  "consumer": "/run/user/1000/dictation-api/consumer.sock",
  "provider": "/run/user/1000/dictation-api/provider.sock"
}
```

```json
{
  "major": 1,
  "minor": 0,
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

- **Command (peer to Broker):** `{ "id": UInt32, "op": String, ... }`. Reusing an `id` with a reply still in flight is a protocol error and closes the connection.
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

The Broker MUST bound per-connection outbound queues. An undelivered `visualization` or `live_transcript` event MAY be replaced by a newer frame or higher revision for the same session. Control and lifecycle events MUST NEVER be dropped; if a peer fails to drain its queue, the Broker closes the connection (optionally sending `disconnected(code: "slow_consumer")` first). On any deliberate close after writing a final frame, the Broker SHOULD flush and half-close the write side before closing the descriptor completely.

---

## 4. Versioning, forward compatibility, and extensions

Peers implementing different minor versions within `major == 1` MUST interoperate without synchronized upgrades.

### 4.1. Handshake and minor version negotiation

The first command on every connection MUST have `"op": "hello"` and arrive within `HELLO_TIMEOUT` (`5 s`), or the Broker closes the connection. Any other command before a successful `hello` fails with `not_authorized`; a duplicate `hello` after success fails with `invalid_state`. If `hello` fails with `invalid_argument`, the connection stays open until `HELLO_TIMEOUT`; if it fails with `limit_exceeded`, the Broker closes the connection after replying.

The Broker MUST inspect `hello.major` before applying the 1.0 schema. If `major != 1`, it MUST reply with `ApiError(code: "unsupported_version")` and close the connection. Otherwise it negotiates `effective_minor = min(broker_minor, peer_minor)` and returns `{ "major": 1, "minor": effective_minor, "features": [...] }`.

### 4.2. Forward-compatibility rules

Within `major == 1`, all implementations MUST follow four rules:

1. **Ignore unknown object properties:** Decoders MUST ignore unrecognized properties on every JSON object. Optional properties added in `1.x` MUST have deterministic defaults when omitted.
2. **Open enumerations:** `StatusState`, `SessionStatus.code`, `EndReply.code`, `EndedEvent.code`, `DisconnectedEvent.code`, and `ApiError.code` are open `OpenCode` strings. Decoders MUST NOT reject unknown values: treat unknown `EndReply.code` as rejection, unknown `StatusState` or `SessionStatus.code` generically while preserving `phase` and `stalled`, unknown `EndedEvent.code` as session termination (discarding previews), and unknown `ApiError.code` as command failure without disconnecting.
3. **Unknown operations:** After `hello`, an unrecognized `op` MUST fail with `ApiError(code: "unsupported_operation")` while leaving the connection open.
4. **Capability-gated events:** The Broker MUST NOT emit events gated by unnegotiated features or extensions; as defense in depth, peers SHOULD ignore unrecognized `event` names.

### 4.3. Optional features and extensions

All optional behavior is negotiated once during `hello` via `features` (`FeatureList`):

- **Core optional features (`OpenCode`):**
  - `"visualization"`: Display-only animation telemetry (`VisualizationFrame`).
  - `"live_transcript"`: Non-authoritative partial transcripts (`LiveTranscript`).
  - `"end_intent"`: Provider-confirmed non-optimistic Consumer `end`.
- **Versioned extensions (`ExtensionId`):** Reverse-DNS identifiers `<reverse-dns>.<name>@<major>` (for example, `org.example.word_timestamps@1`). Breaking changes increment `@<major>`.

Standard Version 1.0 operations (`start`, `begin`, `query_active`, `claim`, `target_updated`) are governed by Broker policy (`not_authorized` when restricted), not `features`.

During `hello`, each peer advertises supported `features` and the Broker replies with the subset it implements and permits (`consumer_features` or `provider_features`). Brokers MUST NOT advertise extensions they do not implement. For any session:

- When `captured == true`, active session features are `provider_features ∩ consumer_features`.
- When `captured == false`, active session features are `[]`.

Extensions define collision-resistant property names (prefixed with their namespace or `ExtensionId`), new `op` values, or new `event` values, and MUST NOT be used unless negotiated. Extensions MUST NOT add fields to `query_active`, its reply, `active_cleared`, or `disconnected`.

---

## 5. Session lifecycle and shared relay

### 5.1. Concurrency rule and session state variables

The Broker enforces **at most one capturing session** (in `Starting` or `Capturing`) across the entire Broker at a time, reflecting the single active microphone stream. Once capture finishes and a session moves to `Processing` or `Delivering`, a new session may immediately enter `Starting` or `Capturing` (from the same or another Consumer or Provider) while earlier sessions finish transcribing or delivering concurrently, up to local Broker resource limits (`limit_exceeded`).

For each non-terminal session, the Broker maintains:

| Variable | Type | Meaning |
|---|---|---|
| `id` | `SessionId` | Unique identifier assigned at creation |
| `provider` | Provider connection | Speech engine owning capture and transcription |
| `phase` | `Starting \| Capturing \| Processing \| Delivering` | Current lifecycle phase |
| `target` | Consumer connection or `null` | Owning Consumer (`captured = (target != null)`) |
| `pending_offers` | Set of Consumer connections | Unanswered connections for initial `offer` |
| `pending_transcript` | `Transcript \| null` | Final transcript buffered if `complete` arrives during `pending_offers` |
| `status` | `ProviderStatus` | Current Provider status (initialized on `Capturing` to `{ phase: "capturing", state: "ok" }`) |
| `latest_transcript` | `LiveTranscript \| null` | Most recent valid live preview (for `accept` and `claim` snapshots) |
| `pending_end` | `{ consumer_cmd_id, request_id, deadline } \| null` | Unresolved Consumer `end` command, if any |
| `last_request_id` | Integer (`0..=2^53-1`) | Highest `request_id` issued for `end_requested` (initially `0`) |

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
                                 |           live_transcript, end,
                                 |           claim (if captured)
                                 | status(phase="processing")
                                 | OR resolve_end(accepted=true)
  === Concurrent per Broker: 0..N in Processing / Delivering ========
                                 v
                          +-------------+
                          | Processing  |<-- live_transcript, status
                          +------+------+
                                 | complete (also valid from Capturing;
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
  or an optional local Broker max-session-lifetime cap (disarmed in
  Delivering) terminate a session directly.

              Figure 2: Session Lifecycle State Machine
```

Once captured (`target != null`), a session NEVER reverts to uncaptured (`target == null`). Offer resolution (`pending_offers`) runs orthogonally to `phase`: entering `Capturing` immediately on `begin` lets Providers stream updates while the Consumer answers `offer`, and buffering `complete` during `pending_offers` keeps short dictations from racing offer acceptance.

#### Peer disconnect matrix (applied per affected session)

| Phase | Owning Consumer Disconnects | Provider Disconnects |
|---|---|---|
| `Starting` | Abort session; emit `ended(consumer_disconnected)` to Provider | Abort session; reply `provider_unavailable` to pending `start` |
| `Capturing` / `Processing` (captured) | Abort session (fail-closed); emit `ended(consumer_disconnected)` to Provider | Abort session; reply `invalid_state` to any pending `end`; emit `ended(provider_disconnected)` to Consumer |
| `Capturing` / `Processing` (uncaptured) | Remove from `pending_offers`; if last pending offer, emit `target_updated(captured: false, features: [])` | Abort session; emit `ended(provider_disconnected)` to remaining `pending_offers` |
| `Delivering` | If `target`: terminate and emit `finished(applied: false)` to Provider. If in `pending_offers`: remove; if last offer, terminate and emit `finished(applied: false)` | Keep session in `Delivering` until offer/delivery resolves (Broker already holds final transcript) |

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

#### 5.4.2. Live partial transcripts (`LiveTranscript`)

Non-authoritative partial preview snapshots during `Capturing` and `Processing`:

- **`revision`** (`PositiveSafeInt`, REQUIRED): Strictly increasing per session starting at `1` (`revision <= last_revision` fails with `invalid_argument`).
- **`committed`** (`String`, REQUIRED): Stable prefix (may be `""`).
- **`tentative`** (`String`, REQUIRED): Unstable trailing hypothesis (may be `""`).

The displayed preview is `committed + tentative` with no implicit whitespace added. Sending empty strings for both with a higher `revision` clears the preview. Final `transcript` replaces previews; `ended` discards them without committing.

```json
{ "revision": 4, "committed": "We should ship the draft ", "tentative": "tonight" }
```

#### 5.4.3. Operational status and connection stall watchdog

Four failure/status conditions are distinguished unambiguously:

1. **Broker crash or shutdown:** Transport closes (`disconnected` precedes graceful shutdown; bare EOF indicates an abrupt Broker crash).
2. **Provider crash:** Provider transport drops; Broker emits `ended(code: "provider_disconnected")` on every `Capturing`/`Processing` session of that Provider.
3. **Hung or silent Provider:** Provider stays connected while owning `>= 1` `Capturing` or `Processing` session, but sends no valid command for `STALL_TIMEOUT` (`1 s`); Broker stamps `stalled: true` and emits `status` on all of that Provider's captured `Capturing`/`Processing` sessions.
4. **Healthy Provider substate or recoverable error:** Provider sends atomic per-session `status` updates (`ProviderStatus`).

`ProviderStatus` (Provider to Broker; `stalled` FORBIDDEN) and `SessionStatus` (Broker to Consumer; `stalled` REQUIRED and Broker-stamped):

- **`phase`** (`String`, REQUIRED): `"capturing"` or `"processing"`. Moving from `"processing"` back to `"capturing"` fails with `invalid_argument`.
- **`state`** (`OpenCode`, REQUIRED): Standard values `"ok"`, `"retrying"`, `"degraded"`, `"error"`.
- **`stalled`** (`Boolean`, REQUIRED in `SessionStatus` only): `true` while the Provider connection's `STALL_TIMEOUT` has expired; `false` otherwise, orthogonal to `phase`, `state`, and `code`.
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

The Broker maintains one `STALL_TIMEOUT` (`1 s`) timer and one `stalled` boolean per Provider connection, armed whenever that Provider owns `>= 1` session in `Capturing` or `Processing` and disarmed (`stalled = false`) otherwise. Every valid Provider command resets the timer. When a valid Provider command arrives while `stalled` is `true`, the Broker clears `stalled = false` and updates all of that Provider's captured `Capturing`/`Processing` sessions: a `status` command emits one combined `status` event on its target session, `complete` or `cancel` proceeds directly to `transcript` or `ended` on its target session, and all other affected sessions receive an updated `status(stalled: false)` event before the command's own event (if any). Providers SHOULD send `heartbeat` roughly every `500 ms` while they own any `Capturing`/`Processing` session and no other commands are flowing.

#### 5.4.4. Final transcript (`Transcript`)

- **`text`** (`String`, REQUIRED): Final authoritative recognized text, bounded by `MAX_FRAME_BYTES`.
- **`submit`** (`Boolean`, OPTIONAL, default `false`): Advisory signal that the user spoke a submit command (such as "press enter") and the Consumer should submit the target input after inserting `text`.

Empty `text` (`""`) is valid only when `submit` is `true` (a spoken submit command with no preceding words); the Broker MUST reject `text: ""` with `submit` absent or `false` using `invalid_argument`. If capture finishes with zero recognized speech and no submit command, the Provider MUST call `cancel(code: "no_speech")`.

```json
{ "text": "Ship the draft.", "submit": true }
```

#### 5.4.5. Transfer-safe stream filtering

While a session is uncaptured, or after `claim` changes the owning Consumer, the Broker still accepts any Provider `visualization` (`Capturing`) and `live_transcript` (`Capturing`/`Processing`) permitted by `provider_features`, updates `status` and `latest_transcript`, and forwards to the owning Consumer only streams present in `provider_features ∩ consumer_features`.

---

## 6. Consumer protocol

Consumers connect to the Consumer endpoint and conform to [`schema/ddp-consumer.schema.json`](./schema/ddp-consumer.schema.json). All session-scoped commands fail with `unknown_session` if `session` does not exist or is not owned by the caller (or, for `accept`/`decline`, not in `pending_offers`).

### 6.1. Handshake (`hello`)

First command on every Consumer connection (Section 4.1).

- **Request:** `hello { major: 1, minor: UInt32, application: ApplicationInfo, features?: FeatureList }`
- **Reply (`HelloReply`):** `{ major: 1, minor: effective_minor, features: consumer_features }`

```json
{
  "id": 1,
  "op": "hello",
  "major": 1,
  "minor": 0,
  "application": { "id": "org.example.editor", "name": "Example Editor" },
  "features": ["visualization", "live_transcript", "end_intent"]
}
```

```json
{ "id": 1, "ok": { "major": 1, "minor": 0, "features": ["visualization", "live_transcript", "end_intent"] } }
```

### 6.2. Starting a dictation (`start`) and handling offers (`offer`, `accept`, `decline`)

#### `start`

Expresses explicit user intent to start a new dictation targeting this focused Consumer (for example, an app-local hotkey). Request: `{ "op": "start" }`.

The Broker checks in order:
1. Local policy permits `start` (`not_authorized`).
2. Caller's Application Instance currently holds OS focus (`not_focused`, checked before session state).
3. Local rate and concurrent-session limits (`limit_exceeded`).
4. No session is in `Starting` or `Capturing`: if another Application Instance owns one or it is uncaptured, reject with `other_dictation_active` (never transferring it); if caller's own Application Instance owns one, reject with `invalid_state`. Earlier sessions in `Processing` or `Delivering` do NOT block `start`.
5. A Provider is connected (`provider_unavailable`).

Once checks pass, target retention applies even if focus shifts while waiting. The Broker enters `Starting` (`START_TIMEOUT = 5 s`) and sends `start_session(captured: true)` to the selected Provider. On `start_result(accepted: true)`, the Broker enters `Capturing` and replies `SessionSnapshot`. If the Provider rejects, disconnects, or times out (`ended(code: "timeout")` sent to Provider), the Broker terminates the session and replies `provider_unavailable`.

#### `offer`, `accept`, and `decline`

When a Provider calls `begin` (or a Broker-triggered `start_session` confirms) while a Consumer Application Instance holds focus, the Broker issues `offer` once at session start (never re-issued on later focus changes). If multiple connections belong to that Application Instance and the focused surface does not identify one, the Broker MAY fan out `offer` to all connections in that instance. Focus was verified at session start; subsequent focus changes do NOT expire `offer`.

- **`accept { session }`:** Before calling `accept`, the Consumer MUST bind its local insertion target. Valid while caller is in `pending_offers` (else `unknown_session`, or `invalid_state` if caller already owns `session`). Sets `target = caller`, emits `ended(code: "offer_expired")` to sibling pending connections, clears `pending_offers`, emits `target_updated(captured: true)` to Provider, and replies `SessionSnapshot`. If `complete` already buffered `pending_transcript` (in `Delivering`), the Broker immediately enqueues `transcript` after the reply and arms `DELIVERY_TIMEOUT` (`10 s`).
- **`decline { session }`:** Replies `{}` (`EmptyOk`). Removes caller from `pending_offers`; if `pending_offers` becomes empty, emits `target_updated(captured: false, features: [])` (or terminates with `finished(applied: false)` if already in `Delivering`).
- **Offer timeout:** If `OFFER_TIMEOUT` (`5 s`) elapses before any connection accepts, the Broker emits `ended(code: "offer_expired")` to all remaining `pending_offers`, clears `pending_offers`, and emits `target_updated(captured: false, features: [])` (or terminates with `finished(applied: false)` if already in `Delivering`).

### 6.3. Focus-gated discovery and transfer (`query_active`, `active_cleared`, `claim`)

Starting a dictation (`start`) and moving an active dictation (`claim`) are distinct user intents. Discovery and transfer apply strictly to the unique **external capturing session**: a session in `Capturing` with `target != null`, `pending_offers` empty, and `target` outside the caller's Application Instance. Uncaptured sessions and `Processing`/`Delivering` sessions are not claimable.

Per genuine focus acquisition of an Application Instance (not reset by switching internal windows of that same Application Instance), the Broker enforces:

- At most **one** `query_active` within `FOCUS_QUERY_WINDOW` (`2 s`) of focus acquisition.
- At most **one** unsuccessful `claim` probe per focus stay; after one failed probe, further `claim` calls during that stay fail unconditionally with `claim_unavailable` without checking session state.

#### `query_active`

Request: `{ "op": "query_active" }`. Checks policy (`not_authorized`), OS focus (`not_focused`, budget untouched), and unused budget within `FOCUS_QUERY_WINDOW` (`query_unavailable`). Marks the query budget spent unconditionally. If an external capturing session exists, registers a one-shot `active_cleared` notice for this connection and replies `{ "active": true }`; otherwise replies `{ "active": false }`.

#### `active_cleared`

Parameterless event `{ "event": "active_cleared" }` emitted once if a session previously disclosed as `{ "active": true }` leaves `Capturing`, terminates, or is claimed elsewhere while the Consumer stays focused. Focus loss cancels the subscription silently, and Consumers MUST hide their transfer prompt on focus loss. Never sent to the connection whose `claim` succeeded.

#### `claim`

Moves the external capturing session into this Consumer upon explicit user action (either after `query_active` returned `true`, or after `start` returned `other_dictation_active`). Before sending `claim`, the Consumer MUST capture its local insertion target.

Request: `{ "op": "claim" }`. Checks policy (`not_authorized`), OS focus (`not_focused`), and unused failed-`claim` probe (`claim_unavailable`). If no external capturing session exists, marks the failed-`claim` probe spent and rejects with `claim_unavailable`. Otherwise atomically: rejects any `pending_end` on the prior owner with `ApiError(invalid_state)`, sets `target = caller`, emits `ended(code: "transferred")` to the prior owner (without identifying caller), emits `target_updated(captured: true)` to the Provider, and replies `SessionSnapshot`.

### 6.4. Session control (`end`, `ack`, `cancel`) and `SessionSnapshot`

- **`end { session }`:** Non-optimistic user intent to stop capturing and transcribe (unlike `cancel`, which discards audio). Requires `"end_intent"` in active session features (`unsupported_feature`), `phase == Capturing`, and `pending_end == null` (`invalid_state`; permitted while `stalled == true`). The Broker increments `last_request_id`, sends `end_requested(session, request_id)` to the Provider, arms `END_INTENT_TIMEOUT` (`5 s`), and holds the reply until resolution:
  - Provider `resolve_end(accepted: true)` or Provider `status(phase: "processing")` / `complete`: transitions to `Processing` and replies `{ "accepted": true }` (before forwarding `status` or `transcript`).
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

Contains `session` (`SessionId`), `provider` (`NonEmptyIdentifier`), `features` (`FeatureList`, equal to `provider_features ∩ consumer_features`), `status` (`SessionStatus`, with `phase: "processing"` if `complete` already buffered during `pending_offers`), and optional `latest_transcript` (`LiveTranscript|null`, included only when `"live_transcript"` is active).

```json
{
  "id": 3,
  "ok": {
    "session": "s-42",
    "provider": "Local ASR",
    "features": ["visualization", "live_transcript"],
    "status": { "phase": "capturing", "state": "ok", "stalled": false },
    "latest_transcript": { "revision": 2, "committed": "Hello ", "tentative": "world" }
  }
}
```

### 6.5. Consumer events reference

| `event` | Properties | Meaning |
|---|---|---|
| `offer` | `session`, `provider`, `features` | Initial session offer to focused Application Instance (Section 6.2) |
| `visualization` | `session`, `frame` (`VisualizationFrame`) | Coarse display animation frame (Section 5.4.1) |
| `live_transcript` | `session`, `transcript` (`LiveTranscript`) | Non-authoritative partial preview (Section 5.4.2) |
| `status` | `session`, `status` (`SessionStatus`) | Operational status or stall update (Section 5.4.3) |
| `transcript` | `session`, `transcript` (`Transcript`) | Final authoritative transcript; Consumer MUST answer with `ack` (Section 5.4.4) |
| `ended` | `session`, `code`, `message?` | Terminal abortion, offer expiry, `no_speech`, or transfer (Section 8.2) |
| `active_cleared` | *(none)* | External capturing session no longer claimable (Section 6.3) |
| `disconnected` | `code`, `message?` | Broker closing connection (Section 8.2) |

---

## 7. Provider protocol

Providers connect to the Provider endpoint and conform to [`schema/ddp-provider.schema.json`](./schema/ddp-provider.schema.json). Session-scoped commands fail with `unknown_session` if `session` does not exist or belongs to another Provider.

### 7.1. Handshake (`hello`)

First command on every Provider connection (Section 4.1).

- **Request:** `hello { major: 1, minor: UInt32, name: NonEmptyIdentifier, features?: FeatureList }`
- **Reply (`HelloReply`):** `{ major: 1, minor: effective_minor, features: provider_features }`

```json
{ "id": 1, "op": "hello", "major": 1, "minor": 0, "name": "Local ASR", "features": ["visualization", "live_transcript", "end_intent"] }
```

### 7.2. Session initiation (`begin`, `start_session`, `start_result`)

#### `begin`

Initiates a capturing session from a Provider trigger. Request: `{ "op": "begin" }`. Fails with `not_authorized` if disallowed by Broker policy, `limit_exceeded` if concurrent-session limits are reached, `invalid_state` if this Provider already owns a session in `Starting`/`Capturing`, or `other_dictation_active` if another Provider owns one. Earlier `Processing`/`Delivering` sessions do NOT block `begin`.

On success, creates the session in `Capturing`, replies `{ "session": SessionId }`, and either issues `offer` to the focused Consumer Application Instance or immediately emits `target_updated(captured: false, features: [])`.

#### `start_session` and `start_result`

When a Consumer calls `start`, or an external Broker trigger initiates dictation, the Broker emits `start_session { session, captured, target?, features }` (`target` omitted or `null` and `features: []` when `captured: false`, or `target` omitted under privacy policy).

The Provider MUST answer within `START_TIMEOUT` (`5 s`) via `start_result { session, accepted, message? }` (`message` ignored when `accepted: true`), replying `{}`. Fails with `invalid_state` outside `Starting`. On a Broker-triggered session (`captured: false`), `start_result(accepted: true)` enters `Capturing` and issues `offer` or `target_updated(captured: false, features: [])` identically to `begin`.

### 7.3. Target updates (`target_updated`)

Emitted as `target_updated { session, captured, target?, features }` when initial `offer` resolution completes or when a focused Consumer claims the session (`target` MUST be omitted or `null` and `features` MUST be `[]` when `captured: false`). Receiving `target_updated` implicitly supersedes any earlier unanswered `end_requested`.

```json
{
  "event": "target_updated",
  "session": "s-42",
  "captured": true,
  "target": { "id": "org.example.chat", "name": "Example Chat" },
  "features": ["visualization", "live_transcript"]
}
```

### 7.4. Streaming, liveness, end resolution, completion, and cancellation

Every command below replies `{}` (`EmptyOk`) and resets the Provider connection's `STALL_TIMEOUT` (Section 5.4.3):

- **`visualization { session, frame }`:** Valid in `Capturing` only; requires `"visualization"` in `provider_features` (`unsupported_feature`).
- **`live_transcript { session, transcript }`:** Valid in `Capturing` or `Processing`; requires `"live_transcript"` in `provider_features` (`unsupported_feature`).
- **`status { session, status }`:** Valid in `Capturing` or `Processing`. Atomically replaces the session's `ProviderStatus`. Moving `phase` to `"processing"` auto-accepts any `pending_end`.
- **`heartbeat`:** Valid anytime after `hello` (no `session` field). Resets `STALL_TIMEOUT` without modifying session status; emits no Consumer event unless clearing `stalled: true`.
- **`resolve_end { session, request_id, accepted, code?, message? }`:** Answers `end_requested` within `END_INTENT_TIMEOUT` (`5 s`). If `request_id > last_request_id`, fails with `invalid_argument`. If `request_id` matches `pending_end`, resolves Consumer `end` (Section 6.4; `accepted: true` transitions to `Processing` and ignores `code`/`message`). For stale `request_id <= last_request_id` (after timeout or transfer): `accepted: true` while still in `Capturing` MUST fail with `invalid_state` so the Provider never silently stops its microphone while the Broker stays in `Capturing`; `accepted: false`, or any stale `resolve_end` in `Processing`/`Delivering`, succeeds as a no-op `{}`.
- **`complete { session, transcript }`:** Valid in `Capturing` or `Processing` (auto-accepts any `pending_end`).
  - If `target != null`: moves to `Delivering`, emits `transcript` to Consumer, and arms `DELIVERY_TIMEOUT` (`10 s`). Upon `ack`, Consumer disconnect, or timeout (sending `ended(code: "timeout")` to Consumer), terminates the session and emits `finished` (`applied: false` on disconnect/timeout).
  - If `target == null` and `pending_offers` is non-empty: moves to `Delivering`, sets `status.phase = "processing"`, and buffers `transcript` until `accept` or offer expiry (Section 6.2).
  - If `target == null` and `pending_offers` is empty: terminates immediately and emits `finished(applied: false)`. (For uncaptured sessions, Providers MAY instead terminate with `cancel` once capture ends to avoid transmitting private text through the Broker.)
- **`cancel { session, code?, message? }`:** Valid in `Capturing` or `Processing` (`invalid_state` in `Starting`/`Delivering`). Default `code` is `"user_cancelled"`. Terminates the session (failing any `pending_end` with `invalid_state`) and emits `ended` to `target` or remaining `pending_offers`.

```json
{ "id": 5, "op": "status", "session": "s-42", "status": { "phase": "processing", "state": "ok", "code": "uploading" } }
```

```json
{ "id": 6, "op": "heartbeat" }
```

### 7.5. Provider events reference

| `event` | Properties | Meaning |
|---|---|---|
| `start_session` | `session`, `captured`, `target?`, `features` | Broker instruction to start capture; answer with `start_result` (Section 7.2) |
| `target_updated` | `session`, `captured`, `target?`, `features` | Offer resolved or session claimed by another Consumer (Section 7.3) |
| `end_requested` | `session`, `request_id` | Consumer requested end of capture; answer with `resolve_end` (Section 7.4) |
| `finished` | `session`, `applied`, `message?` | Final delivery outcome after `ack`, disconnect, timeout, or uncaptured completion (Section 7.4) |
| `ended` | `session`, `code`, `message?` | Terminal abortion, disconnect, or timeout (Section 8.2) |
| `disconnected` | `code`, `message?` | Broker closing connection (Section 8.2) |

---

## 8. Errors, bounds, and timeouts

### 8.1. Error taxonomy and standard `ApiError` codes

Failures are separated into four layers: **framing/transport errors** (close connection), **request errors** (`ApiError`, leave connection open and state unchanged except `unsupported_version` and `limit_exceeded` on `hello`), **operational status** (`SessionStatus`, non-terminal while session stays open), and **session termination** (`ended`). Peers MUST branch on `code`, never `message`.

| `ApiError.code` | Meaning |
|---|---|
| `unsupported_version` | `hello.major != 1`; Broker closes connection after replying |
| `unsupported_operation` | Unrecognized `op` after `hello`; connection stays open |
| `invalid_argument` | Schema violation, invalid `icon_png`, invalid frame/revision, backward `phase`, empty `Transcript` without `submit: true`, or unissued `request_id` |
| `not_authorized` | Pre-`hello` command or operation disallowed by local Broker policy |
| `not_focused` | Caller's Application Instance does not hold desktop focus |
| `other_dictation_active` | `start` or `begin` rejected because another session is in `Starting` or `Capturing` |
| `query_unavailable` | `query_active` budget already spent or `FOCUS_QUERY_WINDOW` elapsed |
| `claim_unavailable` | No external capturing session exists, or failed-`claim` probe limit reached |
| `unknown_session` | `session` does not exist, has terminated, or is not owned/offered to caller |
| `invalid_state` | Operation illegal in current connection or session phase, or interrupted `end` |
| `unsupported_feature` | Feature or extension was not negotiated in `hello` |
| `limit_exceeded` | Connection, concurrent-session, or rate limit exceeded (closes on `hello`) |
| `provider_unavailable` | No Provider connected, or Provider rejected, disconnected during, or timed out `start_session` |

### 8.2. Session termination and disconnect codes

| `ended.code` | Recipient | Meaning |
|---|---|---|
| `user_cancelled` | Peer | Aborted by user or peer `cancel` |
| `transferred` | Prior Consumer | Ownership moved to another focused Consumer via `claim` |
| `provider_disconnected` | Consumer / Offered | Provider dropped during `Capturing` or `Processing` |
| `consumer_disconnected` | Provider | Owning Consumer dropped during `Starting`, `Capturing`, or `Processing` |
| `offer_expired` | Offered Consumer | `offer` timed out or was superseded by a sibling connection |
| `no_speech` | Consumer | Capture ended with no recognized speech |
| `timeout` | Peer | `START_TIMEOUT` (Provider), `DELIVERY_TIMEOUT` (Consumer), or Broker lifetime cap (both) |
| `error` | Peer | Unrecoverable failure terminated the session |

| `disconnected.code` | Meaning |
|---|---|
| `broker_shutdown` | Broker is shutting down gracefully |
| `protocol_error` | Peer violated framing or reused an in-flight command `id` |
| `slow_consumer` | Peer failed to drain its outbound queue |

Unexpected transport EOF without a preceding `disconnected` event indicates an abrupt Broker crash.

### 8.3. Normative bounds and protocol timeouts

Implementations MUST enforce these five bounds (string octet limits are defined in Section 2.3 and companion schemas):

| Bound | Limit | Timeout | Duration |
|---|---|---|---|
| `MAX_FRAME_BYTES` | `1048576` octets (1 MiB, incl. `LF`) | `HELLO_TIMEOUT` | `5 s` |
| `MAX_ICON_BYTES` | `65536` octets (64 KiB decoded PNG) | `START_TIMEOUT` | `5 s` |
| `MAX_ICON_DIMENSION` | `256` px (`1..=256`, width and height) | `OFFER_TIMEOUT` | `5 s` |
| `MAX_VISUALIZATION_BANDS` | `16` bands (`1..=16`) | `STALL_TIMEOUT` | `1 s` |
| `MAX_VISUALIZATION_HZ` | `30` Hz outbound per session | `DELIVERY_TIMEOUT` | `10 s` |
| | | `END_INTENT_TIMEOUT` | `5 s` |
| | | `FOCUS_QUERY_WINDOW` | `2 s` |

A Broker SHOULD permit at least `8` concurrent non-terminal sessions so overlapping `Processing`/`Delivering` sessions work reliably, and MAY enforce a local maximum session lifetime across `Starting`, `Capturing`, and `Processing` (RECOMMENDED `>= 600 s`, disarmed in `Delivering`), terminating expired sessions with `ended(code: "timeout")`.

---

## 9. Security and privacy considerations

### 9.1. Local IPC isolation and peer authentication

Per-user Unix permissions (`0700`/`0600`), Windows user-SID DACLs, and kernel peer credentials prevent cross-user access and PID spoofing. Splitting Consumer and Provider endpoints allows sandboxes to grant desktop apps Consumer access without allowing arbitrary processes to impersonate speech Providers.

### 9.2. Focus privacy and silent-recording prevention

Background applications MUST NOT learn whether the user is dictating elsewhere. Checking OS focus before session state ensures unfocused callers always receive `not_focused`, while single-use focus-acquisition budgets (`query_active`, failed `claim`), strict `{ "active": true | false }` answers, and `unknown_session` responses prevent multi-process polling and owner-identity leaks.

Because `start` originates from a Consumer, deployments permitting Consumer `start` SHOULD display a trusted, user-visible recording indicator outside Consumer control (long enough to expose start/cancel flapping) with a stop/cancel control. Compositor Brokers may additionally gate `start` on a recent user-input gesture or per-app permission.

### 9.3. Fail-closed delivery and visualization privacy

Fail-closed delivery (Section 2.2) prevents a captured dictation from leaking into an unrelated focused window (such as a password prompt or shell) if the target fails to acknowledge or disconnects. Bounding `VisualizationFrame` to scalar `level` and at most `16` heavily smoothed coarse bands at `<= 30 Hz` prevents speech reconstruction from animation telemetry.

### 9.4. Metadata, display sanitization, and parser hardening

Validating `icon_png` as bounded inline PNG bytes prevents local file reads, device-node blocking, SVG script or external-reference attacks, decompression bombs, and IP-leaking URL lookups. Brokers under strict privacy policies may omit `target` from Provider events. Following Section 9.2 of [RFC4251], Consumers rendering `LiveTranscript`, `Transcript.text`, or `DiagnosticMessage` in terminals or rich-text surfaces SHOULD sanitize control sequences and bidirectional override characters. Brokers MUST enforce `MAX_FRAME_BYTES` before JSON parsing, reject duplicate keys and malformed UTF-8 [RFC7493], bound JSON nesting depth, and enforce connection, queue, and rate limits (`limit_exceeded`).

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
