//! Shared DDP 0.1 validation helpers for Broker and Client implementations.

use crate::{
    FEATURE_CONTEXT, FEATURE_LIVE_TRANSCRIPT_EDIT, MAX_CONTEXT_ITEMS, MAX_CONTEXT_TEXT_BYTES,
    MAX_CONTEXT_TOTAL_BYTES, MAX_CONTEXT_VOCABULARY, MAX_DIAGNOSTIC_MESSAGE_BYTES,
    MAX_ENDPOINT_PATH_BYTES, MAX_EXTENSION_ID_BYTES, MAX_FEATURES, MAX_IDENTIFIER_BYTES,
    MAX_OPEN_CODE_BYTES, MAX_SAFE_INT, MAX_SECURITY_LEVELS, MAX_SESSION_ID_BYTES,
    MAX_VISUALIZATION_BANDS, PROTOCOL_MAJOR,
    constants::error_codes,
    consumer::{ConsumerEvent, ConsumerRequest, SessionSnapshot},
    png::validate_icon_png as png_validate_icon_png,
    provider::{ProviderEvent, ProviderRequest},
    types::{
        ApiError, ApplicationInfo, ContextItem, DictationContext, Endpoint, HelloReply,
        LiveTranscript, LiveTranscriptEdit, ProviderStatus, SessionStatus, Transcript, Transport,
        VisualizationFrame,
    },
};
use std::collections::HashSet;

pub use crate::png::{PngMetadata, validate_icon_png};

/// Validation error indicating a DDP 0.1 schema or bounds violation (`invalid_argument`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    pub field: &'static str,
    pub detail: String,
}

impl ValidationError {
    pub fn new(field: &'static str, detail: impl Into<String>) -> Self {
        Self {
            field,
            detail: detail.into(),
        }
    }

    /// Convert to a DDP `ApiError` with code `invalid_argument` and bounded `DiagnosticMessage`.
    pub fn into_api_error(self) -> ApiError {
        let mut msg = format!("{}: {}", self.field, self.detail);
        truncate_diagnostic_message(&mut msg);
        ApiError::new(error_codes::INVALID_ARGUMENT, msg)
    }
}

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.field, self.detail)
    }
}

impl std::error::Error for ValidationError {}

fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x1F || b == 0x7F)
}

fn has_disallowed_context_control(s: &str) -> bool {
    s.bytes()
        .any(|b| (b <= 0x1F && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F)
}

/// Sanitize and truncate an arbitrary error string so it is always a valid `DiagnosticMessage`.
pub(crate) fn truncate_diagnostic_message(msg: &mut String) {
    let cleaned: String = msg
        .chars()
        .map(|c| {
            let b = c as u32;
            if b <= 0x1F || b == 0x7F { ' ' } else { c }
        })
        .collect();
    *msg = cleaned;
    if msg.is_empty() {
        msg.push_str("invalid argument");
        return;
    }
    if msg.len() > MAX_DIAGNOSTIC_MESSAGE_BYTES {
        let mut cut = MAX_DIAGNOSTIC_MESSAGE_BYTES;
        while cut > 0 && !msg.is_char_boundary(cut) {
            cut -= 1;
        }
        msg.truncate(cut);
    }
}

/// Validate `PositiveSafeInt`: integer in `1..=9007199254740991` (`2^53 - 1`, RFC §2.3).
pub fn validate_positive_safe_int(value: u64, field: &'static str) -> Result<(), ValidationError> {
    if (1..=MAX_SAFE_INT).contains(&value) {
        Ok(())
    } else {
        Err(ValidationError::new(
            field,
            format!("must be in 1..={MAX_SAFE_INT}, got {value}"),
        ))
    }
}

/// Validate `NonNegativeSafeInt`: integer in `0..=9007199254740991` (`2^53 - 1`, RFC §2.3).
pub fn validate_non_negative_safe_int(
    value: u64,
    field: &'static str,
) -> Result<(), ValidationError> {
    if value <= MAX_SAFE_INT {
        Ok(())
    } else {
        Err(ValidationError::new(
            field,
            format!("must be in 0..={MAX_SAFE_INT}, got {value}"),
        ))
    }
}

/// Validate `NormalizedUnit`: finite JSON number in `0.0..=1.0` (RFC §2.3).
pub fn validate_normalized_unit(value: f64, field: &'static str) -> Result<(), ValidationError> {
    if value.is_finite() && (0.0..=1.0).contains(&value) {
        Ok(())
    } else {
        Err(ValidationError::new(
            field,
            format!("must be a finite number in 0.0..=1.0, got {value}"),
        ))
    }
}

/// Validate `NonEmptyIdentifier`: UTF-8 string of `1..=256` octets with no ASCII controls (RFC §2.3).
pub fn validate_non_empty_identifier(s: &str) -> Result<(), ValidationError> {
    validate_bounded_no_control(s, MAX_IDENTIFIER_BYTES, "identifier")
}

/// Validate `SessionId`: UTF-8 string of `1..=128` octets with no ASCII controls (RFC §2.3).
pub fn validate_session_id(s: &str) -> Result<(), ValidationError> {
    validate_bounded_no_control(s, MAX_SESSION_ID_BYTES, "session")
}

/// Validate `DiagnosticMessage`: UTF-8 string of `1..=256` octets with no ASCII controls (RFC §2.3).
pub fn validate_diagnostic_message(s: &str) -> Result<(), ValidationError> {
    validate_bounded_no_control(s, MAX_DIAGNOSTIC_MESSAGE_BYTES, "message")
}

fn validate_bounded_no_control(
    s: &str,
    max_bytes: usize,
    field: &'static str,
) -> Result<(), ValidationError> {
    if s.is_empty() || s.len() > max_bytes {
        return Err(ValidationError::new(
            field,
            format!("UTF-8 byte length must be in 1..={max_bytes}, got {}", s.len()),
        ));
    }
    if has_ascii_control(s) {
        return Err(ValidationError::new(
            field,
            "must not contain ASCII control characters",
        ));
    }
    Ok(())
}

/// Validate `OpenCode`: lowercase ASCII snake_case string of `1..=64` octets (RFC §2.3).
pub fn validate_open_code(s: &str) -> Result<(), ValidationError> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_OPEN_CODE_BYTES {
        return Err(ValidationError::new(
            "code",
            format!(
                "open code length must be in 1..={MAX_OPEN_CODE_BYTES}, got {}",
                bytes.len()
            ),
        ));
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err(ValidationError::new(
            "code",
            "open code must start with a lowercase ASCII letter",
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(ValidationError::new(
            "code",
            "open code may contain only lowercase ASCII letters, digits, and '_'",
        ));
    }
    Ok(())
}

/// Validate `ExtensionId`: `<reverse-dns>.<name>@<major>` of `<= 128` ASCII octets (RFC §2.3).
pub fn validate_extension_id(s: &str) -> Result<(), ValidationError> {
    if s.is_empty() || s.len() > MAX_EXTENSION_ID_BYTES {
        return Err(ValidationError::new(
            "extension_id",
            format!(
                "extension id length must be in 1..={MAX_EXTENSION_ID_BYTES}, got {}",
                s.len()
            ),
        ));
    }
    let (name_part, major_part) = s.split_once('@').ok_or_else(|| {
        ValidationError::new("extension_id", "extension id must contain '@<major>'")
    })?;
    if major_part.contains('@') {
        return Err(ValidationError::new(
            "extension_id",
            "extension id must contain only one '@'",
        ));
    }

    // ext-major = %x31-39 *8DIGIT ; integer 1..=999999999
    let major_bytes = major_part.as_bytes();
    if major_bytes.is_empty()
        || major_bytes.len() > 9
        || !(b'1'..=b'9').contains(&major_bytes[0])
        || !major_bytes[1..].iter().all(u8::is_ascii_digit)
    {
        return Err(ValidationError::new(
            "extension_id",
            "extension major version must be 1..=999999999 without leading zeros",
        ));
    }

    // ext-label 1*( "." ext-label )
    let mut label_count = 0usize;
    for label in name_part.split('.') {
        label_count += 1;
        let lb = label.as_bytes();
        if lb.is_empty() || !lb[0].is_ascii_alphabetic() {
            return Err(ValidationError::new(
                "extension_id",
                "extension labels must be non-empty and start with an ASCII letter",
            ));
        }
        if !lb[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return Err(ValidationError::new(
                "extension_id",
                "extension labels may contain only ASCII letters, digits, '-', and '_'",
            ));
        }
    }
    if label_count < 2 {
        return Err(ValidationError::new(
            "extension_id",
            "extension id must have at least two dot-separated labels",
        ));
    }

    Ok(())
}

/// Validate `FeatureId`: either an `OpenCode` or an `ExtensionId` (RFC §2.3).
pub fn validate_feature_id(s: &str) -> Result<(), ValidationError> {
    if validate_open_code(s).is_ok() || validate_extension_id(s).is_ok() {
        Ok(())
    } else {
        Err(ValidationError::new(
            "features",
            format!("invalid feature identifier '{s}'"),
        ))
    }
}

/// Validate `FeatureList`: at most `MAX_FEATURES` (64) unique valid `FeatureId` entries (RFC §2.3).
pub fn validate_feature_list(features: &[String]) -> Result<(), ValidationError> {
    if features.len() > MAX_FEATURES {
        return Err(ValidationError::new(
            "features",
            format!("feature list exceeds maximum of {MAX_FEATURES} items"),
        ));
    }
    let mut seen = HashSet::with_capacity(features.len());
    for feature in features {
        validate_feature_id(feature)?;
        if !seen.insert(feature.as_str()) {
            return Err(ValidationError::new(
                "features",
                format!("duplicate feature '{feature}'"),
            ));
        }
    }
    Ok(())
}

/// Validate `SecurityLevelList`: `1..=MAX_SECURITY_LEVELS` (64) unique valid `OpenCode` entries (RFC §5.5).
pub fn validate_security_level_list(
    levels: &[String],
    field: &'static str,
) -> Result<(), ValidationError> {
    if levels.is_empty() || levels.len() > MAX_SECURITY_LEVELS {
        return Err(ValidationError::new(
            field,
            format!(
                "security level list length must be in 1..={MAX_SECURITY_LEVELS}, got {}",
                levels.len()
            ),
        ));
    }
    let mut seen = HashSet::with_capacity(levels.len());
    for level in levels {
        validate_open_code(level).map_err(|e| ValidationError::new(field, e.detail))?;
        if !seen.insert(level.as_str()) {
            return Err(ValidationError::new(
                field,
                format!("duplicate security level '{level}'"),
            ));
        }
    }
    Ok(())
}

/// Validate a `HelloReply` payload against DDP 0.1 schema and bounds (RFC §4.1, §5.5).
pub fn validate_hello_reply(reply: &HelloReply) -> Result<(), ValidationError> {
    if reply.major != PROTOCOL_MAJOR {
        return Err(ValidationError::new(
            "major",
            format!("expected major {PROTOCOL_MAJOR}, got {}", reply.major),
        ));
    }
    validate_feature_list(&reply.features)?;
    if let Some(levels) = &reply.security_levels {
        validate_security_level_list(levels, "security_levels")?;
    }
    Ok(())
}

/// Validate a `SessionSnapshot` reply against DDP 0.1 schema and bounds (RFC §6.4).
pub fn validate_session_snapshot(snapshot: &SessionSnapshot) -> Result<(), ValidationError> {
    validate_session_id(&snapshot.session)?;
    validate_bounded_no_control(&snapshot.provider, MAX_IDENTIFIER_BYTES, "provider")?;
    if let Some(level) = &snapshot.security_level {
        validate_open_code(level)
            .map_err(|e| ValidationError::new("security_level", e.detail))?;
    }
    validate_feature_list(&snapshot.features)?;
    validate_session_status(&snapshot.status)?;
    if let Some(live) = &snapshot.latest_transcript {
        validate_live_transcript(live)?;
    }
    if let Some(rev) = snapshot.last_edit_revision {
        validate_non_negative_safe_int(rev, "last_edit_revision")?;
    }
    Ok(())
}

/// Compute the intersection of two feature lists preserving `a`'s order and uniqueness.
pub fn intersect_features(a: &[String], b: &[String]) -> Vec<String> {
    let set_b: HashSet<&str> = b.iter().map(String::as_str).collect();
    let mut seen = HashSet::new();
    a.iter()
        .filter(|f| set_b.contains(f.as_str()) && seen.insert(f.as_str()))
        .cloned()
        .collect()
}

/// Validate `ApplicationInfo` including strict RFC 4648 Base64 + PNG `IHDR` check (RFC §2.3).
pub fn validate_application_info(app: &ApplicationInfo) -> Result<(), ValidationError> {
    validate_bounded_no_control(&app.id, MAX_IDENTIFIER_BYTES, "application.id")?;
    validate_bounded_no_control(&app.name, MAX_IDENTIFIER_BYTES, "application.name")?;
    if let Some(icon) = &app.icon_png {
        png_validate_icon_png(icon)?;
    }
    Ok(())
}

/// Validate `VisualizationFrame` (`level` in `0..=1`, optional `bands` of `1..=16` in `0..=1`).
pub fn validate_visualization_frame(frame: &VisualizationFrame) -> Result<(), ValidationError> {
    validate_normalized_unit(frame.level, "frame.level")?;
    if let Some(bands) = &frame.bands {
        if bands.is_empty() || bands.len() > MAX_VISUALIZATION_BANDS {
            return Err(ValidationError::new(
                "frame.bands",
                format!(
                    "bands length must be in 1..={MAX_VISUALIZATION_BANDS}, got {}",
                    bands.len()
                ),
            ));
        }
        for &band in bands {
            validate_normalized_unit(band, "frame.bands")?;
        }
    }
    Ok(())
}

/// Validate `LiveTranscript` (`revision` is a `PositiveSafeInt`, optional `acked_edit_revision` is a `NonNegativeSafeInt`).
pub fn validate_live_transcript(transcript: &LiveTranscript) -> Result<(), ValidationError> {
    validate_positive_safe_int(transcript.revision, "transcript.revision")?;
    if let Some(acked) = transcript.acked_edit_revision {
        validate_non_negative_safe_int(acked, "transcript.acked_edit_revision")?;
    }
    Ok(())
}

/// Validate `LiveTranscriptEdit` (`edit_revision` is a `PositiveSafeInt`, `base_revision` is a `NonNegativeSafeInt`).
pub fn validate_live_transcript_edit(edit: &LiveTranscriptEdit) -> Result<(), ValidationError> {
    validate_positive_safe_int(edit.edit_revision, "edit.edit_revision")?;
    validate_non_negative_safe_int(edit.base_revision, "edit.base_revision")?;
    Ok(())
}

/// Validate `ProviderStatus` (`state`, optional `code`, optional `message`).
pub fn validate_provider_status(status: &ProviderStatus) -> Result<(), ValidationError> {
    validate_open_code(&status.state)
        .map_err(|e| ValidationError::new("status.state", e.detail))?;
    if let Some(code) = &status.code {
        validate_open_code(code).map_err(|e| ValidationError::new("status.code", e.detail))?;
    }
    if let Some(message) = &status.message {
        validate_diagnostic_message(message)
            .map_err(|e| ValidationError::new("status.message", e.detail))?;
    }
    Ok(())
}

/// Validate `SessionStatus` (`state`, optional `code`, optional `message`).
pub fn validate_session_status(status: &SessionStatus) -> Result<(), ValidationError> {
    validate_open_code(&status.state)
        .map_err(|e| ValidationError::new("status.state", e.detail))?;
    if let Some(code) = &status.code {
        validate_open_code(code).map_err(|e| ValidationError::new("status.code", e.detail))?;
    }
    if let Some(message) = &status.message {
        validate_diagnostic_message(message)
            .map_err(|e| ValidationError::new("status.message", e.detail))?;
    }
    Ok(())
}

/// Validate `Transcript`: empty `text` is valid only when `submit == true` (RFC §5.4.4).
pub fn validate_transcript(transcript: &Transcript) -> Result<(), ValidationError> {
    if transcript.text.is_empty() && !transcript.submit {
        return Err(ValidationError::new(
            "transcript",
            "empty transcript text is valid only when submit is true",
        ));
    }
    if let Some(acked) = transcript.acked_edit_revision {
        validate_non_negative_safe_int(acked, "transcript.acked_edit_revision")?;
    }
    Ok(())
}

/// Validate `ContextText`: at most `4096` UTF-8 octets, no ASCII controls except HT/LF/CR (RFC §5.4.5).
pub fn validate_context_text(text: &str) -> Result<(), ValidationError> {
    if text.len() > MAX_CONTEXT_TEXT_BYTES {
        return Err(ValidationError::new(
            "context",
            format!(
                "context text exceeds {MAX_CONTEXT_TEXT_BYTES} UTF-8 octets (got {})",
                text.len()
            ),
        ));
    }
    if has_disallowed_context_control(text) {
        return Err(ValidationError::new(
            "context",
            "context text contains disallowed ASCII control characters",
        ));
    }
    Ok(())
}

/// Validate one `ContextItem` entry in `DictationContext.items` (RFC §5.4.5).
pub fn validate_context_item(item: &ContextItem) -> Result<(), ValidationError> {
    validate_open_code(&item.kind)
        .map_err(|e| ValidationError::new("context.items.kind", e.detail))?;
    if let Some(role) = &item.role {
        validate_bounded_no_control(role, MAX_IDENTIFIER_BYTES, "context.items.role")?;
    }
    if let Some(label) = &item.label {
        validate_bounded_no_control(label, MAX_IDENTIFIER_BYTES, "context.items.label")?;
    }
    if let Some(language) = &item.language {
        validate_open_code(language)
            .map_err(|e| ValidationError::new("context.items.language", e.detail))?;
    }
    validate_context_text(&item.text)
        .map_err(|e| ValidationError::new("context.items.text", e.detail))?;
    Ok(())
}

/// Validate `DictationContext` bounds, uniqueness, and character rules (RFC §5.4.5).
pub fn validate_dictation_context(ctx: &DictationContext) -> Result<(), ValidationError> {
    let mut total_bytes: usize = 0;

    if let Some(field_kind) = &ctx.field_kind {
        validate_open_code(field_kind)
            .map_err(|e| ValidationError::new("context.field_kind", e.detail))?;
    }
    if let Some(language) = &ctx.language {
        validate_open_code(language)
            .map_err(|e| ValidationError::new("context.language", e.detail))?;
    }
    if let Some(location) = &ctx.location {
        validate_bounded_no_control(location, MAX_IDENTIFIER_BYTES, "context.location")?;
    }
    if let Some(title) = &ctx.title {
        validate_bounded_no_control(title, MAX_IDENTIFIER_BYTES, "context.title")?;
    }
    if let Some(text) = &ctx.summary {
        validate_context_text(text)
            .map_err(|e| ValidationError::new("context.summary", e.detail))?;
        total_bytes = total_bytes.saturating_add(text.len());
    }
    if let Some(text) = &ctx.before_cursor {
        validate_context_text(text)
            .map_err(|e| ValidationError::new("context.before_cursor", e.detail))?;
        total_bytes = total_bytes.saturating_add(text.len());
    }
    if let Some(text) = &ctx.selected {
        validate_context_text(text)
            .map_err(|e| ValidationError::new("context.selected", e.detail))?;
        total_bytes = total_bytes.saturating_add(text.len());
    }
    if let Some(text) = &ctx.after_cursor {
        validate_context_text(text)
            .map_err(|e| ValidationError::new("context.after_cursor", e.detail))?;
        total_bytes = total_bytes.saturating_add(text.len());
    }
    if let Some(items) = &ctx.items {
        if items.len() > MAX_CONTEXT_ITEMS {
            return Err(ValidationError::new(
                "context.items",
                format!(
                    "context items exceed maximum of {MAX_CONTEXT_ITEMS} entries (got {})",
                    items.len()
                ),
            ));
        }
        for item in items {
            validate_context_item(item)?;
            total_bytes = total_bytes.saturating_add(item.text.len());
        }
    }
    if total_bytes > MAX_CONTEXT_TOTAL_BYTES {
        return Err(ValidationError::new(
            "context",
            format!(
                "combined context text exceeds {MAX_CONTEXT_TOTAL_BYTES} UTF-8 octets (got {total_bytes})"
            ),
        ));
    }
    if let Some(vocab) = &ctx.vocabulary {
        if vocab.len() > MAX_CONTEXT_VOCABULARY {
            return Err(ValidationError::new(
                "context.vocabulary",
                format!(
                    "vocabulary exceeds maximum of {MAX_CONTEXT_VOCABULARY} items (got {})",
                    vocab.len()
                ),
            ));
        }
        let mut seen = HashSet::with_capacity(vocab.len());
        for item in vocab {
            validate_bounded_no_control(item, MAX_IDENTIFIER_BYTES, "context.vocabulary")?;
            if !seen.insert(item.as_str()) {
                return Err(ValidationError::new(
                    "context.vocabulary",
                    format!("duplicate vocabulary term '{item}'"),
                ));
            }
        }
    }
    Ok(())
}

fn validate_endpoint_path(
    path: &str,
    transport: Transport,
    field: &'static str,
) -> Result<(), ValidationError> {
    if path.is_empty() || path.len() > MAX_ENDPOINT_PATH_BYTES {
        return Err(ValidationError::new(
            field,
            format!(
                "endpoint path length must be in 1..={MAX_ENDPOINT_PATH_BYTES}, got {}",
                path.len()
            ),
        ));
    }
    if has_ascii_control(path) {
        return Err(ValidationError::new(
            field,
            "endpoint path must not contain ASCII control characters",
        ));
    }
    match transport {
        Transport::Unix => {
            if !path.starts_with('/') || path.len() < 2 {
                return Err(ValidationError::new(
                    field,
                    "unix endpoint path must start with '/' followed by at least one character",
                ));
            }
        }
        Transport::NamedPipe => {
            const PREFIX: &str = r"\\.\pipe\";
            if !path.starts_with(PREFIX) || path.len() <= PREFIX.len() {
                return Err(ValidationError::new(
                    field,
                    r"named_pipe endpoint path must start with '\\.\pipe\' followed by a pipe name",
                ));
            }
        }
    }
    Ok(())
}

/// Validate a discovery `Endpoint` object (RFC §3.2).
pub fn validate_endpoint(endpoint: &Endpoint) -> Result<(), ValidationError> {
    if endpoint.major != PROTOCOL_MAJOR {
        return Err(ValidationError::new(
            "major",
            format!(
                "unsupported endpoint major version {}, expected {PROTOCOL_MAJOR}",
                endpoint.major
            ),
        ));
    }
    if endpoint.consumer.is_none() && endpoint.provider.is_none() {
        return Err(ValidationError::new(
            "endpoint",
            "at least one of consumer or provider endpoint paths must be present",
        ));
    }
    if let Some(path) = &endpoint.consumer {
        validate_endpoint_path(path, endpoint.transport, "consumer")?;
    }
    if let Some(path) = &endpoint.provider {
        validate_endpoint_path(path, endpoint.transport, "provider")?;
    }
    Ok(())
}

/// Validate all fields of a deserialized `ConsumerRequest` against DDP 0.1 bounds.
pub fn validate_consumer_request(req: &ConsumerRequest) -> Result<(), ValidationError> {
    match req {
        ConsumerRequest::Hello {
            major,
            minor: _,
            application,
            features,
            min_security,
        } => {
            if *major != PROTOCOL_MAJOR {
                return Err(ValidationError::new(
                    "major",
                    format!("expected major {PROTOCOL_MAJOR}, got {major}"),
                ));
            }
            validate_application_info(application)?;
            validate_feature_list(features)?;
            if let Some(level) = min_security {
                validate_open_code(level)
                    .map_err(|e| ValidationError::new("min_security", e.detail))?;
            }
        }
        ConsumerRequest::SetSecurity { min_security } => {
            if let Some(level) = min_security {
                validate_open_code(level)
                    .map_err(|e| ValidationError::new("min_security", e.detail))?;
            }
        }
        ConsumerRequest::Start {
            context,
            min_security,
        }
        | ConsumerRequest::Claim {
            context,
            min_security,
        } => {
            if let Some(ctx) = context {
                validate_dictation_context(ctx)?;
            }
            if let Some(level) = min_security {
                validate_open_code(level)
                    .map_err(|e| ValidationError::new("min_security", e.detail))?;
            }
        }
        ConsumerRequest::Accept { session, context } => {
            validate_session_id(session)?;
            if let Some(ctx) = context {
                validate_dictation_context(ctx)?;
            }
        }
        ConsumerRequest::Decline {
            session,
            min_security,
        } => {
            validate_session_id(session)?;
            if let Some(level) = min_security {
                validate_open_code(level)
                    .map_err(|e| ValidationError::new("min_security", e.detail))?;
            }
        }
        ConsumerRequest::End { session } => {
            validate_session_id(session)?;
        }
        ConsumerRequest::QueryActive => {}
        ConsumerRequest::Context { session, context } => {
            validate_session_id(session)?;
            if let Some(ctx) = context {
                validate_dictation_context(ctx)?;
            }
        }
        ConsumerRequest::LiveTranscriptEdit { session, edit } => {
            validate_session_id(session)?;
            validate_live_transcript_edit(edit)?;
        }
        ConsumerRequest::Ack {
            session,
            applied: _,
            message,
        } => {
            validate_session_id(session)?;
            if let Some(msg) = message {
                validate_diagnostic_message(msg)?;
            }
        }
        ConsumerRequest::Cancel {
            session,
            code,
            message,
        } => {
            validate_session_id(session)?;
            if let Some(c) = code {
                validate_open_code(c)?;
            }
            if let Some(msg) = message {
                validate_diagnostic_message(msg)?;
            }
        }
    }
    Ok(())
}

/// Validate all fields of a deserialized `ProviderRequest` against DDP 0.1 bounds.
pub fn validate_provider_request(req: &ProviderRequest) -> Result<(), ValidationError> {
    match req {
        ProviderRequest::Hello {
            major,
            minor: _,
            name,
            role: _,
            features,
        } => {
            if *major != PROTOCOL_MAJOR {
                return Err(ValidationError::new(
                    "major",
                    format!("expected major {PROTOCOL_MAJOR}, got {major}"),
                ));
            }
            validate_bounded_no_control(name, MAX_IDENTIFIER_BYTES, "name")?;
            validate_feature_list(features)?;
        }
        ProviderRequest::Begin => {}
        ProviderRequest::StartResult {
            session,
            accepted: _,
            message,
        } => {
            validate_session_id(session)?;
            if let Some(msg) = message {
                validate_diagnostic_message(msg)?;
            }
        }
        ProviderRequest::Visualization { session, frame } => {
            validate_session_id(session)?;
            validate_visualization_frame(frame)?;
        }
        ProviderRequest::LiveTranscript {
            session,
            transcript,
        } => {
            validate_session_id(session)?;
            validate_live_transcript(transcript)?;
        }
        ProviderRequest::Status { session, status } => {
            validate_session_id(session)?;
            validate_provider_status(status)?;
        }
        ProviderRequest::Heartbeat { session } => {
            validate_session_id(session)?;
        }
        ProviderRequest::ResolveEnd {
            session,
            request_id,
            accepted: _,
            code,
            message,
        } => {
            validate_session_id(session)?;
            validate_positive_safe_int(*request_id, "request_id")?;
            if let Some(c) = code {
                validate_open_code(c)?;
            }
            if let Some(msg) = message {
                validate_diagnostic_message(msg)?;
            }
        }
        ProviderRequest::Complete {
            session,
            transcript,
            post_process: _,
        } => {
            validate_session_id(session)?;
            validate_transcript(transcript)?;
        }
        ProviderRequest::Cancel {
            session,
            code,
            message,
        } => {
            validate_session_id(session)?;
            if let Some(c) = code {
                validate_open_code(c)?;
            }
            if let Some(msg) = message {
                validate_diagnostic_message(msg)?;
            }
        }
    }
    Ok(())
}

/// Validate a `ConsumerEvent` against DDP 0.1 schema and bounds.
pub fn validate_consumer_event(event: &ConsumerEvent) -> Result<(), ValidationError> {
    match event {
        ConsumerEvent::Offer {
            session,
            provider,
            security_level,
            features,
        } => {
            validate_session_id(session)?;
            validate_bounded_no_control(provider, MAX_IDENTIFIER_BYTES, "provider")?;
            if let Some(level) = security_level {
                validate_open_code(level)
                    .map_err(|e| ValidationError::new("security_level", e.detail))?;
            }
            validate_feature_list(features)?;
        }
        ConsumerEvent::Visualization { session, frame } => {
            validate_session_id(session)?;
            validate_visualization_frame(frame)?;
        }
        ConsumerEvent::LiveTranscript {
            session,
            transcript,
        } => {
            validate_session_id(session)?;
            validate_live_transcript(transcript)?;
        }
        ConsumerEvent::Status { session, status } => {
            validate_session_id(session)?;
            validate_session_status(status)?;
        }
        ConsumerEvent::Transcript {
            session,
            transcript,
        } => {
            validate_session_id(session)?;
            validate_transcript(transcript)?;
        }
        ConsumerEvent::Ended {
            session,
            code,
            message,
        } => {
            validate_session_id(session)?;
            validate_open_code(code)?;
            if let Some(msg) = message {
                validate_diagnostic_message(msg)?;
            }
        }
        ConsumerEvent::ActiveCleared => {}
        ConsumerEvent::Disconnected { code, message } => {
            validate_open_code(code)?;
            if let Some(msg) = message {
                validate_diagnostic_message(msg)?;
            }
        }
    }
    Ok(())
}

fn validate_target_binding(
    session: &str,
    captured: bool,
    target: Option<&ApplicationInfo>,
    context: Option<&DictationContext>,
    features: &[String],
) -> Result<(), ValidationError> {
    validate_session_id(session)?;
    validate_feature_list(features)?;
    if !captured {
        if target.is_some() {
            return Err(ValidationError::new(
                "target",
                "target must be null or omitted when captured is false",
            ));
        }
        if context.is_some() {
            return Err(ValidationError::new(
                "context",
                "context must be null or omitted when captured is false",
            ));
        }
        if !features.is_empty() {
            return Err(ValidationError::new(
                "features",
                "features must be empty when captured is false",
            ));
        }
    }
    if let Some(app) = target {
        validate_application_info(app)?;
    }
    if let Some(ctx) = context {
        if !features.iter().any(|f| f == FEATURE_CONTEXT) {
            return Err(ValidationError::new(
                "context",
                "context must be null or omitted when 'context' feature is not active",
            ));
        }
        validate_dictation_context(ctx)?;
    }
    Ok(())
}

/// Validate a `ProviderEvent` against DDP 0.1 schema and bounds (including `TargetBinding` rules).
pub fn validate_provider_event(event: &ProviderEvent) -> Result<(), ValidationError> {
    match event {
        ProviderEvent::StartSession {
            session,
            captured,
            target,
            context,
            features,
            reason,
        } => {
            validate_target_binding(
                session,
                *captured,
                target.as_ref(),
                context.as_ref(),
                features,
            )?;
            if let Some(r) = reason {
                validate_open_code(r).map_err(|e| ValidationError::new("reason", e.detail))?;
            }
        }
        ProviderEvent::TargetUpdated {
            session,
            captured,
            target,
            context,
            features,
        } => {
            validate_target_binding(
                session,
                *captured,
                target.as_ref(),
                context.as_ref(),
                features,
            )?;
        }
        ProviderEvent::ProcessSession {
            session,
            transcript,
            last_revision,
            captured,
            target,
            context,
            latest_edit,
            features,
        } => {
            validate_target_binding(
                session,
                *captured,
                target.as_ref(),
                context.as_ref(),
                features,
            )?;
            validate_transcript(transcript)?;
            validate_non_negative_safe_int(*last_revision, "last_revision")?;
            if let Some(edit) = latest_edit {
                if !features.iter().any(|f| f == FEATURE_LIVE_TRANSCRIPT_EDIT) {
                    return Err(ValidationError::new(
                        "latest_edit",
                        "latest_edit must be null or omitted when 'live_transcript_edit' feature is not active",
                    ));
                }
                validate_live_transcript_edit(edit)?;
            }
        }
        ProviderEvent::Context { session, context } => {
            validate_session_id(session)?;
            if let Some(ctx) = context {
                validate_dictation_context(ctx)?;
            }
        }
        ProviderEvent::LiveTranscriptEdit { session, edit } => {
            validate_session_id(session)?;
            validate_live_transcript_edit(edit)?;
        }
        ProviderEvent::EndRequested {
            session,
            request_id,
        } => {
            validate_session_id(session)?;
            validate_positive_safe_int(*request_id, "request_id")?;
        }
        ProviderEvent::Finished {
            session,
            applied: _,
            transcript,
            message,
        } => {
            validate_session_id(session)?;
            if let Some(tx) = transcript {
                validate_transcript(tx)?;
            }
            if let Some(msg) = message {
                validate_diagnostic_message(msg)?;
            }
        }
        ProviderEvent::Ended {
            session,
            code,
            message,
        } => {
            validate_session_id(session)?;
            validate_open_code(code)?;
            if let Some(msg) = message {
                validate_diagnostic_message(msg)?;
            }
        }
        ProviderEvent::Disconnected { code, message } => {
            validate_open_code(code)?;
            if let Some(msg) = message {
                validate_diagnostic_message(msg)?;
            }
        }
    }
    Ok(())
}
