//! C ABI for the Desktop Dictation Protocol (DDP 0.1).
//!
//! Ownership: every non-null string returned by this library (including `*error`) must be freed
//! exactly once with `dictation_string_free`. Every non-null `DictationConnection` must be closed
//! exactly once with `dictation_close`.

use std::{
    ffi::{CStr, CString, c_char},
    path::Path,
};

pub struct DictationConnection {
    connection: dictation_api::Connection,
}

/// Borrowed Consumer metadata copied during `hello`. Null `icon_png` means no icon.
/// OS process IDs must not be included (RFC §2.3, §3.1).
#[repr(C)]
pub struct DictationApplication {
    pub id: *const c_char,
    pub name: *const c_char,
    pub icon_png: *const c_char,
}

fn string(value: String) -> *mut c_char {
    CString::new(value)
        .or_else(|e| {
            let sanitized: Vec<u8> = e
                .into_vec()
                .into_iter()
                .map(|b| if b == 0 { b' ' } else { b })
                .collect();
            CString::new(sanitized)
        })
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

unsafe fn clear_error(error: *mut *mut c_char) {
    if !error.is_null() {
        unsafe {
            *error = std::ptr::null_mut();
        }
    }
}

unsafe fn set_error(error: *mut *mut c_char, message: String) {
    if !error.is_null() {
        unsafe {
            *error = string(message);
        }
    }
}

unsafe fn text<'a>(value: *const c_char) -> Result<&'a str, String> {
    if value.is_null() {
        return Err("null string".into());
    }
    unsafe { CStr::from_ptr(value) }
        .to_str()
        .map_err(|e| e.to_string())
}

fn parse_role(role: &str) -> Result<dictation_api::Role, String> {
    match role {
        "consumer" => Ok(dictation_api::Role::Consumer),
        "provider" => Ok(dictation_api::Role::Provider),
        other => Err(format!(
            "invalid role '{other}': expected 'consumer' or 'provider'"
        )),
    }
}

unsafe fn parse_features_json(features_json: *const c_char) -> Result<Vec<String>, String> {
    if features_json.is_null() {
        return Ok(Vec::new());
    }
    let raw = unsafe { text(features_json) }?;
    let value = dictation_api::wire::parse_ijson(raw.as_bytes()).map_err(|e| e.to_string())?;
    let items = value
        .as_array()
        .ok_or_else(|| "features_json must be a JSON array of strings".to_string())?;
    let mut features = Vec::with_capacity(items.len());
    for item in items {
        let feature = item
            .as_str()
            .ok_or_else(|| "features_json elements must be strings".to_string())?;
        features.push(feature.to_string());
    }
    Ok(features)
}

fn format_error(err: dictation_api::Error) -> String {
    match err {
        dictation_api::Error::Broker(api_err) => api_err.to_string(),
        dictation_api::Error::Disconnected => "disconnected".to_string(),
        other => other.to_string(),
    }
}

/// Connect to the per-user broker using `endpoint.json`.
/// `role` must be `"consumer"` or `"provider"`. A null `endpoint` selects the default path.
/// On failure, writes an allocated message to `*error` when `error` is non-null.
///
/// # Safety
/// Non-null pointers must be valid for this call. Strings must be NUL-terminated UTF-8.
/// The optional `error` pointer must reference writable storage. Free returned strings with
/// `dictation_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dictation_connect(
    role: *const c_char,
    endpoint: *const c_char,
    error: *mut *mut c_char,
) -> *mut DictationConnection {
    unsafe {
        clear_error(error);
    }
    let result = (|| {
        let role = parse_role(unsafe { text(role) }?)?;
        let endpoint = if endpoint.is_null() {
            None
        } else {
            Some(unsafe { text(endpoint) }?)
        };
        dictation_api::Connection::connect(role, endpoint.map(Path::new)).map_err(format_error)
    })();
    match result {
        Ok(connection) => Box::into_raw(Box::new(DictationConnection { connection })),
        Err(e) => {
            unsafe {
                set_error(error, e);
            }
            std::ptr::null_mut()
        }
    }
}

/// Connect directly to a local Unix domain socket or Windows Named Pipe path.
/// `role` must be `"consumer"` or `"provider"`.
///
/// # Safety
/// Non-null pointers must be valid for this call. Strings must be NUL-terminated UTF-8.
/// The optional `error` pointer must reference writable storage. Free returned strings with
/// `dictation_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dictation_connect_path(
    role: *const c_char,
    socket_path: *const c_char,
    error: *mut *mut c_char,
) -> *mut DictationConnection {
    unsafe {
        clear_error(error);
    }
    let result = (|| {
        let role = parse_role(unsafe { text(role) }?)?;
        let socket_path = unsafe { text(socket_path) }?;
        dictation_api::Connection::connect_path(role, Path::new(socket_path)).map_err(format_error)
    })();
    match result {
        Ok(connection) => Box::into_raw(Box::new(DictationConnection { connection })),
        Err(e) => {
            unsafe {
                set_error(error, e);
            }
            std::ptr::null_mut()
        }
    }
}

/// Connect to the Consumer endpoint and complete the DDP 0.1 `hello` handshake.
/// `features_json` may be null (defaults to `[]`) or a JSON array of feature strings.
/// A null `endpoint` selects the default discovery path.
///
/// # Safety
/// Non-null pointers must be valid for this call. Strings must be NUL-terminated UTF-8.
/// The optional `error` pointer must reference writable storage. Free returned strings with
/// `dictation_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dictation_consumer_connect(
    application: *const DictationApplication,
    features_json: *const c_char,
    endpoint: *const c_char,
    error: *mut *mut c_char,
) -> *mut DictationConnection {
    unsafe {
        clear_error(error);
    }
    let result = (|| {
        let app = unsafe { application.as_ref() }.ok_or("null application")?;
        let application = dictation_api::ApplicationInfo {
            id: unsafe { text(app.id) }?.into(),
            name: unsafe { text(app.name) }?.into(),
            icon_png: if app.icon_png.is_null() {
                None
            } else {
                Some(unsafe { text(app.icon_png) }?.into())
            },
        };
        let features = unsafe { parse_features_json(features_json) }?;
        let endpoint = if endpoint.is_null() {
            None
        } else {
            Some(unsafe { text(endpoint) }?)
        };
        let consumer =
            dictation_api::Consumer::connect(application, features, endpoint.map(Path::new))
                .map_err(format_error)?;
        Ok::<dictation_api::Connection, String>(consumer.connection().clone())
    })();
    match result {
        Ok(connection) => Box::into_raw(Box::new(DictationConnection { connection })),
        Err(e) => {
            unsafe {
                set_error(error, e);
            }
            std::ptr::null_mut()
        }
    }
}

/// Connect to the Provider endpoint (`role: "capture"`) and complete the DDP 0.1 `hello` handshake.
/// `features_json` may be null (defaults to `[]`) or a JSON array of feature strings.
/// A null `endpoint` selects the default discovery path.
///
/// # Safety
/// Non-null pointers must be valid for this call. Strings must be NUL-terminated UTF-8.
/// The optional `error` pointer must reference writable storage. Free returned strings with
/// `dictation_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dictation_provider_connect(
    name: *const c_char,
    features_json: *const c_char,
    endpoint: *const c_char,
    error: *mut *mut c_char,
) -> *mut DictationConnection {
    unsafe {
        clear_error(error);
    }
    let result = (|| {
        let name = unsafe { text(name) }?;
        let features = unsafe { parse_features_json(features_json) }?;
        let endpoint = if endpoint.is_null() {
            None
        } else {
            Some(unsafe { text(endpoint) }?)
        };
        let provider = dictation_api::Provider::connect(name, features, endpoint.map(Path::new))
            .map_err(format_error)?;
        Ok::<dictation_api::Connection, String>(provider.connection().clone())
    })();
    match result {
        Ok(connection) => Box::into_raw(Box::new(DictationConnection { connection })),
        Err(e) => {
            unsafe {
                set_error(error, e);
            }
            std::ptr::null_mut()
        }
    }
}

/// Connect to the Provider endpoint with `role: "processor"` and complete the DDP 0.1 `hello`
/// handshake for a transcript post-processing stage.
/// `features_json` may be null (defaults to `[]`) or a JSON array of feature strings.
/// A null `endpoint` selects the default discovery path.
///
/// # Safety
/// Non-null pointers must be valid for this call. Strings must be NUL-terminated UTF-8.
/// The optional `error` pointer must reference writable storage. Free returned strings with
/// `dictation_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dictation_processor_connect(
    name: *const c_char,
    features_json: *const c_char,
    endpoint: *const c_char,
    error: *mut *mut c_char,
) -> *mut DictationConnection {
    unsafe {
        clear_error(error);
    }
    let result = (|| {
        let name = unsafe { text(name) }?;
        let features = unsafe { parse_features_json(features_json) }?;
        let endpoint = if endpoint.is_null() {
            None
        } else {
            Some(unsafe { text(endpoint) }?)
        };
        let processor =
            dictation_api::Provider::connect_processor(name, features, endpoint.map(Path::new))
                .map_err(format_error)?;
        Ok::<dictation_api::Connection, String>(processor.connection().clone())
    })();
    match result {
        Ok(connection) => Box::into_raw(Box::new(DictationConnection { connection })),
        Err(e) => {
            unsafe {
                set_error(error, e);
            }
            std::ptr::null_mut()
        }
    }
}

/// Send a DDP 0.1 command payload encoded as a JSON object (with `"op"`, without `"id"`).
/// On success, returns the `"ok"` JSON object string. On failure, returns null and writes
/// a human-readable error (`"{code}: {message}"` for broker `ApiError`) to `*error`.
///
/// # Safety
/// Non-null pointers must be valid for this call. Strings must be NUL-terminated UTF-8.
/// Connection pointers must come from this library and remain open until the call returns.
/// The optional `error` pointer must reference writable storage. Free returned strings with
/// `dictation_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dictation_request(
    connection: *const DictationConnection,
    json: *const c_char,
    error: *mut *mut c_char,
) -> *mut c_char {
    unsafe {
        clear_error(error);
    }
    let result = (|| {
        let connection = unsafe { connection.as_ref() }.ok_or("null connection")?;
        connection
            .connection
            .request_json(unsafe { text(json) }?)
            .map_err(format_error)
    })();
    match result {
        Ok(value) => string(value),
        Err(e) => {
            unsafe {
                set_error(error, e);
            }
            std::ptr::null_mut()
        }
    }
}

/// Wait up to `timeout_ms` milliseconds for the next broker event encoded as JSON.
/// Returns null with `*error == NULL` on timeout. On broker disconnect, writes
/// `"disconnected"` to `*error` and returns null.
///
/// # Safety
/// Non-null pointers must be valid for this call. Connection pointers must come from this
/// library and remain open until the call returns. The optional `error` pointer must
/// reference writable storage. Free returned strings with `dictation_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dictation_next_event(
    connection: *const DictationConnection,
    timeout_ms: u32,
    error: *mut *mut c_char,
) -> *mut c_char {
    unsafe {
        clear_error(error);
    }
    let result = unsafe { connection.as_ref() }
        .ok_or_else(|| "null connection".to_string())
        .and_then(|c| {
            c.connection
                .next_event_json(timeout_ms)
                .map_err(format_error)
        });
    match result {
        Ok(Some(value)) => string(value),
        Ok(None) => std::ptr::null_mut(),
        Err(e) => {
            unsafe {
                set_error(error, e);
            }
            std::ptr::null_mut()
        }
    }
}

/// Close and free a `DictationConnection`.
///
/// # Safety
/// The pointer must be null or an open connection returned by this library. Close each
/// connection once; no call may use it concurrently with close.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dictation_close(connection: *mut DictationConnection) {
    if !connection.is_null() {
        let boxed = unsafe { Box::from_raw(connection) };
        let _ = boxed.connection.close();
        drop(boxed);
    }
}

/// Free a string returned by this library.
///
/// # Safety
/// The pointer must be null or an allocated string returned by this library. Free each
/// string exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dictation_string_free(value: *mut c_char) {
    if !value.is_null() {
        drop(unsafe { CString::from_raw(value) });
    }
}
