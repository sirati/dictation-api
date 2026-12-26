use dictation_api::{ApiError, Connection, Error, Role};
use napi_derive::napi;

fn parse_role(role: &str) -> napi::Result<Role> {
    match role {
        "consumer" => Ok(Role::Consumer),
        "provider" => Ok(Role::Provider),
        other => Err(napi::Error::new(
            napi::Status::InvalidArg,
            format!("invalid role '{other}': expected 'consumer' or 'provider'"),
        )),
    }
}

fn encode_api_error_json(api_err: &ApiError) -> String {
    match dictation_api::wire::encode_frame(api_err) {
        Ok(mut bytes) => {
            if bytes.last() == Some(&b'\n') {
                bytes.pop();
            }
            String::from_utf8(bytes).unwrap_or_default()
        }
        Err(_) => String::new(),
    }
}

fn map_error(err: Error) -> napi::Error {
    match err {
        Error::Broker(api_err) => {
            napi::Error::from_reason(format!("DDP_API_ERROR:{}", encode_api_error_json(&api_err)))
        }
        Error::Disconnected => napi::Error::from_reason("DDP_DISCONNECTED:broker disconnected"),
        Error::Timeout => napi::Error::from_reason("DDP_TIMEOUT:broker request timed out"),
        other => napi::Error::from_reason(other.to_string()),
    }
}

fn map_join_error(err: tokio::task::JoinError) -> napi::Error {
    napi::Error::from_reason(err.to_string())
}

#[napi]
pub struct BrokerConnection {
    connection: Connection,
}

#[napi]
impl BrokerConnection {
    #[napi(constructor)]
    pub fn new(role: String, endpoint: Option<String>) -> napi::Result<Self> {
        let role = parse_role(&role)?;
        Connection::connect(role, endpoint.as_deref().map(std::path::Path::new))
            .map(|connection| Self { connection })
            .map_err(map_error)
    }

    #[napi(factory)]
    pub fn connect_path(role: String, socket_path: String) -> napi::Result<Self> {
        let role = parse_role(&role)?;
        Connection::connect_path(role, std::path::Path::new(&socket_path))
            .map(|connection| Self { connection })
            .map_err(map_error)
    }

    #[napi]
    pub async fn request(&self, json: String) -> napi::Result<String> {
        let connection = self.connection.clone();
        tokio::task::spawn_blocking(move || connection.request_json(&json))
            .await
            .map_err(map_join_error)?
            .map_err(map_error)
    }

    #[napi]
    pub async fn next_event(&self, timeout_ms: u32) -> napi::Result<Option<String>> {
        let connection = self.connection.clone();
        tokio::task::spawn_blocking(move || connection.next_event_json(timeout_ms))
            .await
            .map_err(map_join_error)?
            .map_err(map_error)
    }

    #[napi]
    pub fn close(&self) {
        let _ = self.connection.close();
    }
}
