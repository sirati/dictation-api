use dictation_api::{ApiError, Connection, Error, Role};
use pyo3::prelude::*;

fn parse_role(role: &str) -> PyResult<Role> {
    match role {
        "consumer" => Ok(Role::Consumer),
        "provider" => Ok(Role::Provider),
        other => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "invalid role '{other}': expected 'consumer' or 'provider'"
        ))),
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

fn map_error(e: Error) -> PyErr {
    let msg = match e {
        Error::Broker(api_err) => {
            format!("DDP_API_ERROR:{}", encode_api_error_json(&api_err))
        }
        Error::Disconnected => "DDP_DISCONNECTED:broker disconnected".to_string(),
        Error::Timeout => "DDP_TIMEOUT:broker request timed out".to_string(),
        other => other.to_string(),
    };
    pyo3::exceptions::PyRuntimeError::new_err(msg)
}

#[pyclass]
struct BrokerConnection {
    connection: Connection,
}

#[pymethods]
impl BrokerConnection {
    #[new]
    #[pyo3(signature = (role, endpoint=None))]
    fn new(py: Python<'_>, role: String, endpoint: Option<String>) -> PyResult<Self> {
        let role = parse_role(&role)?;
        py.detach(move || Connection::connect(role, endpoint.as_deref().map(std::path::Path::new)))
            .map(|connection| Self { connection })
            .map_err(map_error)
    }

    #[staticmethod]
    fn connect_path(py: Python<'_>, role: String, socket_path: String) -> PyResult<Self> {
        let role = parse_role(&role)?;
        py.detach(move || Connection::connect_path(role, std::path::Path::new(&socket_path)))
            .map(|connection| Self { connection })
            .map_err(map_error)
    }

    fn request(&self, py: Python<'_>, json: String) -> PyResult<String> {
        py.detach(|| self.connection.request_json(&json))
            .map_err(map_error)
    }

    fn next_event(&self, py: Python<'_>, timeout_ms: u32) -> PyResult<Option<String>> {
        py.detach(|| self.connection.next_event_json(timeout_ms))
            .map_err(map_error)
    }

    fn close(&self) {
        let _ = self.connection.close();
    }
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<BrokerConnection>()?;
    Ok(())
}
