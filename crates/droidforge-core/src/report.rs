use chrono::Utc;
use serde::Serialize;

pub const SCHEMA_VERSION: &str = "0.1.0";

#[derive(Debug, Serialize)]
pub struct JsonEnvelope<T: Serialize> {
    pub schema_version: &'static str,
    pub tool_version: &'static str,
    pub timestamp_utc: String,
    pub command: &'static str,
    pub data: T,
}

impl<T: Serialize> JsonEnvelope<T> {
    pub fn new(command: &'static str, data: T) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            tool_version: env!("CARGO_PKG_VERSION"),
            timestamp_utc: Utc::now().to_rfc3339(),
            command,
            data,
        }
    }
}
