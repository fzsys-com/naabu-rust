//! Output formatting: plain, JSON, CSV.

use serde::Serialize;

#[derive(Serialize)]
pub struct PortResult {
    pub host: String,
    pub port: u16,
    pub open: bool,
    pub rtt_ms: Option<u128>,
}

/// Format a single result.
pub fn format_result(result: &PortResult, format: OutputFormat) -> String {
    match format {
        OutputFormat::Plain => {
            if result.open {
                format!("{}:{} [open]", result.host, result.port)
            } else {
                String::new()
            }
        }
        OutputFormat::Json => serde_json::to_string(result).unwrap_or_default(),
        OutputFormat::Csv => {
            if result.open {
                format!("{},{},open,{}", result.host, result.port, result.rtt_ms.unwrap_or(0))
            } else {
                String::new()
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum OutputFormat {
    Plain,
    Json,
    Csv,
}

impl OutputFormat {
    pub fn from_args(json: bool, csv: bool) -> Self {
        if json {
            Self::Json
        } else if csv {
            Self::Csv
        } else {
            Self::Plain
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_plain_open() {
        let r = PortResult {
            host: "192.168.1.1".to_string(),
            port: 80,
            open: true,
            rtt_ms: Some(12),
        };
        let s = format_result(&r, OutputFormat::Plain);
        assert!(s.contains("192.168.1.1:80"));
        assert!(s.contains("open"));
    }

    #[test]
    fn test_format_plain_closed() {
        let r = PortResult {
            host: "192.168.1.1".to_string(),
            port: 22,
            open: false,
            rtt_ms: None,
        };
        let s = format_result(&r, OutputFormat::Plain);
        assert!(s.is_empty());
    }

    #[test]
    fn test_format_json() {
        let r = PortResult {
            host: "10.0.0.1".to_string(),
            port: 443,
            open: true,
            rtt_ms: Some(5),
        };
        let s = format_result(&r, OutputFormat::Json);
        assert!(s.contains("\"host\""));
        assert!(s.contains("10.0.0.1"));
    }

    #[test]
    fn test_format_csv() {
        let r = PortResult {
            host: "10.0.0.1".to_string(),
            port: 8080,
            open: true,
            rtt_ms: Some(8),
        };
        let s = format_result(&r, OutputFormat::Csv);
        assert!(s.starts_with("10.0.0.1,8080,open"));
    }
}
