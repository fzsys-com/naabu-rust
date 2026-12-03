//! TCP port scanner using raw sockets via tokio.
//!
//! Uses TCP connect scanning (like nmap -sT):
//! - Connect to port
//! - If SYN-ACK received → port open
//! - If RST received → port closed/filtered
//! - If timeout → port filtered

use crate::cli::CliArgs;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub host: String,
    pub port: u16,
    pub open: bool,
    pub rtt_ms: Option<u128>,
}

pub struct Scanner {
    timeout: Duration,
    retries: u8,
}

impl Scanner {
    pub fn new(args: &CliArgs) -> Self {
        Self {
            timeout: Duration::from_millis(args.timeout),
            retries: args.retries,
        }
    }

    /// Scan a single host:port combination.
    pub async fn scan_port(&self, host: &str, port: u16) -> ScanResult {
        let addr = format!("{}:{}", host, port);
        let addr: SocketAddr = match addr.parse() {
            Ok(a) => a,
            Err(_) => {
                // Try resolving hostname
                match tokio::net::lookup_host((host, port)).await {
                    Ok(mut addrs) => match addrs.next() {
                        Some(a) => a,
                        None => {
                            return ScanResult {
                                host: host.to_string(),
                                port,
                                open: false,
                                rtt_ms: None,
                            };
                        }
                    },
                    Err(_) => {
                        return ScanResult {
                            host: host.to_string(),
                            port,
                            open: false,
                            rtt_ms: None,
                        };
                    }
                }
            }
        };

        for _ in 0..self.retries {
            let start = std::time::Instant::now();
            match tokio::time::timeout(self.timeout, TcpStream::connect(addr)).await {
                Ok(Ok(_stream)) => {
                    let rtt = start.elapsed().as_millis();
                    return ScanResult {
                        host: host.to_string(),
                        port,
                        open: true,
                        rtt_ms: Some(rtt),
                    };
                }
                Ok(Err(_)) => {
                    // Connection refused → port closed
                    continue;
                }
                Err(_) => {
                    // Timeout → port filtered
                    continue;
                }
            }
        }

        ScanResult {
            host: host.to_string(),
            port,
            open: false,
            rtt_ms: None,
        }
    }

    /// Scan a host with multiple ports concurrently.
    pub async fn scan_host(
        &self,
        host: &str,
        ports: &[u16],
    ) -> Vec<ScanResult> {
        let mut handles = Vec::new();
        for &port in ports {
            let host = host.to_string();
            let timeout = self.timeout;
            let retries = self.retries;

            let handle = tokio::spawn(async move {
                let scanner = Scanner { timeout, retries };
                scanner.scan_port(&host, port).await
            });
            handles.push(handle);
        }

        let mut results = Vec::new();
        for handle in handles {
            if let Ok(result) = handle.await {
                results.push(result);
            }
        }

        results
    }
}
