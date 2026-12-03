use clap::Parser;

#[derive(Debug, Clone, Parser)]
#[command(
    name = "naabu-rust",
    version,
    about = "Next generation port scanner — inspired by naabu",
)]
pub struct CliArgs {
    /// Target hosts (IP, CIDR, or hostname)
    #[arg(short, long)]
    pub hosts: Option<String>,

    /// Target host file
    #[arg(short = 'L', long)]
    pub hosts_file: Option<String>,

    /// Ports to scan (e.g. "1-1024,8080,443")
    #[arg(short, long)]
    pub ports: Option<String>,

    /// Top N common ports
    #[arg(long)]
    pub top_ports: Option<usize>,

    /// Use ICMP ping to check host liveness first
    #[arg(long)]
    pub ping: bool,

    /// Rate limit (packets/sec)
    #[arg(long, default_value_t = 1000)]
    pub rate_limit: u32,

    /// Timeout in milliseconds
    #[arg(long, default_value_t = 500)]
    pub timeout: u64,

    /// Retries
    #[arg(long, default_value_t = 3)]
    pub retries: u8,

    /// Output file
    #[arg(short, long)]
    pub output: Option<String>,

    /// JSON output
    #[arg(long)]
    pub json: bool,

    /// CSV output
    #[arg(long)]
    pub csv: bool,

    /// Verbose
    #[arg(short, long)]
    pub verbose: bool,

    /// Quiet (errors only)
    #[arg(short = 'q', long)]
    pub quiet: bool,
}

impl CliArgs {
    pub fn resolve_hosts(&self) -> anyhow::Result<Vec<String>> {
        let mut hosts = Vec::new();
        if let Some(h) = &self.hosts {
            for part in h.split(',') {
                let part = part.trim();
                if !part.is_empty() {
                    hosts.push(part.to_string());
                }
            }
        }
        if let Some(file) = &self.hosts_file {
            let content = std::fs::read_to_string(file)
                .map_err(|e| anyhow::anyhow!("Failed to read hosts file {}: {}", file, e))?;
            for line in content.lines() {
                let line = line.trim();
                if !line.is_empty() && !line.starts_with('#') {
                    hosts.push(line.to_string());
                }
            }
        }
        if hosts.is_empty() {
            anyhow::bail!("No hosts specified. Use -h <host> or -L <file>.");
        }
        Ok(hosts)
    }

    pub fn parse_ports(&self) -> anyhow::Result<Vec<u16>> {
        let mut ports = Vec::new();

        if let Some(ref port_str) = self.ports {
            for range in port_str.split(',') {
                let range = range.trim();
                if range.contains('-') {
                    let parts: Vec<&str> = range.split('-').collect();
                    if parts.len() == 2 {
                        let start: u16 = parts[0].trim().parse()
                            .map_err(|_| anyhow::anyhow!("Invalid port range: {}", range))?;
                        let end: u16 = parts[1].trim().parse()
                            .map_err(|_| anyhow::anyhow!("Invalid port range: {}", range))?;
                        if start > end {
                            anyhow::bail!("Invalid port range: {}", range);
                        }
                        for p in start..=end {
                            ports.push(p);
                        }
                    }
                } else {
                    let p: u16 = range.parse()
                        .map_err(|_| anyhow::anyhow!("Invalid port: {}", range))?;
                    ports.push(p);
                }
            }
        }

        if ports.is_empty() {
            if let Some(top) = self.top_ports {
                ports = common_ports(top);
            } else {
                ports = common_ports(100);
            }
        }

        Ok(ports)
    }
}

/// Top N most common ports (based on Shodan/Top 1000 data).
fn common_ports(n: usize) -> Vec<u16> {
    let all: Vec<u16> = vec![
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 587,
        873, 993, 995, 1080, 1433, 1521, 1723, 2049, 3306, 3389, 4443,
        5060, 5061, 5432, 5443, 5900, 5901, 6379, 8000, 8008, 8080, 8081,
        8443, 8888, 9000, 9001, 9090, 9200, 9300, 9443, 10000, 11211,
        15672, 27017, 50000, 55555,
    ];
    all.into_iter().take(n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_args(ports: Option<String>, top_ports: Option<usize>) -> CliArgs {
        CliArgs {
            hosts: None,
            hosts_file: None,
            ports,
            top_ports,
            ping: false,
            rate_limit: 1000,
            timeout: 500,
            retries: 3,
            output: None,
            json: false,
            csv: false,
            verbose: false,
            quiet: false,
        }
    }

    #[test]
    fn test_parse_ports_single() {
        let args = test_args(Some("80,443,8080".to_string()), None);
        let ports = args.parse_ports().unwrap();
        assert_eq!(ports, vec![80, 443, 8080]);
    }

    #[test]
    fn test_parse_ports_range() {
        let args = test_args(Some("1-5,100".to_string()), None);
        let ports = args.parse_ports().unwrap();
        assert_eq!(ports, vec![1, 2, 3, 4, 5, 100]);
    }

    #[test]
    fn test_parse_ports_mixed() {
        let args = test_args(Some("22,80-82,443".to_string()), None);
        let ports = args.parse_ports().unwrap();
        assert_eq!(ports, vec![22, 80, 81, 82, 443]);
    }

    #[test]
    fn test_top_ports() {
        let args = test_args(None, Some(5));
        let ports = args.parse_ports().unwrap();
        assert_eq!(ports.len(), 5);
        // Top 5 common ports: 21, 22, 23, 25, 53
        assert!(ports.contains(&22));
        assert!(ports.contains(&53));
    }
}
