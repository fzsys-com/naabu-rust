//! Target resolution: IP, CIDR, hostname → list of IPs to scan.

use std::net::IpAddr;

/// Resolve a target (IP, CIDR, hostname) into a list of IP addresses.
pub fn resolve_target(target: &str) -> anyhow::Result<Vec<IpAddr>> {
    if target.contains('/') {
        // CIDR notation
        let cidr: std::net::IpAddr = target
            .split('/')
            .next()
            .ok_or_else(|| anyhow::anyhow!("Invalid CIDR: {}", target))?
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid CIDR address: {}", e))?;

        match cidr {
            IpAddr::V4(ipv4) => {
                let prefix: u8 = target
                    .split('/')
                    .nth(1)
                    .and_then(|p| p.parse().ok())
                    .ok_or_else(|| anyhow::anyhow!("Invalid prefix: {}", target))?;

                if prefix > 32 {
                    anyhow::bail!("Invalid IPv4 prefix: {}", prefix);
                }

                let mask = if prefix == 0 { 0u32 } else { 0xFFFFFFFFu32 << (32 - prefix) };
                let base = u32::from(ipv4) & mask;
                let host_bits = 32 - prefix;

                // For large ranges (>65536), only scan a subset
                let max_scan = 65536;
                let mut ips = Vec::new();
                let start = base;
                let end = if host_bits == 32 { u32::MAX } else { base | ((1u32 << host_bits) - 1) };
                let scan_end = (start + max_scan - 1).min(end);

                for i in start..=scan_end {
                    ips.push(IpAddr::V4(i.to_be().into()));
                }
                Ok(ips)
            }
            IpAddr::V6(_ipv6) => {
                anyhow::bail!("IPv6 CIDR not supported yet: {}", target);
            }
        }
    } else if target.contains('.') {
        // IP address
        let ip: IpAddr = target
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid IP: {}", e))?;
        Ok(vec![ip])
    } else {
        // Hostname — resolve synchronously
        let addrs = std::net::ToSocketAddrs::to_socket_addrs(&((target, 0)))
            .map_err(|e| anyhow::anyhow!("Failed to resolve {}: {}", target, e))?;
        let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
        if ips.is_empty() {
            anyhow::bail!("No addresses found for: {}", target);
        }
        Ok(ips)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_ip() {
        let ips = resolve_target("192.168.1.1").unwrap();
        assert_eq!(ips.len(), 1);
    }

    #[test]
    fn test_resolve_cidr_small() {
        let ips = resolve_target("192.168.1.0/24").unwrap();
        assert_eq!(ips.len(), 256);
    }

    #[test]
    fn test_resolve_cidr_limited() {
        // /16 should be limited to 65536
        let ips = resolve_target("10.0.0.0/16").unwrap();
        assert!(ips.len() <= 65536);
    }
}
