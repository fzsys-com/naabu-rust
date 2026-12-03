use clap::Parser;
use naabu_rust::cli::CliArgs;
use naabu_rust::scanner::Scanner;
use naabu_rust::target::resolve_target;
use naabu_rust::output::{format_result, OutputFormat, PortResult};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = CliArgs::parse();

    if args.hosts.is_none() && args.hosts_file.is_none() {
        println!("naabu-rust: next generation port scanner");
        println!("Usage: naabu-rust -h <host> [options]");
        println!("Run with --help for full options.");
        return Ok(());
    }

    let hosts = args.resolve_hosts()?;
    let ports = args.parse_ports()?;
    let format = OutputFormat::from_args(args.json, args.csv);

    let scanner = Scanner::new(&args);

    let mut total_open = 0usize;

    for host in &hosts {
        let ips = resolve_target(host)?;

        for ip in &ips {
            let ip_str = ip.to_string();

            if args.verbose && !args.quiet {
                eprintln!("[*] Scanning {} ({} ports)", ip_str, ports.len());
            }

            let results = scanner.scan_host(&ip_str, &ports).await;

            for result in &results {
                if result.open {
                    total_open += 1;
                    let pr = PortResult {
                        host: result.host.clone(),
                        port: result.port,
                        open: result.open,
                        rtt_ms: result.rtt_ms,
                    };
                    let formatted = format_result(&pr, format);
                    if !formatted.is_empty() {
                        println!("{}", formatted);
                    }
                }
            }

            if args.verbose && !args.quiet {
                let open_count = results.iter().filter(|r| r.open).count();
                eprintln!("[+] {} — {} open ports", ip_str, open_count);
            }
        }
    }

    if args.verbose && !args.quiet {
        eprintln!("Total: {} open ports", total_open);
    }

    Ok(())
}
