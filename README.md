# naabu-rust

Next generation port scanner written in Rust — inspired by [naabu](https://github.com/projectdiscovery/naabu).

## Features

- **TCP Connect Scan**: Fast and reliable port scanning
- **Port Ranges**: Single ports, ranges, mixed (e.g. `1-1024,8080`)
- **Top Ports**: Quick scan of most common ports
- **CIDR Support**: Scan entire subnets (limited to 65536 hosts)
- **Hostname Resolution**: Scan by hostname
- **Concurrent**: Tokio async for parallel port scanning
- **Retries**: Configurable retry on timeout
- **Multiple Output Formats**: Plain, JSON, CSV
- **Rate Limiting**: Configurable scan speed

## Installation

```bash
cargo install naabu-rust
# or
git clone https://github.com/fzsys-com/naabu-rust
cd naabu-rust && cargo build --release
```

## Usage

```bash
# Basic scan
naabu-rust -h 192.168.1.1

# Specific ports
naabu-rust -h 192.168.1.1 -p 22,80,443,8080

# Port range
naabu-rust -h 192.168.1.1 -p 1-1024

# Top 100 ports
naabu-rust -h 192.168.1.1 -top 100

# Multiple hosts
naabu-rust -h 192.168.1.1,192.168.1.2

# Hosts from file
naabu-rust -L hosts.txt

# CIDR scan
naabu-rust -h 192.168.1.0/24

# Hostname
naabu-rust -h example.com

# JSON output
naabu-rust -h 192.168.1.1 --json -o results.json

# CSV output
naabu-rust -h 192.168.1.1 --csv

# Verbose
naabu-rust -h 192.168.1.1 -v

# Custom timeout and retries
naabu-rust -h 192.168.1.1 --timeout 1000 --retries 5
```

## CLI Reference

| Flag | Description | Default |
|------|-------------|---------|
| `-h, --hosts` | Target host(s) (comma-separated) | required |
| `-L, --hosts-file` | Host file (one per line) | - |
| `-p, --ports` | Ports to scan (`1-1024,8080`) | top 100 |
| `--top-ports` | Top N common ports | 100 |
| `--ping` | ICMP ping first (stub) | false |
| `--rate-limit` | Packets/sec | 1000 |
| `--timeout` | Timeout (ms) | 500 |
| `--retries` | Retries per port | 3 |
| `-o, --output` | Output file | stdout |
| `--json` | JSON output | false |
| `--csv` | CSV output | false |
| `-v, --verbose` | Verbose | false |
| `-q, --quiet` | Quiet mode | false |

## Architecture

```
naabu-rust/
├── src/
│   ├── main.rs        # CLI entry point
│   ├── lib.rs         # Library exports
│   ├── cli.rs         # CLI arguments (clap) + port parsing
│   ├── scanner.rs     # TCP connect scan engine
│   ├── target.rs      # Target resolution (IP/CIDR/hostname)
│   └── output.rs      # Output formatting (plain/JSON/CSV)
├── .github/workflows/ # CI
├── Cargo.toml
└── README.md
```

### Scan Flow

1. **Parse**: CLI args → hosts, ports
2. **Resolve**: Hostname/CIDR → IP list
3. **Scan**: For each IP, scan all ports concurrently (TCP connect)
4. **Output**: Report open ports in selected format

## Comparison with naabu (Go)

| Feature | naabu (Go) | naabu-rust |
|---------|-----------|------------|
| Language | Go | Rust |
| Async | goroutines | Tokio |
| Scan Type | TCP SYN + Connect | TCP Connect |
| CIDR | Full | Limited (65536) |
| Ping | ICMP | Stub |
| Output | JSON/CSV/Nmap | JSON/CSV/Plain |
| Binary Size | ~30MB | ~5MB |

## Testing

```bash
cargo test
```

Unit tests covering: port parsing, target resolution, output formatting.

## License

MIT
