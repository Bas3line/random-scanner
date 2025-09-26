# VulnScan - Professional Vulnerability Scanner

Professional-grade network vulnerability scanner designed for security professionals and researchers. This tool provides comprehensive security assessment capabilities for network infrastructure, web applications, and cloud services.

## Author

**Shubham Yadav**
Repository: [https://github.com/Bas3line/scanner](https://github.com/Bas3line/scanner)

## Features

### Core Scanning Capabilities
- **Multi-threaded Port Scanning** - TCP/UDP/SYN/Stealth scanning with customizable thread pools
- **Service Fingerprinting** - Service detection and version identification
- **SSL/TLS Analysis** - SSL security assessment including vulnerability testing
- **Web Application Security** - OWASP Top 10 vulnerability detection
- **Cloud Service Detection** - AWS/Azure/GCP service identification and security analysis
- **Network Discovery** - Network mapping and host discovery

### Security Testing
- **Vulnerability Database** - CVE entries with real-time matching
- **Exploit Verification** - Proof-of-concept exploit testing
- **WAF Detection** - Web Application Firewall identification
- **Certificate Analysis** - X.509 certificate validation
- **Security Headers** - HTTP security header analysis

### Professional Features
- **Multiple Output Formats** - JSON, XML, CSV, and HTML reporting
- **Stealth Scanning** - Evasion techniques and timing randomization
- **Performance Optimization** - Optimized for large-scale network assessments
- **Extensible Architecture** - Modular design for custom security checks

## Installation

### Prerequisites
```bash
# Ubuntu/Debian
sudo apt update
sudo apt install build-essential libssl-dev libcurl4-openssl-dev pkg-config

# CentOS/RHEL
sudo yum groupinstall "Development Tools"
sudo yum install openssl-devel libcurl-devel

# Arch Linux
sudo pacman -S base-devel openssl curl
```

### Quick Installation
```bash
git clone https://github.com/Bas3line/scanner.git
cd scanner
sudo ./scripts/install.sh
```

### Manual Build
```bash
./scripts/build.sh
```

## Usage

### Basic Scanning
```bash
# Simple port scan
./scripts/scan.sh 192.168.1.1

# Service detection
./scripts/scan.sh -p 1-1000 --services target.com

# SSL/TLS assessment
./scripts/scan.sh --ssl secure.example.com
```

### Server Self-Assessment
```bash
# Scan this server
sudo ./scripts/server-scan.sh
```

### Command Line Options

#### Target Specification
- `<target>` - Target IP, hostname, or CIDR range
- `-p, --ports <ports>` - Port specification (1-65535, 80,443,22, 1-1000)

#### Scan Types
- `--tcp` - TCP Connect scan (default)
- `--syn` - SYN stealth scan (requires root)
- `--udp` - UDP scan
- `--stealth` - Maximum stealth mode

#### Security Options
- `--ssl` - Perform SSL/TLS security analysis
- `--web` - Web application vulnerability assessment
- `--vuln` - Vulnerability assessment with CVE matching
- `--services` - Service detection and fingerprinting

#### Performance Options
- `-T <threads>` - Number of concurrent threads
- `-t <timeout>` - Connection timeout in milliseconds

#### Output Options
- `-v, --verbose` - Verbose output
- `-vv` - Very verbose output
- `-o, --output <file>` - Save results to file

## Examples

### Network Security Assessment
```bash
# Corporate network scan
./scripts/scan.sh -p 1-10000 -T 500 --vuln 192.168.0.0/24

# Critical service assessment
./scripts/scan.sh -p 22,80,443,3389 --ssl --services critical-server.com
```

### Web Application Security Testing
```bash
# E-commerce platform assessment
./scripts/scan.sh --web --ssl --services shop.example.com

# API security testing
./scripts/scan.sh -p 80,443,8080,8443 --web --vuln api.service.com
```

### Cloud Security Assessment
```bash
# AWS infrastructure review
./scripts/scan.sh --services --ssl aws-server.amazonaws.com

# Multi-cloud security audit
./scripts/scan.sh --vuln --services -o report.json cloud-server.com
```

### Server Self-Assessment
```bash
# Comprehensive self-scan
sudo ./scripts/server-scan.sh

# This will:
# - Scan all 65,535 ports on localhost and public IP
# - Detect running services and versions
# - Test for SSL/TLS vulnerabilities
# - Check web application security
# - Analyze system configuration
# - Generate comprehensive security report
```

## Output Analysis

### Vulnerability Severity Levels
- **Critical (9.0-10.0)** - Immediate exploitation possible, system compromise likely
- **High (7.0-8.9)** - Serious security weakness, potential for significant damage
- **Medium (4.0-6.9)** - Moderate security risk, should be addressed
- **Low (0.1-3.9)** - Minor security concern, low impact

### Report Files
The scanner generates detailed reports in multiple formats:
- **JSON** - Machine-readable format for automation
- **HTML** - Human-readable reports with visual formatting
- **CSV** - Spreadsheet-compatible format
- **Text** - Plain text summary reports

## Performance Tuning

### High-Speed Scanning
```bash
# Maximum performance scan
./scripts/scan.sh -T 1000 --timeout 500 target-range.txt

# Network optimization for large scans
echo 'net.core.rmem_default = 262144' | sudo tee -a /etc/sysctl.conf
sudo sysctl -p
```

### Memory Optimization
```bash
# For large target lists
export MALLOC_MMAP_THRESHOLD_=65536
ulimit -n 65536
```

## Project Structure

```
scanner/
├── src/
│   ├── core/           # Main scanner engine & vulnerability detection
│   ├── network/        # Port scanning & network operations
│   ├── scanner/        # Service fingerprinting
│   ├── crypto/         # SSL/TLS analysis
│   ├── web/           # Web application security testing
│   ├── cloud/         # Cloud service detection
│   └── report/        # Report generation
├── include/           # Header files
├── data/              # Signatures, payloads, CVE database
├── scripts/          # Installation and execution scripts
└── Makefile          # Build system
```

## Contributing

Contributions are welcome from security researchers and developers. Please ensure all contributions:
- Follow the existing code style and structure
- Include appropriate error handling
- Are focused on defensive security capabilities
- Include documentation for new features

## Legal Notice

This tool is intended for authorized security testing and educational purposes only. Users are responsible for ensuring they have proper authorization before scanning any networks or systems. Unauthorized scanning may violate local, state, federal, or international laws.

### Authorized Use Cases
- Penetration testing with written authorization
- Security auditing of owned infrastructure
- Educational research in controlled environments
- Bug bounty programs with explicit scope permission
- Compliance assessments and security validations

### Prohibited Activities
- Scanning systems without explicit permission
- Attempting to exploit discovered vulnerabilities without authorization
- Using results for malicious purposes
- Violating terms of service or acceptable use policies

## Technical Details

### Architecture
- **Multi-threaded Core** - Efficient concurrent processing
- **Modular Design** - Plugin-based architecture for extensibility
- **Memory Efficient** - Optimized for large-scale deployments
- **Cross-platform** - Linux, macOS compatibility

### Dependencies
- **OpenSSL** - SSL/TLS analysis and cryptographic functions
- **libcurl** - HTTP/HTTPS web application testing
- **POSIX Threads** - Concurrent scanning operations
- **Standard C Library** - Core functionality

### Performance Metrics
- **Scan Speed** - Up to 10,000 ports/second (hardware dependent)
- **Memory Usage** - Optimized for minimal memory footprint
- **Thread Efficiency** - Linear scaling up to 1000+ threads
- **Network Overhead** - Minimal bandwidth utilization

## Troubleshooting

### Common Issues

**Permission Denied**
```bash
# Run with elevated privileges for raw socket access
sudo ./scripts/scan.sh --syn target.com
```

**Connection Timeouts**
```bash
# Increase timeout for slow networks
./scripts/scan.sh --timeout 10000 target.com
```

**Build Issues**
```bash
# Check dependencies
./scripts/build.sh deps

# Clean rebuild
make clean && make
```

## License

This software is provided for educational and authorized security testing purposes only.

## Support

For issues, questions, or contributions:
- Repository: [https://github.com/Bas3line/scanner](https://github.com/Bas3line/scanner)
- Author: Shubham Yadav

---

**Use responsibly and only with proper authorization.**