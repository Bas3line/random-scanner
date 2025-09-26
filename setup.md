# VulnScan Setup Guide

## Quick Setup

### 1. Install Dependencies
```bash
# Ubuntu/Debian
sudo apt update
sudo apt install build-essential libssl-dev libcurl4-openssl-dev pkg-config

# CentOS/RHEL
sudo yum groupinstall "Development Tools"
sudo yum install openssl-devel libcurl-devel

# macOS
brew install openssl curl pkg-config
```

### 2. Build Scanner
```bash
cd scanner
./scripts/build.sh
```

### 3. Run Comprehensive Scan
```bash
# Full cloud server assessment
./scan.sh full target-server.com

# Quick security check
./scan.sh quick 192.168.1.100

# Elite mode with advanced techniques
./scan.sh elite cloud-instance.amazonaws.com
```

## Scan Types

### Quick Scan
Fast security assessment of critical ports and services.
```bash
./scan.sh quick target.com
```

### Full Scan
Comprehensive 7-phase security assessment:
- Network discovery & port scanning
- Service detection & fingerprinting
- SSL/TLS security analysis
- Web application vulnerability testing
- Cloud service detection
- CVE vulnerability assessment
- Stealth reconnaissance

```bash
./scan.sh full target.com
```

### Elite Scan
Advanced techniques including:
- Cloud metadata service testing
- Container & orchestration detection
- Database service deep scanning
- Management interface discovery
- Advanced evasion techniques

```bash
./scan.sh elite target.com
```

### Stealth Scan
Maximum stealth with evasion techniques for security testing.
```bash
./scan.sh stealth target.com
```

### Web Focus
Web application security assessment with OWASP Top 10 testing.
```bash
./scan.sh web webapp.com
```

### Cloud Focus
Cloud infrastructure security assessment.
```bash
./scan.sh cloud cloud-server.com
```

## Output Files

All scan results are saved to `results/` directory:

- `*_portscan.json` - Port scanning results
- `*_services.json` - Service detection data
- `*_ssl.json` - SSL/TLS security analysis
- `*_web.json` - Web application vulnerabilities
- `*_cloud.json` - Cloud service detection
- `*_vulns.json` - CVE vulnerability matches
- `*_stealth.json` - Stealth scan results
- `*_CONSOLIDATED_REPORT.html` - Executive summary report

## Manual Scanner Usage

### Basic Commands
```bash
# Simple port scan
./bin/vulnscan -t 192.168.1.1 -p 1-1000

# Service detection
./bin/vulnscan -t target.com -p 22,80,443 --version

# SSL assessment
./bin/vulnscan -t secure.example.com -p 443 --ssl

# Web vulnerability testing
./bin/vulnscan -t webapp.com --web --aggressive

# Cloud service detection
./bin/vulnscan -t cloud-server.com --cloud --vuln
```

### Advanced Options
```bash
# High-speed scan with 1000 threads
./bin/vulnscan -t target.com -p 1-65535 -T 1000

# Stealth SYN scan (requires root)
sudo ./bin/vulnscan -t target.com -sS -p 1-10000

# Comprehensive assessment
./bin/vulnscan -t target.com --ssl --web --cloud --vuln --aggressive -vvv

# Custom output formats
./bin/vulnscan -t target.com -o report.json --json
./bin/vulnscan -t target.com -o report.xml --xml
./bin/vulnscan -t target.com -o report.html --html
```

## System Installation

### Install System-Wide
```bash
sudo ./scripts/build.sh install
vulnscan -t target.com -p 80,443
```

### Docker Usage
```bash
# Build container
docker build -t vulnscan .

# Run scan
docker run --rm -v $(pwd)/results:/app/results vulnscan -t target.com --vuln
```

## Performance Tuning

### High-Speed Scanning
```bash
# Maximum performance
./bin/vulnscan -t target.com -p 1-65535 -T 1000 --timeout 500

# Network optimization
echo 'net.core.rmem_default = 262144' | sudo tee -a /etc/sysctl.conf
echo 'net.core.rmem_max = 16777216' | sudo tee -a /etc/sysctl.conf
sudo sysctl -p
```

### Memory Optimization
```bash
# For large scans
export MALLOC_MMAP_THRESHOLD_=65536
ulimit -n 65536
```

## Troubleshooting

### Permission Issues
```bash
# For raw socket scans
sudo ./bin/vulnscan -t target.com -sS

# For non-root users
sudo setcap cap_net_raw+ep ./bin/vulnscan
```

### Build Issues
```bash
# Check dependencies
./scripts/build.sh deps

# Clean rebuild
make clean && make
```

### Network Issues
```bash
# Test connectivity
ping target.com
telnet target.com 80

# Check firewall
sudo iptables -L
```

## Security Considerations

### Legal Usage
- Only scan systems you own or have explicit permission to test
- Ensure compliance with local laws and regulations
- Use responsibly in authorized penetration testing
- Respect bug bounty program scope and rules

### Safe Scanning
- Start with quick scans before full assessments
- Use appropriate thread counts to avoid DoS
- Monitor target system performance during scans
- Implement proper scan scheduling for production systems

### Data Protection
- Secure scan results and reports
- Use encrypted storage for sensitive findings
- Implement proper access controls
- Follow data retention policies

## Integration

### CI/CD Pipeline
```bash
# Jenkins integration
./scan.sh quick $TARGET_HOST
if [ $? -eq 0 ]; then
    echo "Security scan passed"
else
    echo "Security issues detected"
    exit 1
fi
```

### API Integration
```bash
# REST API scanning
curl -X POST api.vulnscan.local/scan \
  -d '{"target":"example.com","type":"quick"}' \
  -H "Content-Type: application/json"
```

### Reporting Integration
```bash
# Send results to SIEM
cat results/target_vulns.json | \
  jq '.vulnerabilities[]' | \
  curl -X POST siem.company.com/api/alerts -d @-
```

Ready to dominate cloud security assessments! 🔥