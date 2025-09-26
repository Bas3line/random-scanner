#!/bin/bash

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOSTNAME=$(hostname -f 2>/dev/null || hostname)
LOCAL_IP=$(ip route get 8.8.8.8 | grep -oP 'src \K\S+' 2>/dev/null || echo "127.0.0.1")
PUBLIC_IP=$(curl -s ipinfo.io/ip 2>/dev/null || curl -s ifconfig.me 2>/dev/null || echo "unknown")

print_banner() {
    clear
    echo -e "${PURPLE}"
    echo "██╗   ██╗██╗   ██╗██╗     ███╗   ██╗███████╗ ██████╗ █████╗ ███╗   ██╗"
    echo "██║   ██║██║   ██║██║     ████╗  ██║██╔════╝██╔════╝██╔══██╗████╗  ████║"
    echo "██║   ██║██║   ██║██║     ██╔██╗ ██║███████╗██║     ███████║██╔██╗ ████║"
    echo "╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║╚════██║██║     ██╔══██║██║╚██╗╚██║"
    echo " ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║███████║╚██████╗██║  ██║██║ ╚██╗██║"
    echo "  ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝"
    echo -e "${NC}"
    echo -e "${CYAN}                    SERVER SECURITY ASSESSMENT${NC}"
    echo -e "${YELLOW}                    Professional Cloud Server Scanner${NC}"
    echo -e "${RED}                    SCANNING THIS SERVER WITH ROOT PRIVILEGES${NC}"
    echo
    echo -e "${BLUE}Server Information:${NC}"
    echo -e "  Hostname: ${CYAN}$HOSTNAME${NC}"
    echo -e "  Local IP: ${CYAN}$LOCAL_IP${NC}"
    echo -e "  Public IP: ${CYAN}$PUBLIC_IP${NC}"
    echo -e "  User: ${CYAN}$(whoami)${NC}"
    echo
}

check_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}[ERROR] This script requires root privileges for comprehensive scanning${NC}"
        echo -e "${YELLOW}[INFO] Run with: sudo $0${NC}"
        exit 1
    fi
    echo -e "${GREEN}[SUCCESS] Running with root privileges - full access enabled${NC}"
}

check_scanner() {
    if [[ ! -f "$SCRIPT_DIR/bin/vulnscan" ]]; then
        echo -e "${RED}[ERROR] Scanner binary not found${NC}"
        echo -e "${YELLOW}[INFO] Run installation first: sudo $SCRIPT_DIR/scripts/install.sh${NC}"
        exit 1
    fi
    echo -e "${GREEN}[SUCCESS] Scanner binary found${NC}"
}

detect_cloud_environment() {
    echo -e "${BLUE}[INFO] Detecting cloud environment${NC}"

    CLOUD_PROVIDER="Unknown"
    CLOUD_METADATA=""

    if curl -s --connect-timeout 2 169.254.169.254/latest/meta-data/ >/dev/null 2>&1; then
        CLOUD_PROVIDER="AWS"
        CLOUD_METADATA=$(curl -s --connect-timeout 2 169.254.169.254/latest/meta-data/instance-type 2>/dev/null || echo "unknown")
    elif curl -s -H "Metadata:true" --connect-timeout 2 "169.254.169.254/metadata/instance?api-version=2021-02-01" >/dev/null 2>&1; then
        CLOUD_PROVIDER="Azure"
        CLOUD_METADATA=$(curl -s -H "Metadata:true" --connect-timeout 2 "169.254.169.254/metadata/instance/compute/vmSize?api-version=2021-02-01&format=text" 2>/dev/null || echo "unknown")
    elif curl -s -H "Metadata-Flavor: Google" --connect-timeout 2 "169.254.169.254/computeMetadata/v1/instance/machine-type" >/dev/null 2>&1; then
        CLOUD_PROVIDER="Google Cloud"
        CLOUD_METADATA=$(curl -s -H "Metadata-Flavor: Google" --connect-timeout 2 "169.254.169.254/computeMetadata/v1/instance/machine-type" 2>/dev/null | cut -d'/' -f4 || echo "unknown")
    elif [[ "$HOSTNAME" == *"digitalocean"* ]] || curl -s --connect-timeout 2 169.254.169.254/metadata/v1/id >/dev/null 2>&1; then
        CLOUD_PROVIDER="DigitalOcean"
    elif [[ "$HOSTNAME" == *"linode"* ]]; then
        CLOUD_PROVIDER="Linode"
    elif [[ "$HOSTNAME" == *"vultr"* ]]; then
        CLOUD_PROVIDER="Vultr"
    fi

    echo -e "${CYAN}[INFO] Cloud Provider: $CLOUD_PROVIDER${NC}"
    echo -e "${CYAN}[INFO] Instance Info: $CLOUD_METADATA${NC}"
}

run_comprehensive_scan() {
    local timestamp=$(date +"%Y%m%d_%H%M%S")
    local results_dir="$SCRIPT_DIR/server_assessment_$timestamp"
    mkdir -p "$results_dir"

    echo -e "${PURPLE}[INFO] COMPREHENSIVE SERVER ASSESSMENT STARTING${NC}"
    echo -e "${CYAN}[INFO] Results will be saved to: $results_dir${NC}"
    echo

    echo -e "${BLUE}[INFO] Phase 1: Network Interface Analysis${NC}"
    ip addr show > "$results_dir/network_interfaces.txt"
    netstat -tuln > "$results_dir/listening_ports.txt" 2>/dev/null || ss -tuln > "$results_dir/listening_ports.txt"
    lsof -i -P -n | grep LISTEN > "$results_dir/listening_detailed.txt" 2>/dev/null || netstat -tlnp > "$results_dir/listening_detailed.txt" 2>/dev/null
    echo -e "${YELLOW}    Network interface analysis complete${NC}"

    echo -e "${BLUE}[INFO] Phase 2: Localhost Port Scan${NC}"
    "$SCRIPT_DIR/bin/vulnscan" -t 127.0.0.1 -p 1-65535 -T 1000 --timeout 1000 -v \
        -o "$results_dir/localhost_portscan.json" 2>/dev/null || true
    echo -e "${YELLOW}    Localhost port scan complete${NC}"

    if [[ "$LOCAL_IP" != "127.0.0.1" ]]; then
        echo -e "${BLUE}[INFO] Phase 3: Local IP Scan${NC}"
        "$SCRIPT_DIR/bin/vulnscan" -t "$LOCAL_IP" -p 1-65535 -T 500 --timeout 2000 -v \
            -o "$results_dir/localip_portscan.json" 2>/dev/null || true
        echo -e "${YELLOW}    Local IP scan complete${NC}"
    fi

    if [[ "$PUBLIC_IP" != "unknown" && "$PUBLIC_IP" != "$LOCAL_IP" ]]; then
        echo -e "${BLUE}[INFO] Phase 4: Public IP Assessment${NC}"
        "$SCRIPT_DIR/bin/vulnscan" -t "$PUBLIC_IP" -p 1-10000 -T 200 --timeout 3000 -v \
            -o "$results_dir/public_portscan.json" 2>/dev/null || true
        echo -e "${YELLOW}    Public IP assessment complete${NC}"
    fi

    echo -e "${BLUE}[INFO] Phase 5: Service Detection${NC}"
    "$SCRIPT_DIR/bin/vulnscan" -t 127.0.0.1 -p 1-10000 --version -vv \
        -o "$results_dir/service_detection.json" 2>/dev/null || true
    echo -e "${YELLOW}    Service detection complete${NC}"

    echo -e "${BLUE}[INFO] Phase 6: SSL/TLS Security Analysis${NC}"
    "$SCRIPT_DIR/bin/vulnscan" -t 127.0.0.1 -p 443,8443,993,995,465,587,636,989,990,992,5986 \
        --ssl -vv -o "$results_dir/ssl_analysis.json" 2>/dev/null || true
    echo -e "${YELLOW}    SSL/TLS analysis complete${NC}"

    echo -e "${BLUE}[INFO] Phase 7: Web Application Security${NC}"
    "$SCRIPT_DIR/bin/vulnscan" -t 127.0.0.1 -p 80,443,8080,8443,8000,3000,9000 \
        --web -vvv -o "$results_dir/web_security.json" 2>/dev/null || true
    echo -e "${YELLOW}    Web application security testing complete${NC}"

    echo -e "${BLUE}[INFO] Phase 8: Vulnerability Assessment${NC}"
    "$SCRIPT_DIR/bin/vulnscan" -t 127.0.0.1 -p 1-10000 --vuln -vv \
        -o "$results_dir/vulnerability_assessment.json" 2>/dev/null || true
    echo -e "${YELLOW}    Vulnerability assessment complete${NC}"

    echo -e "${BLUE}[INFO] Phase 9: System Information Collection${NC}"
    collect_system_info "$results_dir"
    echo -e "${YELLOW}    System information collection complete${NC}"

    echo -e "${BLUE}[INFO] Phase 10: Report Generation${NC}"
    generate_assessment_report "$results_dir"
    echo -e "${YELLOW}    Report generation complete${NC}"

    echo -e "${GREEN}[SUCCESS] Server assessment complete${NC}"
    echo -e "${CYAN}[INFO] Results directory: $results_dir${NC}"
}

collect_system_info() {
    local results_dir="$1"

    echo "=== SYSTEM INFORMATION ===" > "$results_dir/system_info.txt"
    echo "Timestamp: $(date)" >> "$results_dir/system_info.txt"
    echo "Hostname: $(hostname -f)" >> "$results_dir/system_info.txt"
    echo "Kernel: $(uname -a)" >> "$results_dir/system_info.txt"
    echo "Distribution: $(cat /etc/os-release 2>/dev/null | head -5)" >> "$results_dir/system_info.txt"
    echo "Uptime: $(uptime)" >> "$results_dir/system_info.txt"
    echo "CPU: $(grep 'model name' /proc/cpuinfo | head -1 | cut -d':' -f2 | xargs)" >> "$results_dir/system_info.txt"
    echo "Memory: $(free -h)" >> "$results_dir/system_info.txt"
    echo "Disk: $(df -h)" >> "$results_dir/system_info.txt"

    echo "=== RUNNING PROCESSES ===" > "$results_dir/processes.txt"
    ps aux --sort=-%cpu | head -50 >> "$results_dir/processes.txt"

    echo "=== INSTALLED PACKAGES ===" > "$results_dir/packages.txt"
    if command -v dpkg >/dev/null 2>&1; then
        dpkg -l >> "$results_dir/packages.txt"
    elif command -v rpm >/dev/null 2>&1; then
        rpm -qa >> "$results_dir/packages.txt"
    fi

    echo "=== ACTIVE SERVICES ===" > "$results_dir/services.txt"
    systemctl list-units --type=service --state=active >> "$results_dir/services.txt" 2>/dev/null || \
    service --status-all >> "$results_dir/services.txt" 2>/dev/null

    echo "=== NETWORK CONFIGURATION ===" > "$results_dir/network_config.txt"
    ip route show >> "$results_dir/network_config.txt"
    iptables -L -n >> "$results_dir/network_config.txt" 2>/dev/null || echo "iptables not accessible" >> "$results_dir/network_config.txt"

    echo "=== USER ACCOUNTS ===" > "$results_dir/users.txt"
    cut -d: -f1,3,4,5,6,7 /etc/passwd >> "$results_dir/users.txt"

    echo "=== CRON JOBS ===" > "$results_dir/cron_jobs.txt"
    crontab -l >> "$results_dir/cron_jobs.txt" 2>/dev/null || echo "No user cron jobs" >> "$results_dir/cron_jobs.txt"
    cat /etc/crontab >> "$results_dir/cron_jobs.txt" 2>/dev/null || echo "No system crontab" >> "$results_dir/cron_jobs.txt"

    echo "=== FILE PERMISSIONS ===" > "$results_dir/permissions.txt"
    find /etc -name "*.conf" -type f -exec ls -la {} \; 2>/dev/null | head -100 >> "$results_dir/permissions.txt"
}

generate_assessment_report() {
    local results_dir="$1"
    local report_file="$results_dir/ASSESSMENT_REPORT.html"

    cat > "$report_file" << 'EOF'
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Server Security Assessment Report</title>
    <style>
        body{font-family:'Courier New',monospace;margin:0;background:#0a0a0a;color:#00ff00;line-height:1.6}
        .container{max-width:1400px;margin:0 auto;padding:20px}
        .header{background:linear-gradient(45deg,#1a1a1a,#2a2a2a);padding:30px;border-radius:10px;margin-bottom:30px;border:2px solid #00ff00}
        .title{font-size:28px;font-weight:bold;text-align:center;color:#00ff00;margin-bottom:15px}
        .subtitle{text-align:center;color:#ffffff;margin-bottom:20px;font-size:14px}
        .section{background:#111111;border:1px solid #333333;border-radius:8px;margin:20px 0;padding:20px}
        .section h2{color:#00ff00;border-bottom:2px solid #00ff00;padding-bottom:10px;margin-top:0}
        .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:20px;margin:20px 0}
        .card{background:#1a1a1a;border:1px solid #333;border-radius:8px;padding:15px}
        .card h3{color:#00ff00;margin-top:0;border-bottom:1px solid #333;padding-bottom:8px}
        .metric{display:flex;justify-content:space-between;margin:10px 0;padding:5px 0;border-bottom:1px dotted #333}
        .metric-value{font-weight:bold;color:#00ff00}
        .file-list{background:#000;color:#00ff00;padding:15px;border-radius:5px;font-family:monospace;font-size:12px;overflow-x:auto;border:1px solid #333}
        .footer{text-align:center;margin-top:50px;padding:20px;border-top:2px solid #00ff00;color:#666}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="title">SERVER SECURITY ASSESSMENT REPORT</div>
            <div class="subtitle">Comprehensive Analysis - VulnScan Professional</div>
        </div>

        <div class="section">
            <h2>Server Information</h2>
            <div class="grid">
                <div class="card">
                    <h3>Network Configuration</h3>
EOF

    echo "                    <div class=\"metric\"><span>Hostname:</span><span class=\"metric-value\">$HOSTNAME</span></div>" >> "$report_file"
    echo "                    <div class=\"metric\"><span>Local IP:</span><span class=\"metric-value\">$LOCAL_IP</span></div>" >> "$report_file"
    echo "                    <div class=\"metric\"><span>Public IP:</span><span class=\"metric-value\">$PUBLIC_IP</span></div>" >> "$report_file"
    echo "                    <div class=\"metric\"><span>Cloud Provider:</span><span class=\"metric-value\">$CLOUD_PROVIDER</span></div>" >> "$report_file"

    cat >> "$report_file" << 'EOF'
                </div>
                <div class="card">
                    <h3>Assessment Details</h3>
                    <div class="metric"><span>Scan Date:</span><span class="metric-value">$(date)</span></div>
                    <div class="metric"><span>Assessment Type:</span><span class="metric-value">Comprehensive Server Scan</span></div>
                    <div class="metric"><span>Privileges:</span><span class="metric-value">ROOT ACCESS</span></div>
                </div>
            </div>
        </div>

        <div class="section">
            <h2>Generated Analysis Files</h2>
            <div class="file-list">
localhost_portscan.json      # Complete localhost port scan (1-65535)
localip_portscan.json        # Private IP interface scan
public_portscan.json         # Public IP security assessment
service_detection.json       # Service fingerprinting and versions
ssl_analysis.json           # SSL/TLS security configuration
web_security.json           # Web application vulnerabilities
vulnerability_assessment.json # CVE vulnerability matching
system_info.txt             # Complete system information
processes.txt               # Running process analysis
packages.txt                # Installed software inventory
services.txt                # System services status
network_config.txt          # Network and firewall configuration
users.txt                   # User account analysis
cron_jobs.txt              # Scheduled task review
permissions.txt             # File permission analysis
network_interfaces.txt      # Network interface details
listening_ports.txt         # Active listening ports
listening_detailed.txt      # Detailed port-to-process mapping
            </div>
        </div>

        <div class="footer">
            <p>Generated by VulnScan Professional Security Assessment Framework</p>
            <p>Root-level comprehensive security analysis completed</p>
        </div>
    </div>
</body>
</html>
EOF

    echo -e "${GREEN}[SUCCESS] Assessment report generated: $report_file${NC}"
}

show_results() {
    local results_dir="$1"

    echo -e "${GREEN}"
    echo "████████████████████████████████████████████████████████████████"
    echo "█                                                               █"
    echo "█        SERVER SECURITY ASSESSMENT COMPLETE                   █"
    echo "█                                                               █"
    echo "█  Server: $HOSTNAME                                           █"
    echo "█  Public IP: $PUBLIC_IP                                       █"
    echo "█  Cloud Provider: $CLOUD_PROVIDER                             █"
    echo "█  Assessment: ROOT-LEVEL COMPREHENSIVE SCAN                   █"
    echo "█                                                               █"
    echo "████████████████████████████████████████████████████████████████"
    echo -e "${NC}"

    echo -e "${CYAN}[INFO] Results Directory: $results_dir${NC}"
    echo -e "${YELLOW}[INFO] Key Files:${NC}"
    echo -e "  Assessment Report: ${CYAN}$results_dir/ASSESSMENT_REPORT.html${NC}"
    echo -e "  Network Analysis: ${CYAN}localhost_portscan.json, public_portscan.json${NC}"
    echo -e "  Security Testing: ${CYAN}ssl_analysis.json, web_security.json${NC}"
    echo -e "  Vulnerability Report: ${CYAN}vulnerability_assessment.json${NC}"
    echo -e "  System Information: ${CYAN}system_info.txt, services.txt${NC}"
    echo
    echo -e "${RED}[WARNING] SECURITY NOTICE:${NC}"
    echo -e "${YELLOW}    This scan was performed with ROOT privileges${NC}"
    echo -e "${YELLOW}    Review all findings and secure results appropriately${NC}"
    echo
}

main() {
    print_banner
    check_root
    check_scanner
    detect_cloud_environment

    echo -e "${RED}[WARNING] This will perform intensive security scanning of THIS server${NC}"
    echo -e "${YELLOW}[INFO] The scan may take 10-30 minutes and use significant resources${NC}"
    read -p "Continue with server assessment? (y/N): " -n 1 -r
    echo

    if [[ $REPLY =~ ^[Yy]$ ]]; then
        run_comprehensive_scan
        latest_results=$(ls -td "$SCRIPT_DIR"/server_assessment_* | head -1)
        show_results "$latest_results"

        echo -e "${BLUE}[INFO] Opening assessment report${NC}"
        if command -v firefox >/dev/null 2>&1; then
            firefox "$latest_results/ASSESSMENT_REPORT.html" &>/dev/null &
        elif command -v google-chrome >/dev/null 2>&1; then
            google-chrome "$latest_results/ASSESSMENT_REPORT.html" &>/dev/null &
        elif command -v chromium >/dev/null 2>&1; then
            chromium "$latest_results/ASSESSMENT_REPORT.html" &>/dev/null &
        else
            echo -e "${YELLOW}[INFO] Open manually: $latest_results/ASSESSMENT_REPORT.html${NC}"
        fi
    else
        echo -e "${YELLOW}[INFO] Server assessment cancelled${NC}"
        exit 0
    fi
}

main "$@"