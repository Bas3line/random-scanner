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

show_usage() {
    echo "VulnScan - Network Security Scanner"
    echo
    echo "Usage: $0 [OPTIONS] <target>"
    echo
    echo "Target Types:"
    echo "  IP address    - 192.168.1.100"
    echo "  Hostname      - example.com"
    echo "  IP range      - 192.168.1.0/24"
    echo
    echo "Scan Options:"
    echo "  -p <ports>    - Port range (1-1000, 80,443,22, etc)"
    echo "  -T <threads>  - Number of threads (default: 100)"
    echo "  -t <timeout>  - Timeout in milliseconds (default: 1000)"
    echo "  -o <file>     - Output file"
    echo "  -v            - Verbose output"
    echo "  -vv           - Very verbose output"
    echo
    echo "Scan Types:"
    echo "  --tcp         - TCP connect scan (default)"
    echo "  --syn         - SYN stealth scan (requires root)"
    echo "  --udp         - UDP scan"
    echo "  --stealth     - Stealth scan mode"
    echo
    echo "Security Options:"
    echo "  --ssl         - SSL/TLS analysis"
    echo "  --web         - Web application testing"
    echo "  --vuln        - Vulnerability assessment"
    echo "  --services    - Service detection"
    echo
    echo "Examples:"
    echo "  $0 192.168.1.1"
    echo "  $0 -p 1-1000 -T 200 target.com"
    echo "  $0 --ssl --web secure.example.com"
    echo "  $0 --vuln --services -o report.json 10.0.0.1"
}

parse_arguments() {
    TARGET=""
    PORTS="1-1000"
    THREADS="100"
    TIMEOUT="1000"
    OUTPUT_FILE=""
    VERBOSE=0
    SCAN_TYPE="tcp"
    ENABLE_SSL=0
    ENABLE_WEB=0
    ENABLE_VULN=0
    ENABLE_SERVICES=0

    while [[ $# -gt 0 ]]; do
        case $1 in
            -p|--ports)
                PORTS="$2"
                shift 2
                ;;
            -T|--threads)
                THREADS="$2"
                shift 2
                ;;
            -t|--timeout)
                TIMEOUT="$2"
                shift 2
                ;;
            -o|--output)
                OUTPUT_FILE="$2"
                shift 2
                ;;
            -v|--verbose)
                VERBOSE=1
                shift
                ;;
            -vv)
                VERBOSE=2
                shift
                ;;
            --tcp)
                SCAN_TYPE="tcp"
                shift
                ;;
            --syn)
                SCAN_TYPE="syn"
                shift
                ;;
            --udp)
                SCAN_TYPE="udp"
                shift
                ;;
            --stealth)
                SCAN_TYPE="stealth"
                shift
                ;;
            --ssl)
                ENABLE_SSL=1
                shift
                ;;
            --web)
                ENABLE_WEB=1
                shift
                ;;
            --vuln)
                ENABLE_VULN=1
                shift
                ;;
            --services)
                ENABLE_SERVICES=1
                shift
                ;;
            -h|--help)
                show_usage
                exit 0
                ;;
            -*)
                echo "Unknown option: $1"
                show_usage
                exit 1
                ;;
            *)
                if [[ -z "$TARGET" ]]; then
                    TARGET="$1"
                else
                    echo "Multiple targets not supported"
                    exit 1
                fi
                shift
                ;;
        esac
    done

    if [[ -z "$TARGET" ]]; then
        echo "Error: No target specified"
        show_usage
        exit 1
    fi
}

build_scanner_command() {
    local cmd="$SCRIPT_DIR/bin/vulnscan"

    if [[ ! -f "$cmd" ]]; then
        echo "Error: Scanner binary not found at $cmd"
        echo "Run: $SCRIPT_DIR/scripts/install.sh"
        exit 1
    fi

    cmd="$cmd -t $TARGET -p $PORTS -T $THREADS --timeout $TIMEOUT"

    case $SCAN_TYPE in
        "syn")
            cmd="$cmd -sS"
            ;;
        "udp")
            cmd="$cmd -sU"
            ;;
        "stealth")
            cmd="$cmd --stealth"
            ;;
    esac

    if [[ $ENABLE_SSL -eq 1 ]]; then
        cmd="$cmd --ssl"
    fi

    if [[ $ENABLE_WEB -eq 1 ]]; then
        cmd="$cmd --web"
    fi

    if [[ $ENABLE_VULN -eq 1 ]]; then
        cmd="$cmd --vuln"
    fi

    if [[ $ENABLE_SERVICES -eq 1 ]]; then
        cmd="$cmd --version"
    fi

    if [[ $VERBOSE -eq 1 ]]; then
        cmd="$cmd -v"
    elif [[ $VERBOSE -eq 2 ]]; then
        cmd="$cmd -vv"
    fi

    if [[ -n "$OUTPUT_FILE" ]]; then
        cmd="$cmd -o $OUTPUT_FILE"
    fi

    echo "$cmd"
}

run_scan() {
    local cmd=$(build_scanner_command)

    echo "VulnScan - Network Security Scanner"
    echo "Target: $TARGET"
    echo "Ports: $PORTS"
    echo "Threads: $THREADS"
    echo "Scan Type: $SCAN_TYPE"
    echo

    if [[ "$SCAN_TYPE" == "syn" ]] && [[ $EUID -ne 0 ]]; then
        echo "Warning: SYN scan requires root privileges"
        echo "Run with: sudo $0 $*"
        exit 1
    fi

    echo "Starting scan..."
    echo "Command: $cmd"
    echo

    eval "$cmd"
}

main() {
    parse_arguments "$@"
    run_scan
}

main "$@"