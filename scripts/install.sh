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
    echo -e "${CYAN}                    INSTALLATION SCRIPT${NC}"
    echo -e "${YELLOW}                    Vulnerability Scanner Setup${NC}"
    echo
}

check_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}[ERROR] This installer requires root privileges${NC}"
        echo -e "${YELLOW}[INFO] Run with: sudo $0${NC}"
        exit 1
    fi
    echo -e "${GREEN}[SUCCESS] Running with root privileges${NC}"
}

detect_system() {
    echo -e "${BLUE}[INFO] Detecting system${NC}"

    if [[ -f /etc/os-release ]]; then
        . /etc/os-release
        OS=$NAME
        VER=$VERSION_ID
    else
        OS=$(uname -s)
        VER=$(uname -r)
    fi

    echo -e "${CYAN}[INFO] Detected: $OS $VER${NC}"

    if command -v apt-get >/dev/null 2>&1; then
        PACKAGE_MANAGER="apt"
    elif command -v yum >/dev/null 2>&1; then
        PACKAGE_MANAGER="yum"
    elif command -v dnf >/dev/null 2>&1; then
        PACKAGE_MANAGER="dnf"
    else
        echo -e "${RED}[ERROR] Unsupported package manager${NC}"
        exit 1
    fi

    echo -e "${GREEN}[SUCCESS] Package manager: $PACKAGE_MANAGER${NC}"
}

install_dependencies() {
    echo -e "${BLUE}[INFO] Installing system dependencies${NC}"

    case $PACKAGE_MANAGER in
        "apt")
            apt-get update -qq
            apt-get install -y build-essential libssl-dev libcurl4-openssl-dev pkg-config git curl net-tools nmap lsof htop
            ;;
        "yum")
            yum groupinstall -y "Development Tools"
            yum install -y openssl-devel libcurl-devel git curl net-tools nmap lsof htop
            ;;
        "dnf")
            dnf groupinstall -y "Development Tools"
            dnf install -y openssl-devel libcurl-devel git curl net-tools nmap lsof htop
            ;;
    esac

    echo -e "${GREEN}[SUCCESS] Dependencies installed${NC}"
}

build_scanner() {
    echo -e "${BLUE}[INFO] Building vulnerability scanner${NC}"

    cd "$SCRIPT_DIR"

    if [[ -f "scripts/build.sh" ]]; then
        ./scripts/build.sh release
    else
        echo -e "${RED}[ERROR] Build script not found${NC}"
        exit 1
    fi

    echo -e "${GREEN}[SUCCESS] Scanner built successfully${NC}"
}

setup_system_integration() {
    echo -e "${BLUE}[INFO] Setting up system integration${NC}"

    if [[ -f "$SCRIPT_DIR/bin/vulnscan" ]]; then
        ln -sf "$SCRIPT_DIR/bin/vulnscan" /usr/local/bin/vulnscan
        echo -e "${GREEN}[SUCCESS] Scanner linked to /usr/local/bin/vulnscan${NC}"
    else
        echo -e "${YELLOW}[WARNING] Scanner binary not found${NC}"
    fi

    chmod +x "$SCRIPT_DIR/scripts/scan.sh"
    chmod +x "$SCRIPT_DIR/scripts/server-scan.sh"
    ln -sf "$SCRIPT_DIR/scripts/scan.sh" /usr/local/bin/vulnscan-target
    ln -sf "$SCRIPT_DIR/scripts/server-scan.sh" /usr/local/bin/vulnscan-self

    echo -e "${GREEN}[SUCCESS] System integration complete${NC}"
}

show_completion() {
    echo -e "${GREEN}"
    echo "████████████████████████████████████████████████████████████████"
    echo "█                                                               █"
    echo "█           VULNSCAN INSTALLATION COMPLETE                      █"
    echo "█                                                               █"
    echo "█  Vulnerability scanner is now installed and ready            █"
    echo "█                                                               █"
    echo "████████████████████████████████████████████████████████████████"
    echo -e "${NC}"

    echo -e "${CYAN}[INFO] Installation Directory: $SCRIPT_DIR${NC}"
    echo
    echo -e "${YELLOW}[INFO] Available Commands:${NC}"
    echo -e "  ${GREEN}vulnscan${NC}              - Direct scanner access"
    echo -e "  ${GREEN}vulnscan-target${NC}       - Scan remote targets"
    echo -e "  ${GREEN}vulnscan-self${NC}         - Scan this server"
    echo
    echo -e "${YELLOW}[INFO] Manual Usage:${NC}"
    echo -e "  ${CYAN}$SCRIPT_DIR/scripts/scan.sh <target>${NC}     - Scan remote target"
    echo -e "  ${CYAN}$SCRIPT_DIR/scripts/server-scan.sh${NC}       - Scan this server"
    echo
    echo -e "${RED}[WARNING] SECURITY REMINDER:${NC}"
    echo -e "${YELLOW}    - Only scan systems you own or have permission to test${NC}"
    echo -e "${YELLOW}    - This tool requires root privileges for full functionality${NC}"
    echo -e "${YELLOW}    - Review and secure all scan results appropriately${NC}"
    echo
}

main() {
    print_banner
    check_root
    detect_system
    install_dependencies
    build_scanner
    setup_system_integration
    show_completion
}

main "$@"