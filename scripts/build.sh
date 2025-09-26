#!/bin/bash

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
NC='\033[0m'

print_banner() {
    echo -e "${PURPLE}"
    echo "██╗   ██╗██╗   ██╗██╗     ███╗   ██╗███████╗ ██████╗ █████╗ ███╗   ██╗"
    echo "██║   ██║██║   ██║██║     ████╗  ██║██╔════╝██╔════╝██╔══██╗████╗  ████║"
    echo "██║   ██║██║   ██║██║     ██╔██╗ ██║███████╗██║     ███████║██╔██╗ ████║"
    echo "╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║╚════██║██║     ██╔══██║██║╚██╗╚██║"
    echo " ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║███████║╚██████╗██║  ██║██║ ╚██╗██║"
    echo "  ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝"
    echo -e "${NC}"
    echo -e "${CYAN}                    Advanced Cloud Vulnerability Scanner${NC}"
    echo -e "${YELLOW}                    Build Script v2.1.337${NC}"
    echo
}

check_root() {
    if [[ $EUID -eq 0 ]]; then
        echo -e "${GREEN}[✓] Running as root - all scan types available${NC}"
        return 0
    else
        echo -e "${YELLOW}[!] Not running as root - some scan types will be limited${NC}"
        return 1
    fi
}

check_dependencies() {
    echo -e "${BLUE}[*] Checking dependencies...${NC}"

    local deps=("gcc" "make" "pkg-config")
    local missing=0

    for dep in "${deps[@]}"; do
        if command -v "$dep" &> /dev/null; then
            echo -e "${GREEN}[✓] $dep found${NC}"
        else
            echo -e "${RED}[✗] $dep not found${NC}"
            ((missing++))
        fi
    done

    if pkg-config --exists libssl; then
        echo -e "${GREEN}[✓] OpenSSL development headers found${NC}"
    else
        echo -e "${RED}[✗] OpenSSL development headers not found${NC}"
        echo -e "${YELLOW}    Install with: sudo apt-get install libssl-dev${NC}"
        ((missing++))
    fi

    if pkg-config --exists libcurl; then
        echo -e "${GREEN}[✓] libcurl development headers found${NC}"
    else
        echo -e "${RED}[✗] libcurl development headers not found${NC}"
        echo -e "${YELLOW}    Install with: sudo apt-get install libcurl4-openssl-dev${NC}"
        ((missing++))
    fi

    if [[ $missing -gt 0 ]]; then
        echo -e "${RED}[✗] $missing dependencies missing${NC}"
        return 1
    else
        echo -e "${GREEN}[✓] All dependencies satisfied${NC}"
        return 0
    fi
}

build_scanner() {
    echo -e "${BLUE}[*] Building vulnerability scanner...${NC}"

    if [[ "$1" == "debug" ]]; then
        echo -e "${YELLOW}[*] Building debug version${NC}"
        make debug
    elif [[ "$1" == "release" ]]; then
        echo -e "${YELLOW}[*] Building optimized release version${NC}"
        make release
    else
        echo -e "${YELLOW}[*] Building standard version${NC}"
        make
    fi

    if [[ $? -eq 0 ]]; then
        echo -e "${GREEN}[✓] Build successful${NC}"
        return 0
    else
        echo -e "${RED}[✗] Build failed${NC}"
        return 1
    fi
}

install_scanner() {
    echo -e "${BLUE}[*] Installing scanner...${NC}"

    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}[✗] Root privileges required for installation${NC}"
        echo -e "${YELLOW}    Run: sudo ./build.sh install${NC}"
        return 1
    fi

    make install

    if [[ $? -eq 0 ]]; then
        echo -e "${GREEN}[✓] Installation successful${NC}"
        echo -e "${CYAN}    Scanner installed to: /usr/local/bin/vulnscan${NC}"
        echo -e "${CYAN}    Data files installed to: /usr/local/share/vulnscan/${NC}"
        return 0
    else
        echo -e "${RED}[✗] Installation failed${NC}"
        return 1
    fi
}

uninstall_scanner() {
    echo -e "${BLUE}[*] Uninstalling scanner...${NC}"

    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}[✗] Root privileges required for uninstallation${NC}"
        echo -e "${YELLOW}    Run: sudo ./build.sh uninstall${NC}"
        return 1
    fi

    make uninstall

    if [[ $? -eq 0 ]]; then
        echo -e "${GREEN}[✓] Uninstallation successful${NC}"
        return 0
    else
        echo -e "${RED}[✗] Uninstallation failed${NC}"
        return 1
    fi
}

run_tests() {
    echo -e "${BLUE}[*] Running tests...${NC}"

    if [[ ! -f "bin/vulnscan" ]]; then
        echo -e "${RED}[✗] Binary not found. Build first.${NC}"
        return 1
    fi

    echo -e "${YELLOW}[*] Testing localhost scan...${NC}"
    ./bin/vulnscan -t 127.0.0.1 -p 80 -v

    echo -e "${YELLOW}[*] Testing port range scan...${NC}"
    ./bin/vulnscan -t 127.0.0.1 -p 22,80,443 -T 10 -v

    echo -e "${GREEN}[✓] Tests completed${NC}"
}

clean_build() {
    echo -e "${BLUE}[*] Cleaning build artifacts...${NC}"
    make clean
    echo -e "${GREEN}[✓] Clean completed${NC}"
}

show_usage() {
    echo -e "${CYAN}Usage: $0 [command]${NC}"
    echo
    echo "Commands:"
    echo "  build     - Build the scanner (default)"
    echo "  debug     - Build debug version"
    echo "  release   - Build optimized release version"
    echo "  install   - Install scanner system-wide (requires root)"
    echo "  uninstall - Remove scanner from system (requires root)"
    echo "  test      - Run basic tests"
    echo "  clean     - Clean build artifacts"
    echo "  deps      - Check dependencies only"
    echo "  help      - Show this help"
    echo
    echo "Examples:"
    echo "  $0                    # Build scanner"
    echo "  $0 release           # Build optimized version"
    echo "  sudo $0 install      # Install system-wide"
    echo "  $0 test              # Run tests"
}

main() {
    print_banner
    check_root

    case "${1:-build}" in
        "build")
            if check_dependencies; then
                build_scanner
            fi
            ;;
        "debug")
            if check_dependencies; then
                build_scanner debug
            fi
            ;;
        "release")
            if check_dependencies; then
                build_scanner release
            fi
            ;;
        "install")
            if check_dependencies && build_scanner; then
                install_scanner
            fi
            ;;
        "uninstall")
            uninstall_scanner
            ;;
        "test")
            run_tests
            ;;
        "clean")
            clean_build
            ;;
        "deps")
            check_dependencies
            ;;
        "help")
            show_usage
            ;;
        *)
            echo -e "${RED}[✗] Unknown command: $1${NC}"
            show_usage
            exit 1
            ;;
    esac
}

main "$@"