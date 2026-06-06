#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# Red Team AI Copilot — Kali Linux Installer
# Run: chmod +x install.sh && sudo ./install.sh
# ─────────────────────────────────────────────────────────────────────────────

set -e

RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'; NC='\033[0m'

info()    { echo -e "${CYAN}[*]${NC} $1"; }
success() { echo -e "${GREEN}[+]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
error()   { echo -e "${RED}[-]${NC} $1"; exit 1; }

echo -e "${RED}"
echo " ██████╗ ████████╗ ██████╗ ██████╗ ██████╗ ███████╗ █████╗ ███╗   ███╗"
echo " ██╔══██╗╚══██╔══╝██╔════╝██╔═══██╗██╔══██╗██╔════╝██╔══██╗████╗ ████║"
echo " ██████╔╝   ██║   ██║     ██║   ██║██████╔╝█████╗  ███████║██╔████╔██║"
echo " ██╔══██╗   ██║   ██║     ██║   ██║██╔═══╝ ██╔══╝  ██╔══██║██║╚██╔╝██║"
echo " ██║  ██║   ██║   ╚██████╗╚██████╔╝██║     ███████╗██║  ██║██║ ╚═╝ ██║"
echo " ╚═╝  ╚═╝   ╚═╝    ╚═════╝ ╚═════╝ ╚═╝     ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝"
echo -e "${NC}"
echo -e "${CYAN}       AI-Powered Red Team Assessment Platform v3 — Kali Linux${NC}"
echo "────────────────────────────────────────────────────────────────────────"
echo ""

# ── Check OS ──────────────────────────────────────────────────────────────────
if ! grep -qi "kali" /etc/os-release 2>/dev/null; then
    warn "Not running on Kali Linux. Some tools may not be available."
    warn "This tool is optimized for Kali Linux but will run on any Debian/Ubuntu."
fi

# ── Check Python ──────────────────────────────────────────────────────────────
if ! command -v python3 &>/dev/null; then
    error "Python 3 is required. Install: sudo apt-get install -y python3"
fi

PYTHON_VER=$(python3 --version | awk '{print $2}')
info "Python: $PYTHON_VER"

# ── Install Python dependencies ───────────────────────────────────────────────
info "Installing Python dependencies..."
if command -v pip3 &>/dev/null; then
    pip3 install -r "$(dirname "$0")/requirements.txt" --quiet
else
    python3 -m pip install -r "$(dirname "$0")/requirements.txt" --quiet
fi
success "Python dependencies installed."

# ── Install core Kali tools ───────────────────────────────────────────────────
info "Installing core security tools via apt..."
CORE_TOOLS=(
    nmap nikto gobuster sqlmap wfuzz ffuf whatweb wafw00f sslscan
    apktool adb masscan enum4linux crackmapexec bloodhound theharvester
    recon-ng dnsrecon dnsenum feroxbuster hydra medusa
    wordlists seclists
)

apt-get update -qq 2>/dev/null

for tool in "${CORE_TOOLS[@]}"; do
    if ! dpkg -l "$tool" &>/dev/null 2>&1; then
        info "  Installing $tool..."
        apt-get install -y -qq "$tool" 2>/dev/null && success "  $tool installed." || warn "  $tool not available in apt."
    else
        success "  $tool already installed."
    fi
done

# ── Install Go tools ──────────────────────────────────────────────────────────
if command -v go &>/dev/null; then
    info "Installing Go-based tools..."

    GO_TOOLS=(
        "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
        "github.com/projectdiscovery/httpx/cmd/httpx@latest"
        "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
        "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
        "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
        "github.com/projectdiscovery/katana/cmd/katana@latest"
        "github.com/lc/gau/v2/cmd/gau@latest"
        "github.com/tomnomnom/waybackurls@latest"
        "github.com/hakluke/hakrawler@latest"
        "github.com/sensepost/gowitness@latest"
        "github.com/ropnop/kerbrute@latest"
    )

    for pkg in "${GO_TOOLS[@]}"; do
        tool_name=$(basename "$pkg" | cut -d'@' -f1)
        if ! command -v "$tool_name" &>/dev/null; then
            info "  Installing $tool_name..."
            go install -v "$pkg" 2>/dev/null && success "  $tool_name installed." || warn "  Failed to install $tool_name."
        else
            success "  $tool_name already installed."
        fi
    done
else
    warn "Go not installed. Skipping Go-based tools (subfinder, nuclei, httpx, etc.)"
    warn "Install Go: sudo apt-get install -y golang"
fi

# ── Install pip3 tools ────────────────────────────────────────────────────────
info "Installing Python security tools..."

PIP_TOOLS=(
    "wafw00f" "arjun" "jwt_tool" "impacket" "ldapdomaindump"
    "prowler" "trufflehog" "droopescan" "objection" "frida-tools"
    "netexec" "msgpack" "pyyaml" "textual"
)

for tool in "${PIP_TOOLS[@]}"; do
    pip3 install "$tool" --quiet 2>/dev/null && success "  $tool installed." || warn "  $tool install failed."
done

# ── Update nuclei templates ───────────────────────────────────────────────────
if command -v nuclei &>/dev/null; then
    info "Updating Nuclei templates..."
    nuclei -update-templates -silent 2>/dev/null && success "Nuclei templates updated." || warn "Could not update Nuclei templates."
fi

# ── Create launcher script ────────────────────────────────────────────────────
INSTALL_DIR="$(realpath "$(dirname "$0")")"
LAUNCHER="/usr/local/bin/dronacharya"

cat > "$LAUNCHER" << LAUNCHER_EOF
#!/usr/bin/env bash
cd "$INSTALL_DIR"
python3 "$INSTALL_DIR/copilot.py" "\$@"
LAUNCHER_EOF

chmod +x "$LAUNCHER"
success "Launcher installed: $LAUNCHER"

# ── Done ──────────────────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}────────────────────────────────────────────────────────────────────────${NC}"
echo -e "${GREEN}  Installation complete!${NC}"
echo ""
echo -e "  Start REPL:           ${CYAN}dronacharya${NC}"
echo -e "  Configure AI:         ${CYAN}dronacharya --configure${NC}"
echo -e "  Headless run:         ${CYAN}dronacharya --module asm --target example.com${NC}"
echo -e "  Autopilot:            ${CYAN}dronacharya --module web_vapt --target https://x.com --autopilot${NC}"
echo -e "  Resume session:       ${CYAN}dronacharya --resume <session_id>${NC}"
echo -e "  With Metasploit:      ${CYAN}dronacharya --module network_vapt --target 192.168.1.0/24 --msf${NC}"
echo -e ""
echo -e "  Inside the REPL:"
echo -e "    ${CYAN}/scope add 10.0.0.0/24 example.com${NC}"
echo -e "    ${CYAN}/run web_vapt${NC}"
echo -e "    ${CYAN}/findings${NC}"
echo -e "    ${CYAN}/report all${NC}"
echo ""
echo -e "${YELLOW}  ⚠  For authorized security testing only.${NC}"
echo -e "${GREEN}────────────────────────────────────────────────────────────────────────${NC}"
