# 🔴 Red Team AI Copilot

**AI-powered red team assessment platform for Kali Linux**

---

## Features

- **8 Assessment Modules** — ASM, Web VAPT, API VAPT, Mobile VAPT, Network VAPT, Cloud Security, Active Directory, Social Engineering
- **Model-Agnostic AI** — Works with Anthropic Claude, OpenAI GPT, Groq, Ollama (local), OpenRouter, or any OpenAI-compatible API
- **Live Tool Execution** — Runs 50+ Kali tools and streams output in real-time
- **AI-Guided Analysis** — Expert AI personas analyze each phase and extract structured findings
- **Professional Reports** — Dark-themed HTML report + JSON export
- **Interactive TUI** — Rich terminal interface with menus, progress, and live AI streaming

---

## Quick Start (Kali Linux)

```bash
# 1. Clone / extract to Kali
cd /opt && git clone <repo> redteam-copilot
cd redteam-copilot

# 2. Install dependencies and tools
sudo chmod +x install.sh && sudo ./install.sh

# 3. Launch the copilot
rtcopilot

# Or run directly
python3 copilot.py
```

---

## CLI Usage

```bash
# Interactive menu
rtcopilot

# Configure AI provider
rtcopilot --configure

# Direct assessment
rtcopilot --module asm          --target example.com
rtcopilot --module web_vapt     --target https://app.example.com --all-phases
rtcopilot --module api_vapt     --target https://api.example.com
rtcopilot --module network_vapt --target 192.168.1.0/24
rtcopilot --module mobile_vapt  --target /path/to/app.apk
rtcopilot --module cloud_security --target mybucket
rtcopilot --module ad_assessment --target dc.corp.local
rtcopilot --module social_engineering --target example.com

# List all modules
rtcopilot --list-modules
```

---

## Supported AI Providers

| Provider | Models |
|----------|--------|
| **Anthropic** | Claude Opus 4.7, Sonnet 4.6, Haiku 4.5 |
| **OpenAI** | GPT-4o, GPT-4-turbo, o1-preview |
| **Groq** | Llama 3.3-70B, Mixtral 8x7B |
| **Ollama** | llama3.2, mistral, codellama (local, free) |
| **OpenRouter** | All models via unified API |
| **Custom** | Any OpenAI-compatible endpoint |

---

## Assessment Modules

| Module | Description | Key Tools |
|--------|-------------|-----------|
| `asm` | Attack Surface Management | subfinder, nmap, nuclei, httpx |
| `web_vapt` | Web Application VAPT | nikto, sqlmap, gobuster, ffuf |
| `api_vapt` | API Security Testing | arjun, jwt_tool, nuclei |
| `mobile_vapt` | Mobile (Android/iOS) VAPT | apktool, jadx, frida, objection |
| `network_vapt` | Network Penetration Testing | nmap, masscan, netexec, impacket |
| `cloud_security` | Cloud Security (AWS/Azure/GCP) | prowler, scoutsuite, aws cli |
| `ad_assessment` | Active Directory Assessment | bloodhound, impacket, kerbrute |
| `social_engineering` | SE & Phishing Assessment | theHarvester, recon-ng |

---

## Reports

Reports are saved to `~/.redteam_copilot/reports/`

- **HTML** — Professional dark-themed report with findings, severity breakdown, AI analysis, and tool outputs
- **JSON** — Structured export for integration with other tools

---

## ⚠ Legal Disclaimer

This tool is designed for **authorized security testing only**.  
Always obtain **written permission** before testing any system.  
Unauthorized use is illegal and unethical.
