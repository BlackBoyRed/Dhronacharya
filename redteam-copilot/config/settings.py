"""
Central configuration and constants for the Red Team AI Copilot.
"""

import os
import json
from pathlib import Path

CONFIG_DIR = Path.home() / ".dronacharya"
CONFIG_FILE = CONFIG_DIR / "config.json"
SESSIONS_DIR = CONFIG_DIR / "sessions"
REPORTS_DIR = CONFIG_DIR / "reports"

DEFAULT_CONFIG = {
    "ai_provider": "anthropic",
    "ai_model": "",
    "api_key": "",
    "api_base_url": "",
    "max_tokens": 4096,
    "temperature": 0.2,
    "stream": True,
    "timeout": 60,
    "tools_timeout": 300,
    "output_verbosity": "normal",
    "auto_save_sessions": True,
    "report_format": "html",
    # Metasploit RPC
    "msf_host": "127.0.0.1",
    "msf_port": 55553,
    "msf_password": "msfrpc",
    "msf_ssl": False,
    "msf_enabled": False,
    # CVE Intelligence
    "nvd_api_key": "",
    "vulners_api_key": "",
    "cve_auto_enrich": True,
    # Autopilot
    "autopilot_max_phases": 20,
    "autopilot_confidence_threshold": 80,
    # Nuclei template generation
    "nuclei_auto_generate": True,
    "nuclei_min_severity": "medium",
    # TUI
    "use_tui": True,
    # Exploit writer
    "exploit_auto_generate": True,
    "exploit_min_severity": "high",
}

PROVIDERS = {
    "anthropic": {
        "name": "Anthropic (Claude)",
        "base_url": "https://api.anthropic.com/v1",
        "models": [
            "claude-opus-4-7",
            "claude-sonnet-4-6",
            "claude-haiku-4-5-20251001",
            "claude-3-5-sonnet-20241022",
            "claude-3-opus-20240229",
        ],
        "default_model": "claude-sonnet-4-6",
        "auth_header": "x-api-key",
        "format": "anthropic",
    },
    "openai": {
        "name": "OpenAI (GPT)",
        "base_url": "https://api.openai.com/v1",
        "models": [
            "gpt-4o",
            "gpt-4o-mini",
            "gpt-4-turbo",
            "gpt-4",
            "o1-preview",
            "o1-mini",
        ],
        "default_model": "gpt-4o",
        "auth_header": "Authorization",
        "format": "openai",
    },
    "groq": {
        "name": "Groq (Fast Inference)",
        "base_url": "https://api.groq.com/openai/v1",
        "models": [
            "llama-3.3-70b-versatile",
            "llama-3.1-8b-instant",
            "mixtral-8x7b-32768",
            "gemma2-9b-it",
        ],
        "default_model": "llama-3.3-70b-versatile",
        "auth_header": "Authorization",
        "format": "openai",
    },
    "ollama": {
        "name": "Ollama (Local)",
        "base_url": "http://localhost:11434/v1",
        "models": [
            "llama3.2",
            "mistral",
            "codellama",
            "phi3",
            "gemma2",
        ],
        "default_model": "llama3.2",
        "auth_header": "Authorization",
        "format": "openai",
    },
    "openrouter": {
        "name": "OpenRouter",
        "base_url": "https://openrouter.ai/api/v1",
        "models": [
            "anthropic/claude-sonnet-4-6",
            "openai/gpt-4o",
            "meta-llama/llama-3.3-70b-instruct",
            "google/gemini-pro-1.5",
            "mistralai/mixtral-8x7b-instruct",
        ],
        "default_model": "anthropic/claude-sonnet-4-6",
        "auth_header": "Authorization",
        "format": "openai",
    },
    "custom": {
        "name": "Custom / Self-Hosted",
        "base_url": "",
        "models": [],
        "default_model": "",
        "auth_header": "Authorization",
        "format": "openai",
    },
}

ASSESSMENT_MODULES = {
    "asm": {
        "name": "Attack Surface Management (ASM)",
        "icon": "🌐",
        "description": "Discover and enumerate the external attack surface",
        "color": "cyan",
    },
    "web_vapt": {
        "name": "Web Application VAPT",
        "icon": "🕸️",
        "description": "Web application vulnerability assessment and penetration testing",
        "color": "green",
    },
    "mobile_vapt": {
        "name": "Mobile Application VAPT",
        "icon": "📱",
        "description": "Android and iOS application security assessment",
        "color": "yellow",
    },
    "api_vapt": {
        "name": "API Security Testing",
        "icon": "🔌",
        "description": "REST, GraphQL, and SOAP API security assessment",
        "color": "magenta",
    },
    "network_vapt": {
        "name": "Network VAPT",
        "icon": "🔗",
        "description": "Internal and external network penetration testing",
        "color": "blue",
    },
    "cloud_security": {
        "name": "Cloud Security Assessment",
        "icon": "☁️",
        "description": "AWS, Azure, GCP misconfiguration and security review",
        "color": "bright_cyan",
    },
    "social_engineering": {
        "name": "Social Engineering",
        "icon": "🎭",
        "description": "Phishing simulation and social engineering assessment",
        "color": "red",
    },
    "ad_assessment": {
        "name": "Active Directory Assessment",
        "icon": "🏢",
        "description": "Active Directory and Windows domain security review",
        "color": "bright_yellow",
    },
}

SEVERITY_COLORS = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "blue",
    "info": "cyan",
}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def load_config() -> dict:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    if CONFIG_FILE.exists():
        try:
            with open(CONFIG_FILE) as f:
                saved = json.load(f)
            cfg = {**DEFAULT_CONFIG, **saved}
            return cfg
        except Exception:
            pass
    return dict(DEFAULT_CONFIG)


def save_config(config: dict):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    with open(CONFIG_FILE, "w") as f:
        json.dump(config, f, indent=2)
