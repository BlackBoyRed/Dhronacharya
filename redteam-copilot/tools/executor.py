"""
Tool execution engine — runs Kali Linux security tools as subprocesses,
streams output, enforces timeouts, and captures structured results.
"""

import subprocess
import shutil
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from rich.console import Console

console = Console()


@dataclass
class ToolResult:
    command: str
    tool: str
    stdout: str = ""
    stderr: str = ""
    returncode: int = -1
    duration: float = 0.0
    timed_out: bool = False
    error: str = ""


TOOL_INSTALL_HINTS = {
    "nmap": "sudo apt-get install -y nmap",
    "nikto": "sudo apt-get install -y nikto",
    "sqlmap": "sudo apt-get install -y sqlmap",
    "subfinder": "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "amass": "sudo apt-get install -y amass",
    "httpx": "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "nuclei": "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    "gobuster": "sudo apt-get install -y gobuster",
    "ffuf": "sudo apt-get install -y ffuf",
    "wfuzz": "sudo apt-get install -y wfuzz",
    "whatweb": "sudo apt-get install -y whatweb",
    "wafw00f": "pip3 install wafw00f",
    "sslscan": "sudo apt-get install -y sslscan",
    "testssl": "sudo apt-get install -y testssl.sh",
    "wpscan": "sudo apt-get install -y wpscan",
    "droopescan": "pip3 install droopescan",
    "masscan": "sudo apt-get install -y masscan",
    "feroxbuster": "sudo apt-get install -y feroxbuster",
    "eyewitness": "sudo apt-get install -y eyewitness",
    "theHarvester": "sudo apt-get install -y theharvester",
    "recon-ng": "sudo apt-get install -y recon-ng",
    "maltego": "sudo apt-get install -y maltego",
    "apktool": "sudo apt-get install -y apktool",
    "jadx": "sudo apt-get install -y jadx",
    "mobsf": "docker pull opensecurity/mobile-security-framework-mobsf",
    "adb": "sudo apt-get install -y adb",
    "objection": "pip3 install objection",
    "frida": "pip3 install frida-tools",
    "burpsuite": "sudo apt-get install -y burpsuite",
    "zaproxy": "sudo apt-get install -y zaproxy",
    "arjun": "pip3 install arjun",
    "jwt_tool": "pip3 install jwt_tool",
    "crackmapexec": "sudo apt-get install -y crackmapexec",
    "impacket": "pip3 install impacket",
    "bloodhound": "sudo apt-get install -y bloodhound",
    "netexec": "pip3 install netexec",
    "enum4linux": "sudo apt-get install -y enum4linux",
    "ldapdomaindump": "pip3 install ldapdomaindump",
    "prowler": "pip3 install prowler",
    "scoutsuite": "pip3 install scoutsuite",
    "pacu": "pip3 install pacu",
    "trufflehog": "pip3 install trufflehog",
    "gitleaks": "sudo apt-get install -y gitleaks",
    "gowitness": "go install github.com/sensepost/gowitness@latest",
    "naabu": "go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
    "dnsx": "go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
    "katana": "go install github.com/projectdiscovery/katana/cmd/katana@latest",
    "gau": "go install github.com/lc/gau/v2/cmd/gau@latest",
    "waybackurls": "go install github.com/tomnomnom/waybackurls@latest",
    "hakrawler": "go install github.com/hakluke/hakrawler@latest",
    "subzy": "go install github.com/LukaSikic/subzy@latest",
    "subjack": "go install github.com/haccer/subjack@latest",
    "dnsenum": "sudo apt-get install -y dnsenum",
    "dnsrecon": "sudo apt-get install -y dnsrecon",
    "fierce": "sudo apt-get install -y fierce",
    "shodan": "pip3 install shodan",
    "censys": "pip3 install censys",
}


def check_tool(tool: str) -> bool:
    return shutil.which(tool) is not None


def get_missing_tools(tools: list[str]) -> list[str]:
    return [t for t in tools if not check_tool(t)]


def run_tool(
    command: str,
    timeout: int = 300,
    live_output_callback: Optional[Callable[[str], None]] = None,
    env: Optional[dict] = None,
) -> ToolResult:
    """Execute a shell command, stream output, return structured result."""
    tool_name = command.split()[0] if command.strip() else "unknown"
    result = ToolResult(command=command, tool=tool_name)
    start_time = time.time()

    try:
        proc = subprocess.Popen(
            command,
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )

        stdout_lines = []
        stderr_lines = []
        timed_out = False

        def read_stderr():
            for line in proc.stderr:
                stderr_lines.append(line)

        stderr_thread = threading.Thread(target=read_stderr, daemon=True)
        stderr_thread.start()

        deadline = start_time + timeout
        for line in proc.stdout:
            stdout_lines.append(line)
            if live_output_callback:
                live_output_callback(line.rstrip())
            if time.time() > deadline:
                proc.kill()
                timed_out = True
                break

        proc.wait(timeout=5)
        stderr_thread.join(timeout=2)

        result.stdout = "".join(stdout_lines)
        result.stderr = "".join(stderr_lines)
        result.returncode = proc.returncode
        result.timed_out = timed_out

    except FileNotFoundError:
        result.error = f"Tool '{tool_name}' not found. Install: {TOOL_INSTALL_HINTS.get(tool_name, 'Check your PATH')}"
    except Exception as e:
        result.error = str(e)

    result.duration = time.time() - start_time
    return result


def run_tools_sequence(
    commands: list[str],
    timeout_each: int = 300,
    live_callback: Optional[Callable[[str, str], None]] = None,
) -> list[ToolResult]:
    """Run a list of commands sequentially, return all results."""
    results = []
    for cmd in commands:
        tool = cmd.split()[0]
        if live_callback:
            def cb(line, t=tool):
                live_callback(t, line)
        else:
            cb = None
        results.append(run_tool(cmd, timeout=timeout_each, live_output_callback=cb))
    return results
