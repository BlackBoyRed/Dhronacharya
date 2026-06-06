"""
Attack Surface Management (ASM) module.
Discovers subdomains, open ports, web technologies, exposed services,
and certificates — then AI synthesizes the full attack surface picture.
"""

from .base import BaseModule, Finding


class ASMModule(BaseModule):
    MODULE_ID = "asm"
    MODULE_NAME = "Attack Surface Management"
    DESCRIPTION = "External attack surface discovery and enumeration"

    REQUIRED_TOOLS = ["nmap", "subfinder", "httpx"]
    OPTIONAL_TOOLS = [
        "amass", "dnsx", "naabu", "nuclei", "whatweb", "wafw00f",
        "theHarvester", "gowitness", "sslscan", "gau", "waybackurls",
        "subzy", "subjack", "eyewitness", "katana", "dnsenum",
    ]

    PHASES = [
        {
            "id": "passive_recon",
            "name": "Passive Reconnaissance",
            "description": "OSINT and passive data gathering without touching the target",
            "steps": ["DNS history", "Certificate transparency", "OSINT sources", "Email harvesting"],
        },
        {
            "id": "subdomain_enum",
            "name": "Subdomain Enumeration",
            "description": "Active and passive subdomain discovery",
            "steps": ["Subfinder", "Amass", "DNS brute-force", "Permutation scanning"],
        },
        {
            "id": "port_service_discovery",
            "name": "Port & Service Discovery",
            "description": "Discover open ports and running services across all assets",
            "steps": ["Nmap scan", "Naabu fast scan", "Service fingerprinting"],
        },
        {
            "id": "web_fingerprinting",
            "name": "Web Technology Fingerprinting",
            "description": "Identify web technologies, frameworks, CDNs, WAFs",
            "steps": ["WhatWeb", "WAFW00F", "HTTP probing", "SSL/TLS analysis"],
        },
        {
            "id": "exposure_analysis",
            "name": "Exposure & Risk Analysis",
            "description": "Identify exposed admin panels, login pages, sensitive paths",
            "steps": ["Directory discovery", "Subdomain takeover check", "Screenshot capture"],
        },
        {
            "id": "ai_synthesis",
            "name": "AI Attack Surface Synthesis",
            "description": "AI-powered analysis and prioritized attack surface report",
            "steps": ["Correlate findings", "Identify attack vectors", "Risk prioritization"],
        },
    ]

    @property
    def system_prompt(self) -> str:
        return """You are an elite red team operator and attack surface management specialist with 15+ years of experience.
You are conducting an authorized external attack surface assessment.

Your responsibilities:
- Analyze tool output and extract meaningful security-relevant findings
- Identify exposed services, misconfigurations, and potential attack vectors
- Correlate data points across multiple tools to build a complete picture
- Prioritize findings by exploitability and business impact
- Suggest specific next steps for each phase

When analyzing output:
- Look for: admin panels, login pages, outdated software, exposed APIs, cloud storage buckets, development environments, forgotten assets
- Flag: certificate issues, subdomain takeover candidates, overly permissive CORS, exposed credentials in headers
- Format your analysis with clear sections: Summary, Key Findings, Risk Areas, Recommended Next Steps

Always be thorough, technical, and actionable. Output should be suitable for a professional pentest report."""

    def build_phase_prompt(self, phase: str, target: str, scope: str, context: str) -> str:
        phase_descriptions = {
            "passive_recon": f"Perform passive reconnaissance on {target}. Analyze DNS records, certificate transparency logs, and OSINT data gathered. Identify any interesting subdomains, email addresses, technologies, or leaked information.",
            "subdomain_enum": f"Analyze subdomain enumeration results for {target}. Identify unique/interesting subdomains, categorize by service type, flag any that look like staging/dev/admin environments.",
            "port_service_discovery": f"Analyze port and service scan results for {target}. Identify all running services, flag unusual ports, outdated versions, and services that shouldn't be internet-facing.",
            "web_fingerprinting": f"Analyze web technology fingerprinting results for {target}. Identify the tech stack, detect WAFs, check for known vulnerable versions, map the application architecture.",
            "exposure_analysis": f"Analyze the exposure analysis for {target}. Review discovered paths, admin panels, login pages, API endpoints. Check for subdomain takeover vulnerabilities.",
            "ai_synthesis": f"Synthesize ALL gathered information about {target} into a comprehensive attack surface assessment. Create a prioritized list of attack vectors, identify the most critical exposures, and provide a risk-scored summary.",
        }

        base = phase_descriptions.get(phase, f"Analyze the security assessment data for {target}.")
        prompt = f"{base}\n\nTarget: {target}\nScope: {scope or 'All discovered assets'}\n\n"
        if context:
            prompt += f"Tool output and gathered data:\n```\n{context[:8000]}\n```\n\n"
        prompt += "Provide a detailed technical analysis with findings, severity ratings (Critical/High/Medium/Low/Info), and specific recommendations."
        return prompt

    def get_tool_commands(self, phase: str, target: str, options: dict) -> list[str]:
        output_dir = options.get("output_dir", "/tmp/asm_output")
        wordlist = options.get("wordlist", "/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt")
        threads = options.get("threads", "50")

        commands = {
            "passive_recon": [
                f"theHarvester -d {target} -b all -l 500 2>/dev/null | head -200",
                f"curl -s 'https://crt.sh/?q=%25.{target}&output=json' 2>/dev/null | python3 -c \"import sys,json; data=json.load(sys.stdin); [print(d['name_value']) for d in data]\" 2>/dev/null | sort -u | head -100",
                f"dnsenum --enum {target} 2>/dev/null | head -100",
            ],
            "subdomain_enum": [
                f"subfinder -d {target} -silent -t {threads} 2>/dev/null",
                f"amass enum -passive -d {target} -timeout 5 2>/dev/null | head -200",
                f"dnsx -d {target} -w {wordlist} -silent 2>/dev/null | head -300",
            ],
            "port_service_discovery": [
                f"nmap -sV -sC -T4 --top-ports 1000 -oN {output_dir}/nmap_{target}.txt {target} 2>/dev/null",
                f"naabu -host {target} -top-ports 1000 -silent 2>/dev/null",
            ],
            "web_fingerprinting": [
                f"whatweb -a 3 http://{target} https://{target} 2>/dev/null",
                f"wafw00f https://{target} http://{target} 2>/dev/null",
                f"sslscan --no-colour {target}:443 2>/dev/null | head -80",
                f"httpx -u https://{target} -title -tech-detect -status-code -content-length -silent 2>/dev/null",
            ],
            "exposure_analysis": [
                f"gobuster dir -u https://{target} -w /usr/share/wordlists/dirb/common.txt -q --no-error -t 40 2>/dev/null | head -100",
                f"subzy run --targets /tmp/subs_{target}.txt 2>/dev/null | head -50",
                f"nuclei -u https://{target} -t exposures/ -silent 2>/dev/null | head -50",
            ],
            "ai_synthesis": [],
        }
        return commands.get(phase, [])

    def parse_findings(self, tool_name: str, output: str, target: str) -> list[Finding]:
        findings = []
        lines = output.lower()

        if tool_name == "nmap":
            for line in output.splitlines():
                if "/tcp" in line and "open" in line:
                    parts = line.split()
                    if len(parts) >= 3:
                        port_proto = parts[0]
                        service = parts[2] if len(parts) > 2 else "unknown"
                        severity = "medium"
                        if any(s in line for s in ["telnet", "ftp", "rsh", "rlogin"]):
                            severity = "high"
                        elif any(s in line for s in ["ssh", "rdp", "vnc", "smb"]):
                            severity = "medium"
                        findings.append(Finding(
                            title=f"Open Port: {port_proto} ({service})",
                            severity=severity,
                            description=f"Open port discovered on {target}: {line.strip()}",
                            evidence=line.strip(),
                            tool="nmap",
                            tags=["port-scan", "service-discovery"],
                        ))

        if tool_name == "subzy":
            if "vulnerable" in lines:
                for line in output.splitlines():
                    if "vulnerable" in line.lower():
                        findings.append(Finding(
                            title="Subdomain Takeover Vulnerability",
                            severity="high",
                            description=f"Potential subdomain takeover: {line.strip()}",
                            evidence=line.strip(),
                            recommendation="Claim the resource or remove the DNS record",
                            tool="subzy",
                            tags=["subdomain-takeover"],
                        ))

        if tool_name == "nuclei":
            for line in output.splitlines():
                if "[" in line and "]" in line:
                    sev = "info"
                    if "[critical]" in line.lower():
                        sev = "critical"
                    elif "[high]" in line.lower():
                        sev = "high"
                    elif "[medium]" in line.lower():
                        sev = "medium"
                    elif "[low]" in line.lower():
                        sev = "low"
                    findings.append(Finding(
                        title=f"Nuclei: {line[:120]}",
                        severity=sev,
                        description=line.strip(),
                        evidence=line.strip(),
                        tool="nuclei",
                        tags=["automated-scan"],
                    ))

        return findings
