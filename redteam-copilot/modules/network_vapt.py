"""
Network VAPT module.
Internal/external network penetration testing, service exploitation,
credential attacks, lateral movement.
"""

from .base import BaseModule, Finding


class NetworkVAPTModule(BaseModule):
    MODULE_ID = "network_vapt"
    MODULE_NAME = "Network VAPT"
    DESCRIPTION = "Internal and external network penetration testing"

    REQUIRED_TOOLS = ["nmap", "masscan"]
    OPTIONAL_TOOLS = [
        "crackmapexec", "netexec", "impacket", "enum4linux",
        "smbclient", "rpcclient", "ldapsearch", "nikto",
        "hydra", "medusa", "responder", "mitmproxy",
        "metasploit", "searchsploit",
    ]

    PHASES = [
        {
            "id": "host_discovery",
            "name": "Host Discovery",
            "description": "Discover live hosts and network topology",
            "steps": ["ICMP sweep", "ARP scan", "TCP/UDP ping"],
        },
        {
            "id": "port_scan",
            "name": "Port & Service Scan",
            "description": "Full port scanning and service version detection",
            "steps": ["TCP full scan", "UDP scan", "Version detection", "Script scanning"],
        },
        {
            "id": "vulnerability_scan",
            "name": "Vulnerability Scanning",
            "description": "Known CVEs and misconfigurations across discovered services",
            "steps": ["NSE scripts", "Searchsploit matching", "Known CVE check"],
        },
        {
            "id": "service_exploitation",
            "name": "Service-Specific Testing",
            "description": "Test SMB, RDP, SSH, FTP, SNMP, and other services",
            "steps": ["SMB enumeration", "RDP security", "SSH config review", "SNMP community strings"],
        },
        {
            "id": "credential_attacks",
            "name": "Credential Attacks",
            "description": "Default credentials, password spraying, brute-force",
            "steps": ["Default creds", "Password spray", "Common passwords"],
        },
        {
            "id": "ai_synthesis",
            "name": "AI Network Risk Analysis",
            "description": "AI-powered network risk assessment and attack path mapping",
            "steps": ["Attack path analysis", "Lateral movement paths", "Critical findings"],
        },
    ]

    @property
    def system_prompt(self) -> str:
        return """You are a senior network penetration tester with expertise in internal network assessments, Active Directory attacks, and service exploitation.

Your expertise covers:
- Network scanning and host discovery (Nmap, Masscan)
- Service enumeration: SMB (EternalBlue, Pass-the-Hash), RDP, SSH, FTP, SNMP, LDAP
- Credential attacks: password spraying, default credentials, hash cracking
- Lateral movement: PtH, PtT, Kerberoasting, AS-REP Roasting
- Known CVEs and Metasploit modules for discovered service versions
- Network segmentation review and firewall evasion

When analyzing results:
- Map discovered services to known CVEs
- Identify credential weaknesses and default passwords
- Suggest exploitation paths with specific tools and commands
- Prioritize by ease of exploitation and impact"""

    def build_phase_prompt(self, phase: str, target: str, scope: str, context: str) -> str:
        prompts = {
            "host_discovery": f"Analyze host discovery results for {target}. Identify all live hosts, map the network topology, note any interesting hosts.",
            "port_scan": f"Analyze port and service scan results for {target}. Identify all services, flag dangerous services, outdated software versions, and unusual open ports.",
            "vulnerability_scan": f"Analyze vulnerability scan results for {target}. Match services to known CVEs, identify exploitable vulnerabilities, suggest specific Metasploit modules.",
            "service_exploitation": f"Analyze service-specific findings for {target}. Review SMB, RDP, SSH, FTP, SNMP results. Identify exploitable misconfigurations and vulnerabilities.",
            "credential_attacks": f"Analyze credential attack results for {target}. Review successful logins, default credentials found, and password policy weaknesses.",
            "ai_synthesis": f"Synthesize ALL network penetration testing findings for {target}. Map attack paths, identify critical exposures, provide network security risk assessment.",
        }
        base = prompts.get(phase, f"Analyze network security findings for {target}.")
        prompt = f"{base}\n\nTarget: {target}\nScope: {scope or 'All discovered hosts'}\n\n"
        if context:
            prompt += f"Scan results:\n```\n{context[:8000]}\n```\n\n"
        prompt += "Provide technical analysis with CVE references, exploitation steps, and remediation."
        return prompt

    def get_tool_commands(self, phase: str, target: str, options: dict) -> list[str]:
        output_dir = options.get("output_dir", "/tmp/network_vapt")

        commands = {
            "host_discovery": [
                f"nmap -sn {target} -oN {output_dir}/hosts.txt 2>/dev/null | head -100",
                f"masscan {target} -p80,443,22,445,3389 --rate=1000 2>/dev/null | head -100",
            ],
            "port_scan": [
                f"nmap -sV -sC -T4 -p- --min-rate=1000 {target} -oN {output_dir}/fullscan.txt 2>/dev/null | head -200",
                f"nmap -sU --top-ports 100 -T4 {target} -oN {output_dir}/udp_scan.txt 2>/dev/null | head -80",
            ],
            "vulnerability_scan": [
                f"nmap -sV --script vuln {target} -oN {output_dir}/vuln_scan.txt 2>/dev/null | head -200",
                f"searchsploit --nmap {output_dir}/fullscan.txt 2>/dev/null | head -100",
            ],
            "service_exploitation": [
                f"nmap --script smb-security-mode,smb-vuln-ms17-010,smb-enum-shares -p445 {target} 2>/dev/null | head -80",
                f"enum4linux -a {target} 2>/dev/null | head -150",
                f"smbclient -L //{target} -N 2>/dev/null | head -40",
                f"nmap --script snmp-brute,snmp-info -p161 -sU {target} 2>/dev/null | head -40",
            ],
            "credential_attacks": [
                f"netexec smb {target} -u guest -p '' 2>/dev/null | head -20",
                f"netexec ssh {target} -u admin -p admin 2>/dev/null | head -20",
                f"hydra -l admin -P /usr/share/wordlists/rockyou.txt {target} ftp -t4 2>/dev/null | head -30",
            ],
            "ai_synthesis": [],
        }
        return commands.get(phase, [])

    def parse_findings(self, tool_name: str, output: str, target: str) -> list[Finding]:
        findings = []

        if tool_name == "nmap":
            if "ms17-010" in output.lower() or "eternalblue" in output.lower():
                findings.append(Finding(
                    title="MS17-010 EternalBlue Vulnerability",
                    severity="critical",
                    description="SMB MS17-010 (EternalBlue) vulnerability detected — allows remote code execution",
                    evidence=output[:300],
                    recommendation="Patch MS17-010 immediately: KB4012212 (Windows 7/2008R2), KB4012215 (Windows 8.1)",
                    cve="CVE-2017-0144",
                    cvss_score=9.8,
                    tool="nmap",
                    tags=["smb", "rce", "critical-cve", "eternalblue"],
                ))

            for line in output.splitlines():
                if "open" in line and "telnet" in line:
                    findings.append(Finding(
                        title="Telnet Service Exposed",
                        severity="high",
                        description="Telnet transmits credentials and data in cleartext",
                        evidence=line.strip(),
                        recommendation="Disable Telnet; use SSH instead",
                        tool="nmap",
                        tags=["cleartext-protocol", "telnet"],
                    ))

                if "open" in line and "ftp" in line and "vsftpd 2.3.4" in line:
                    findings.append(Finding(
                        title="vsftpd 2.3.4 Backdoor (CVE-2011-2523)",
                        severity="critical",
                        description="vsftpd 2.3.4 contains a backdoor triggered by :) in the username",
                        evidence=line.strip(),
                        cve="CVE-2011-2523",
                        cvss_score=10.0,
                        tool="nmap",
                        tags=["ftp", "backdoor", "rce"],
                    ))

        if tool_name in ["netexec", "crackmapexec"]:
            if "[+]" in output or "Pwn3d" in output:
                findings.append(Finding(
                    title="Successful Authentication",
                    severity="critical",
                    description=f"Valid credentials accepted by service on {target}",
                    evidence=output[:300],
                    recommendation="Enforce strong password policy, disable default credentials",
                    tool=tool_name,
                    tags=["credentials", "authentication", "default-creds"],
                ))

        return findings
