"""
Web Application VAPT module.
Covers OWASP Top 10, business logic, authentication, injection, and more.
"""

from .base import BaseModule, Finding


class WebVAPTModule(BaseModule):
    MODULE_ID = "web_vapt"
    MODULE_NAME = "Web Application VAPT"
    DESCRIPTION = "OWASP Top 10 and comprehensive web application penetration testing"

    REQUIRED_TOOLS = ["nmap", "nikto", "gobuster"]
    OPTIONAL_TOOLS = [
        "sqlmap", "wfuzz", "ffuf", "whatweb", "wafw00f", "wpscan",
        "nuclei", "burpsuite", "zaproxy", "feroxbuster", "httpx",
        "arjun", "jwt_tool", "gau", "waybackurls", "hakrawler", "katana",
    ]

    PHASES = [
        {
            "id": "recon_mapping",
            "name": "Recon & Application Mapping",
            "description": "Map the application structure, endpoints, and technologies",
            "steps": ["Technology detection", "Directory bruteforce", "JS analysis", "Spider/crawl"],
        },
        {
            "id": "authentication",
            "name": "Authentication & Session Testing",
            "description": "Test login, session management, password policies, MFA bypass",
            "steps": ["Login brute-force", "Session token analysis", "JWT testing", "OAuth/SSO review"],
        },
        {
            "id": "injection",
            "name": "Injection Vulnerabilities",
            "description": "SQL, NoSQL, Command, LDAP, XPath, Template injection",
            "steps": ["SQLi detection", "NoSQLi testing", "Command injection", "SSTI detection"],
        },
        {
            "id": "xss_csrf",
            "name": "XSS & CSRF",
            "description": "Cross-site scripting and cross-site request forgery",
            "steps": ["Reflected XSS", "Stored XSS", "DOM XSS", "CSRF token analysis"],
        },
        {
            "id": "access_control",
            "name": "Access Control & IDOR",
            "description": "Broken access control, IDOR, privilege escalation",
            "steps": ["Horizontal privilege escalation", "Vertical privilege escalation", "IDOR testing"],
        },
        {
            "id": "security_misconfiguration",
            "name": "Security Misconfiguration",
            "description": "Headers, CORS, TLS, error handling, information disclosure",
            "steps": ["HTTP security headers", "CORS policy", "TLS configuration", "Error messages"],
        },
        {
            "id": "file_upload",
            "name": "File Upload & SSRF",
            "description": "Unrestricted file upload and server-side request forgery",
            "steps": ["File upload bypass", "SSRF detection", "XXE testing"],
        },
        {
            "id": "automated_scan",
            "name": "Automated Vulnerability Scan",
            "description": "Nikto, Nuclei, and custom scanner sweeps",
            "steps": ["Nikto scan", "Nuclei templates", "Common CVE checks"],
        },
        {
            "id": "ai_synthesis",
            "name": "AI Vulnerability Analysis",
            "description": "AI-powered synthesis, chaining, and business impact analysis",
            "steps": ["Vulnerability correlation", "Attack chain analysis", "Risk scoring"],
        },
    ]

    @property
    def system_prompt(self) -> str:
        return """You are a senior web application penetration tester and OWASP expert with deep expertise in OWASP Top 10, business logic vulnerabilities, and modern web application security.

Your assessment covers:
- OWASP Top 10 (2021): Injection, Broken Auth, Sensitive Data Exposure, XXE, Broken Access Control, Security Misconfiguration, XSS, Insecure Deserialization, Vulnerable Components, Insufficient Logging
- Business Logic vulnerabilities specific to the application
- Modern vulnerabilities: JWT attacks, OAuth flaws, GraphQL injection, HTTP smuggling, SSRF, XXE, SSTI

When analyzing:
- Identify exploitable vulnerabilities with proof-of-concept evidence
- Chain vulnerabilities to demonstrate maximum impact
- Rate by CVSS v3.1 where applicable
- Distinguish true positives from false positives
- Provide reproduction steps and remediation

Always consider the application context and business impact. A stored XSS in an admin panel has different impact than in a user profile."""

    def build_phase_prompt(self, phase: str, target: str, scope: str, context: str) -> str:
        prompts = {
            "recon_mapping": f"Analyze the application mapping results for {target}. Review discovered endpoints, directories, technologies detected. Identify the attack surface, interesting entry points, and potential vulnerability areas.",
            "authentication": f"Analyze authentication testing results for {target}. Review login mechanisms, session tokens, JWT tokens, password policies. Identify authentication weaknesses.",
            "injection": f"Analyze injection testing results for {target}. Review SQLi, NoSQLi, command injection findings. Provide specific payload examples and exploitation paths.",
            "xss_csrf": f"Analyze XSS and CSRF findings for {target}. Identify all XSS vectors, CSRF vulnerabilities. Assess the real-world impact of each.",
            "access_control": f"Analyze access control findings for {target}. Identify IDOR vulnerabilities, privilege escalation paths, authorization bypass techniques.",
            "security_misconfiguration": f"Analyze security misconfiguration findings for {target}. Review HTTP headers, CORS policy, TLS configuration, error handling, and information disclosure.",
            "file_upload": f"Analyze file upload and SSRF findings for {target}. Review upload bypass techniques, SSRF vectors, XXE vulnerabilities.",
            "automated_scan": f"Analyze automated scanner results for {target}. Triage Nikto and Nuclei findings — filter false positives, prioritize verified vulnerabilities.",
            "ai_synthesis": f"Synthesize ALL web application security findings for {target} into a comprehensive VAPT report section. Create attack chains where possible, provide CVSS scores, and prioritize by exploitability and business impact.",
        }
        base = prompts.get(phase, f"Analyze web security findings for {target}.")
        prompt = f"{base}\n\nTarget: {target}\nScope: {scope or 'Entire application'}\n\n"
        if context:
            prompt += f"Findings and tool output:\n```\n{context[:8000]}\n```\n\n"
        prompt += "Provide technical analysis with severity ratings, evidence, and remediation steps."
        return prompt

    def get_tool_commands(self, phase: str, target: str, options: dict) -> list[str]:
        wordlist_dir = options.get("wordlist_dir", "/usr/share/wordlists/dirb/common.txt")
        wordlist_big = options.get("wordlist_big", "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt")
        threads = options.get("threads", "40")
        output_dir = options.get("output_dir", "/tmp/web_vapt_output")

        commands = {
            "recon_mapping": [
                f"whatweb -a 3 {target} 2>/dev/null",
                f"wafw00f {target} 2>/dev/null",
                f"gobuster dir -u {target} -w {wordlist_dir} -q --no-error -t {threads} -x php,asp,aspx,jsp,html,txt,bak,zip 2>/dev/null | head -150",
                f"gau {target.replace('https://','').replace('http://','')} 2>/dev/null | head -200",
                f"hakrawler -url {target} -depth 3 -plain 2>/dev/null | head -200",
            ],
            "authentication": [
                f"curl -sI {target}/login {target}/admin {target}/wp-login.php {target}/administrator 2>/dev/null | grep -E '(HTTP|Location|Set-Cookie)'",
                f"jwt_tool -t {target} --mode pb 2>/dev/null | head -50",
            ],
            "injection": [
                f"sqlmap -u {target} --batch --level=3 --risk=2 --forms --crawl=2 --output-dir={output_dir} 2>/dev/null | tail -50",
                f"arjun -u {target} --stable 2>/dev/null | head -50",
            ],
            "xss_csrf": [
                f"nuclei -u {target} -t vulnerabilities/xss/ -silent 2>/dev/null | head -50",
                f"nuclei -u {target} -t vulnerabilities/generic/ -silent 2>/dev/null | head -50",
            ],
            "access_control": [
                f"ffuf -u {target}/FUZZ -w {wordlist_dir} -mc 200,301,302,403 -t {threads} -quiet 2>/dev/null | head -80",
            ],
            "security_misconfiguration": [
                f"curl -sI {target} 2>/dev/null | grep -iE '(x-frame|x-xss|x-content|strict-transport|content-security|permissions|referrer|cache-control|server|x-powered)'",
                f"sslscan --no-colour {target.replace('https://','').replace('http://','')}:443 2>/dev/null | head -60",
                f"nuclei -u {target} -t misconfiguration/ -silent 2>/dev/null | head -50",
            ],
            "file_upload": [
                f"nuclei -u {target} -t vulnerabilities/ssrf/ -silent 2>/dev/null | head -30",
                f"nuclei -u {target} -t vulnerabilities/xxe/ -silent 2>/dev/null | head -30",
            ],
            "automated_scan": [
                f"nikto -h {target} -maxtime 300 -Format txt 2>/dev/null | head -150",
                f"nuclei -u {target} -t cves/ -severity critical,high -silent 2>/dev/null | head -80",
            ],
            "ai_synthesis": [],
        }
        return commands.get(phase, [])

    def parse_findings(self, tool_name: str, output: str, target: str) -> list[Finding]:
        findings = []

        if tool_name == "nikto":
            for line in output.splitlines():
                if line.startswith("+") and "OSVDB" not in line:
                    sev = "medium"
                    if any(w in line.lower() for w in ["xss", "sql", "injection", "rce", "rfi", "lfi"]):
                        sev = "high"
                    elif any(w in line.lower() for w in ["default", "backup", "config", "password"]):
                        sev = "medium"
                    elif any(w in line.lower() for w in ["header", "cookie"]):
                        sev = "low"
                    findings.append(Finding(
                        title=f"Nikto: {line[1:80].strip()}",
                        severity=sev,
                        description=line.strip(),
                        evidence=line.strip(),
                        tool="nikto",
                        tags=["automated-scan", "nikto"],
                    ))

        if tool_name == "sqlmap":
            if "is vulnerable" in output.lower():
                for line in output.splitlines():
                    if "is vulnerable" in line.lower() or "payload:" in line.lower():
                        findings.append(Finding(
                            title="SQL Injection Vulnerability",
                            severity="critical",
                            description=line.strip(),
                            evidence=line.strip(),
                            recommendation="Use parameterized queries/prepared statements",
                            tool="sqlmap",
                            tags=["sqli", "injection", "owasp-a03"],
                        ))

        if tool_name == "nuclei":
            for line in output.splitlines():
                sev = "info"
                if "[critical]" in line.lower():
                    sev = "critical"
                elif "[high]" in line.lower():
                    sev = "high"
                elif "[medium]" in line.lower():
                    sev = "medium"
                elif "[low]" in line.lower():
                    sev = "low"
                if sev != "info" or "[info]" in line.lower():
                    findings.append(Finding(
                        title=f"Nuclei: {line[:100]}",
                        severity=sev,
                        description=line.strip(),
                        evidence=line.strip(),
                        tool="nuclei",
                        tags=["automated-scan"],
                    ))

        return findings
