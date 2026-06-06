"""
Mobile Application VAPT module.
Android (APK) and iOS (IPA) static and dynamic analysis.
"""

from .base import BaseModule, Finding


class MobileVAPTModule(BaseModule):
    MODULE_ID = "mobile_vapt"
    MODULE_NAME = "Mobile Application VAPT"
    DESCRIPTION = "Android and iOS application security assessment"

    REQUIRED_TOOLS = ["apktool", "adb"]
    OPTIONAL_TOOLS = [
        "jadx", "apksigner", "keytool", "objection", "frida",
        "mobsf", "androbugs", "mitmproxy", "apkleaks",
    ]

    PHASES = [
        {
            "id": "static_analysis",
            "name": "Static Analysis",
            "description": "Decompile and analyze source code, manifest, and resources",
            "steps": ["APK decompilation", "Manifest analysis", "Hardcoded secrets", "Insecure configs"],
        },
        {
            "id": "component_analysis",
            "name": "Component Security",
            "description": "Exported activities, services, content providers, broadcast receivers",
            "steps": ["Exported components", "Intent analysis", "Deep link analysis", "Content provider leaks"],
        },
        {
            "id": "data_storage",
            "name": "Insecure Data Storage",
            "description": "Check for sensitive data in SharedPrefs, SQLite, logs, external storage",
            "steps": ["SharedPreferences", "SQLite databases", "Log analysis", "External storage"],
        },
        {
            "id": "network_security",
            "name": "Network Communication",
            "description": "SSL pinning, network security config, cleartext traffic",
            "steps": ["SSL pinning bypass", "Certificate validation", "Network security config", "Cleartext traffic"],
        },
        {
            "id": "dynamic_analysis",
            "name": "Dynamic Analysis",
            "description": "Runtime manipulation using Frida and Objection",
            "steps": ["Root detection bypass", "SSL pinning bypass", "Runtime hooking", "Memory analysis"],
        },
        {
            "id": "api_backend",
            "name": "Backend API Security",
            "description": "Extract and test API endpoints from the mobile app",
            "steps": ["Endpoint extraction", "API authentication", "Token analysis"],
        },
        {
            "id": "ai_synthesis",
            "name": "AI Mobile Security Analysis",
            "description": "AI synthesis mapped to OWASP Mobile Top 10",
            "steps": ["OWASP Mobile Top 10 mapping", "Risk scoring", "Remediation roadmap"],
        },
    ]

    @property
    def system_prompt(self) -> str:
        return """You are a senior mobile application security specialist with expertise in Android and iOS penetration testing, OWASP Mobile Top 10, and mobile reverse engineering.

Your expertise covers:
- OWASP Mobile Top 10 (2024): M1-Improper Credential Usage, M2-Inadequate Supply Chain Security, M3-Insecure Auth/Authorization, M4-Insufficient Input/Output Validation, M5-Insecure Communication, M6-Inadequate Privacy Controls, M7-Insufficient Binary Protections, M8-Security Misconfiguration, M9-Insecure Data Storage, M10-Insufficient Cryptography
- Android: APK reverse engineering (apktool/jadx), Intent security, Content Provider leaks, exported components, WebView vulnerabilities
- iOS: IPA analysis, plist inspection, Keychain misuse, TLS certificate pinning
- Dynamic: Frida scripting, Objection, SSL pinning bypass techniques

When analyzing, identify actual vulnerabilities with file paths, line numbers, and code snippets where available."""

    def build_phase_prompt(self, phase: str, target: str, scope: str, context: str) -> str:
        prompts = {
            "static_analysis": f"Analyze static analysis results for {target}. Review decompiled code, AndroidManifest.xml, and resources for security issues, hardcoded secrets, and insecure configurations.",
            "component_analysis": f"Analyze component security for {target}. Review exported activities, services, content providers, and broadcast receivers for vulnerabilities.",
            "data_storage": f"Analyze data storage security for {target}. Review SharedPreferences, SQLite databases, logs, and external storage for sensitive data exposure.",
            "network_security": f"Analyze network communication security for {target}. Review SSL pinning implementation, certificate validation, and cleartext traffic.",
            "dynamic_analysis": f"Analyze dynamic analysis results for {target}. Review runtime hooks, root detection bypass, and memory inspection findings.",
            "api_backend": f"Analyze backend API security for {target}. Review extracted API endpoints, authentication tokens, and API security issues.",
            "ai_synthesis": f"Synthesize ALL mobile security findings for {target}. Map to OWASP Mobile Top 10, provide risk scores, and create a prioritized remediation roadmap.",
        }
        base = prompts.get(phase, f"Analyze mobile security findings for {target}.")
        prompt = f"{base}\n\nApp/Target: {target}\nScope: {scope or 'Full application'}\n\n"
        if context:
            prompt += f"Analysis results:\n```\n{context[:8000]}\n```\n\n"
        prompt += "Provide technical findings with OWASP Mobile Top 10 mapping, severity ratings, and remediation steps."
        return prompt

    def get_tool_commands(self, phase: str, target: str, options: dict) -> list[str]:
        apk_path = options.get("apk_path", target)
        output_dir = options.get("output_dir", f"/tmp/mobile_vapt_{target.split('/')[-1]}")

        commands = {
            "static_analysis": [
                f"apktool d -f {apk_path} -o {output_dir}/decompiled 2>/dev/null | tail -5",
                f"jadx -d {output_dir}/jadx_out {apk_path} 2>/dev/null | tail -5",
                f"grep -r 'android:debuggable\\|android:allowBackup\\|android:exported' {output_dir}/decompiled/AndroidManifest.xml 2>/dev/null",
                f"grep -rn 'password\\|passwd\\|secret\\|api_key\\|apikey\\|token\\|private_key' {output_dir}/jadx_out/ 2>/dev/null | grep -v '.class' | head -50",
                f"grep -rn 'http://\\|AWS\\|google.*key\\|firebase' {output_dir}/jadx_out/ 2>/dev/null | grep -v '.class' | head -50",
            ],
            "component_analysis": [
                f"cat {output_dir}/decompiled/AndroidManifest.xml 2>/dev/null",
                f"grep -A3 'android:exported=\"true\"' {output_dir}/decompiled/AndroidManifest.xml 2>/dev/null",
            ],
            "data_storage": [
                f"find {output_dir}/decompiled -name '*.xml' -exec grep -l 'password\\|token\\|secret\\|key' {{}} \\; 2>/dev/null | head -20",
                f"grep -rn 'getSharedPreferences\\|MODE_WORLD_READABLE\\|MODE_WORLD_WRITEABLE' {output_dir}/jadx_out/ 2>/dev/null | head -30",
                f"grep -rn 'Log\\.d\\|Log\\.v\\|Log\\.e\\|println' {output_dir}/jadx_out/ 2>/dev/null | grep -i 'pass\\|token\\|key\\|secret' | head -30",
            ],
            "network_security": [
                f"grep -rn 'TrustAllCerts\\|X509TrustManager\\|SSLSocketFactory\\|HostnameVerifier\\|ALLOW_ALL_HOSTNAME_VERIFIER\\|setHostnameVerifier' {output_dir}/jadx_out/ 2>/dev/null | head -30",
                f"cat {output_dir}/decompiled/res/xml/network_security_config.xml 2>/dev/null",
                f"grep -rn 'http://' {output_dir}/jadx_out/ 2>/dev/null | grep -v 'schema\\|xmlns\\|namespace' | head -30",
            ],
            "dynamic_analysis": [
                f"adb devices 2>/dev/null",
                f"objection -g {target} explore --startup-command 'android sslpinning disable' 2>/dev/null | head -30",
                f"frida --codeshare pcipolloni/universal-android-ssl-pinning-bypass-with-frida -f {target} 2>/dev/null | head -30",
            ],
            "api_backend": [
                f"grep -rn 'https\\?://[a-zA-Z0-9./\\-]*' {output_dir}/jadx_out/ 2>/dev/null | grep -oP 'https?://[^ \"]+' | sort -u | head -80",
                f"strings {apk_path} 2>/dev/null | grep -E '^https?://' | sort -u | head -60",
            ],
            "ai_synthesis": [],
        }
        return commands.get(phase, [])

    def parse_findings(self, tool_name: str, output: str, target: str) -> list[Finding]:
        findings = []

        if "android:debuggable=\"true\"" in output:
            findings.append(Finding(
                title="Application Debuggable Flag Enabled",
                severity="high",
                description="The application has android:debuggable=true in the manifest, allowing debug access",
                evidence='android:debuggable="true"',
                recommendation="Set android:debuggable to false or remove it (defaults to false in release builds)",
                tool="apktool",
                tags=["android", "misconfiguration", "owasp-m8"],
            ))

        if "android:allowBackup=\"true\"" in output:
            findings.append(Finding(
                title="Application Backup Allowed",
                severity="medium",
                description="android:allowBackup=true enables ADB backup of application data",
                evidence='android:allowBackup="true"',
                recommendation="Set android:allowBackup=false to prevent ADB data extraction",
                tool="apktool",
                tags=["android", "data-storage", "owasp-m9"],
            ))

        if "TrustAllCerts" in output or "ALLOW_ALL_HOSTNAME_VERIFIER" in output:
            findings.append(Finding(
                title="SSL Certificate Validation Disabled",
                severity="critical",
                description="Application disables SSL certificate validation, enabling MITM attacks",
                evidence=output[:200],
                recommendation="Implement proper certificate validation and SSL pinning",
                tool="jadx",
                tags=["ssl", "mitm", "owasp-m5"],
            ))

        for line in output.splitlines():
            if any(s in line.lower() for s in ["password=", "secret=", "api_key=", "apikey"]):
                if not any(skip in line for skip in ["//", "<!--", "test", "example"]):
                    findings.append(Finding(
                        title="Hardcoded Credentials/Secrets",
                        severity="critical",
                        description="Hardcoded secret or credential found in application code",
                        evidence=line[:200],
                        recommendation="Remove hardcoded secrets; use secure storage or environment configuration",
                        tool="static",
                        tags=["hardcoded-secrets", "credentials", "owasp-m1"],
                    ))
                    break

        return findings
