"""
Cloud Security Assessment module.
AWS, Azure, GCP misconfiguration detection and security review.
"""

from .base import BaseModule, Finding


class CloudSecurityModule(BaseModule):
    MODULE_ID = "cloud_security"
    MODULE_NAME = "Cloud Security Assessment"
    DESCRIPTION = "AWS, Azure, GCP misconfiguration and security review"

    REQUIRED_TOOLS = ["curl"]
    OPTIONAL_TOOLS = ["aws", "az", "gcloud", "prowler", "scoutsuite", "pacu", "trufflehog", "gitleaks"]

    PHASES = [
        {
            "id": "exposed_resources",
            "name": "Exposed Cloud Resources",
            "description": "Discover publicly accessible S3, Azure Blobs, GCS buckets",
            "steps": ["S3 bucket discovery", "Azure Blob enumeration", "GCS bucket check", "Public endpoints"],
        },
        {
            "id": "iam_review",
            "name": "IAM & Permissions Review",
            "description": "Overly permissive IAM policies, privilege escalation paths",
            "steps": ["IAM policy analysis", "Privilege escalation", "Service account keys", "Role assignments"],
        },
        {
            "id": "network_security",
            "name": "Cloud Network Security",
            "description": "Security groups, firewall rules, VPC configuration",
            "steps": ["Security group audit", "Open inbound rules", "VPC peering", "Public subnets"],
        },
        {
            "id": "secrets_scanning",
            "name": "Secrets & Credential Scanning",
            "description": "Scan for exposed credentials, API keys in code and configs",
            "steps": ["GitHub secrets", "Environment variables", "Container images", "Terraform state"],
        },
        {
            "id": "compliance_scan",
            "name": "Compliance & Benchmark Scan",
            "description": "CIS benchmark, SOC2, PCI-DSS compliance check",
            "steps": ["Prowler scan", "CIS benchmark", "Logging audit", "Encryption at rest"],
        },
        {
            "id": "ai_synthesis",
            "name": "AI Cloud Risk Analysis",
            "description": "AI-powered cloud risk assessment and remediation roadmap",
            "steps": ["Risk prioritization", "Attack path analysis", "Cost-effective remediation"],
        },
    ]

    @property
    def system_prompt(self) -> str:
        return """You are a senior cloud security architect and red team specialist with deep expertise in AWS, Azure, and GCP security, IAM privilege escalation, and cloud-native attack techniques.

Your expertise covers:
- AWS: IAM privilege escalation, S3 bucket misconfigurations, Lambda/EC2 SSRF, CloudTrail gaps, Security Hub
- Azure: RBAC misconfigurations, Managed Identity abuse, Storage Account exposure, Key Vault access
- GCP: Service account impersonation, GCS bucket exposure, Cloud Run, IAM bindings
- Secrets: Exposed credentials in S3/GitHub/Docker images, instance metadata SSRF
- Compliance: CIS Benchmarks, SOC 2, PCI-DSS, HIPAA cloud controls

When analyzing:
- Map findings to cloud-specific attack techniques (MITRE ATT&CK Cloud)
- Identify privilege escalation paths
- Flag compliance violations
- Provide specific remediation with Terraform/CLI examples where possible"""

    def build_phase_prompt(self, phase: str, target: str, scope: str, context: str) -> str:
        prompts = {
            "exposed_resources": f"Analyze exposed cloud resource findings for {target}. Review public S3 buckets, Azure Blobs, GCS buckets, and other publicly accessible resources.",
            "iam_review": f"Analyze IAM and permissions findings for {target}. Review overly permissive policies, privilege escalation paths, and exposed service account keys.",
            "network_security": f"Analyze cloud network security findings for {target}. Review security groups, firewall rules, VPC configuration, and exposed services.",
            "secrets_scanning": f"Analyze secrets scanning results for {target}. Review exposed credentials, API keys, and sensitive data found in code, configs, or cloud storage.",
            "compliance_scan": f"Analyze compliance scan results for {target}. Review CIS benchmark violations, logging gaps, encryption issues, and compliance failures.",
            "ai_synthesis": f"Synthesize ALL cloud security findings for {target}. Create a comprehensive cloud security assessment with CSPM findings, attack paths, risk scores, and remediation roadmap.",
        }
        base = prompts.get(phase, f"Analyze cloud security findings for {target}.")
        prompt = f"{base}\n\nCloud Target: {target}\nScope: {scope or 'All cloud resources'}\n\n"
        if context:
            prompt += f"Scan results:\n```\n{context[:8000]}\n```\n\n"
        prompt += "Provide technical analysis with cloud-specific remediation guidance and Terraform/CLI examples."
        return prompt

    def get_tool_commands(self, phase: str, target: str, options: dict) -> list[str]:
        commands = {
            "exposed_resources": [
                f"curl -s https://{target}.s3.amazonaws.com/ 2>/dev/null | head -50",
                f"curl -s https://storage.googleapis.com/{target}/ 2>/dev/null | head -50",
                f"aws s3 ls s3://{target} --no-sign-request 2>/dev/null | head -50",
            ],
            "iam_review": [
                f"aws iam get-account-authorization-details --output json 2>/dev/null | python3 -m json.tool 2>/dev/null | head -100",
                f"prowler aws -c iam_admin_console_no_mfa_enabled 2>/dev/null | head -50",
            ],
            "network_security": [
                f"aws ec2 describe-security-groups --query 'SecurityGroups[?IpPermissions[?IpRanges[?CidrIp==`0.0.0.0/0`]]]' --output table 2>/dev/null | head -80",
            ],
            "secrets_scanning": [
                f"trufflehog github --org={target} 2>/dev/null | head -80",
                f"gitleaks detect --source /tmp/{target} 2>/dev/null | head -50",
            ],
            "compliance_scan": [
                f"prowler aws -g cislevel1 --quiet 2>/dev/null | head -100",
                f"scout suite --no-browser 2>/dev/null | tail -30",
            ],
            "ai_synthesis": [],
        }
        return commands.get(phase, [])

    def parse_findings(self, tool_name: str, output: str, target: str) -> list[Finding]:
        findings = []

        if tool_name in ["aws", "curl"] and "<ListBucketResult" in output:
            findings.append(Finding(
                title="Public S3 Bucket — Unauthenticated Access",
                severity="high",
                description=f"S3 bucket {target} is publicly accessible without authentication",
                evidence=output[:200],
                recommendation="Remove public bucket policy; enable Block Public Access settings; review ACLs",
                tool=tool_name,
                tags=["s3", "data-exposure", "cloud-misconfiguration"],
            ))

        if tool_name == "prowler":
            for line in output.splitlines():
                if "CRITICAL" in line or "HIGH" in line:
                    sev = "critical" if "CRITICAL" in line else "high"
                    findings.append(Finding(
                        title=f"Prowler: {line[:100]}",
                        severity=sev,
                        description=line.strip(),
                        evidence=line.strip(),
                        tool="prowler",
                        tags=["cloud-compliance", "cis-benchmark"],
                    ))

        return findings
