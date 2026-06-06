"""
Social Engineering Assessment module.
Phishing simulation, pretexting, vishing, and awareness assessment.
"""

from .base import BaseModule, Finding


class SocialEngineeringModule(BaseModule):
    MODULE_ID = "social_engineering"
    MODULE_NAME = "Social Engineering Assessment"
    DESCRIPTION = "Phishing simulation and social engineering assessment planning"

    REQUIRED_TOOLS = ["curl"]
    OPTIONAL_TOOLS = ["theHarvester", "recon-ng", "shodan", "censys"]

    PHASES = [
        {
            "id": "target_profiling",
            "name": "Target Profiling & OSINT",
            "description": "Gather employee information, org structure, and social presence",
            "steps": ["Email harvesting", "LinkedIn enumeration", "Employee names/roles", "Org structure"],
        },
        {
            "id": "phishing_simulation",
            "name": "Phishing Campaign Planning",
            "description": "Design phishing scenarios, pretext, and payload strategy",
            "steps": ["Pretext design", "Spear-phishing targeting", "Payload selection", "Landing page design"],
        },
        {
            "id": "vishing_smishing",
            "name": "Vishing & Smishing Planning",
            "description": "Phone-based and SMS-based social engineering scenarios",
            "steps": ["Vishing scripts", "Caller ID spoofing", "SMS phishing", "Pretexts"],
        },
        {
            "id": "physical_security",
            "name": "Physical Security Review",
            "description": "Tailgating, badge cloning, dumpster diving assessment",
            "steps": ["Tailgating vectors", "Badge/access control", "OSINT physical assets"],
        },
        {
            "id": "ai_synthesis",
            "name": "AI SE Campaign Analysis",
            "description": "AI-powered social engineering risk and campaign analysis",
            "steps": ["Campaign effectiveness", "Human vulnerability analysis", "Training recommendations"],
        },
    ]

    @property
    def system_prompt(self) -> str:
        return """You are a senior social engineering consultant and red team specialist with expertise in human-focused attack simulation, awareness training, and behavioral security.

IMPORTANT: All social engineering assessments are authorized penetration tests designed to improve security awareness.

Your expertise covers:
- Phishing: spear-phishing, whaling, clone phishing, pretexting
- Vishing: CEO fraud, IT helpdesk impersonation, vendor calls
- OSINT for targeting: LinkedIn, company websites, breach data, social media
- Physical: tailgating, badge cloning, clean desk policy review
- Metrics: click rates, credential submission rates, reporting rates

When planning campaigns:
- Design realistic scenarios based on gathered OSINT
- Identify high-value targets (executives, finance, HR, IT)
- Plan metrics and measurement
- Always include awareness training recommendations"""

    def build_phase_prompt(self, phase: str, target: str, scope: str, context: str) -> str:
        prompts = {
            "target_profiling": f"Analyze OSINT and profiling results for {target} organization. Review employee data, email formats, org structure, and social media presence. Identify high-value targets.",
            "phishing_simulation": f"Based on the OSINT gathered for {target}, design a realistic phishing campaign. Create pretexts, subject lines, sender personas, and payload approach.",
            "vishing_smishing": f"Design vishing and smishing scenarios for {target}. Create realistic phone scripts and SMS phishing scenarios based on the organization profile.",
            "physical_security": f"Analyze physical security vectors for {target}. Review tailgating opportunities, badge systems, and physical OSINT gathered.",
            "ai_synthesis": f"Synthesize the social engineering assessment for {target}. Analyze human vulnerabilities, campaign effectiveness, and provide security awareness recommendations.",
        }
        base = prompts.get(phase, f"Analyze social engineering findings for {target}.")
        prompt = f"{base}\n\nTarget Organization: {target}\nScope: {scope or 'Authorized employees'}\n\n"
        if context:
            prompt += f"Gathered intelligence:\n```\n{context[:8000]}\n```\n\n"
        prompt += "Provide realistic campaign scenarios and targeted awareness training recommendations."
        return prompt

    def get_tool_commands(self, phase: str, target: str, options: dict) -> list[str]:
        commands = {
            "target_profiling": [
                f"theHarvester -d {target} -b google,linkedin,bing -l 300 2>/dev/null | head -150",
                f"curl -s 'https://api.hunter.io/v2/domain-search?domain={target}&limit=100' 2>/dev/null | python3 -m json.tool 2>/dev/null | head -80",
                f"curl -s 'https://crt.sh/?q=%25@{target}&output=json' 2>/dev/null | python3 -c \"import sys,json; data=json.load(sys.stdin); [print(d.get('name_value','')) for d in data]\" 2>/dev/null | grep '@' | sort -u | head -50",
            ],
            "phishing_simulation": [],
            "vishing_smishing": [],
            "physical_security": [],
            "ai_synthesis": [],
        }
        return commands.get(phase, [])

    def parse_findings(self, tool_name: str, output: str, target: str) -> list[Finding]:
        findings = []
        email_count = output.count("@" + target)

        if email_count > 0:
            findings.append(Finding(
                title=f"Email Addresses Discovered: {email_count}",
                severity="medium",
                description=f"{email_count} employee email addresses found via OSINT — enables targeted phishing",
                evidence=f"{email_count} emails for @{target}",
                recommendation="Implement email address harvesting controls; train employees on phishing awareness",
                tool=tool_name,
                tags=["osint", "email-harvesting", "phishing-risk"],
            ))

        return findings
