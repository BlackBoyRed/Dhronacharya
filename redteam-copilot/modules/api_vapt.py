"""
API Security Testing module.
REST, GraphQL, SOAP, gRPC — authentication, injection, business logic, BOLA/BFLA.
"""

from .base import BaseModule, Finding


class APIVAPTModule(BaseModule):
    MODULE_ID = "api_vapt"
    MODULE_NAME = "API Security Testing"
    DESCRIPTION = "REST, GraphQL, SOAP, and gRPC API penetration testing"

    REQUIRED_TOOLS = ["curl", "httpx"]
    OPTIONAL_TOOLS = [
        "arjun", "jwt_tool", "nuclei", "sqlmap", "ffuf", "wfuzz",
        "gobuster", "katana", "gau",
    ]

    PHASES = [
        {
            "id": "api_discovery",
            "name": "API Discovery & Mapping",
            "description": "Discover API endpoints, versions, and documentation",
            "steps": ["Swagger/OpenAPI discovery", "Endpoint enumeration", "API versioning", "JS file analysis"],
        },
        {
            "id": "auth_testing",
            "name": "Authentication & Authorization",
            "description": "JWT attacks, API key testing, OAuth flaws, BOLA/BFLA",
            "steps": ["JWT manipulation", "API key brute-force", "OAuth token testing", "BOLA testing"],
        },
        {
            "id": "injection_testing",
            "name": "Injection & Input Validation",
            "description": "SQL, NoSQL, command injection in API parameters",
            "steps": ["SQLi in parameters", "NoSQLi", "GraphQL injection", "Mass assignment"],
        },
        {
            "id": "rate_limiting",
            "name": "Rate Limiting & Business Logic",
            "description": "Test rate limiting, account enumeration, business logic flaws",
            "steps": ["Rate limit bypass", "Account enumeration", "Parameter pollution"],
        },
        {
            "id": "data_exposure",
            "name": "Excessive Data Exposure",
            "description": "Check for data over-fetching, sensitive field exposure, PII leakage",
            "steps": ["Response analysis", "PII detection", "Error message analysis"],
        },
        {
            "id": "graphql_testing",
            "name": "GraphQL Security",
            "description": "GraphQL introspection, query depth, injection, batching attacks",
            "steps": ["Introspection enabled", "Field suggestions", "Batch query attacks", "Query depth limits"],
        },
        {
            "id": "ai_synthesis",
            "name": "AI API Security Analysis",
            "description": "AI-powered API risk analysis and attack chain building",
            "steps": ["OWASP API Top 10 mapping", "Attack chains", "Business impact"],
        },
    ]

    @property
    def system_prompt(self) -> str:
        return """You are a senior API security specialist with deep expertise in OWASP API Security Top 10, JWT attacks, OAuth security, GraphQL security, and REST/SOAP vulnerabilities.

You are conducting an authorized API penetration test. Your analysis covers:
- OWASP API Security Top 10 (2023): BOLA, Broken Auth, Broken Object Property Level Auth, Unrestricted Resource Consumption, BFLA, Unrestricted Access to Sensitive Business Flows, SSRF, Security Misconfiguration, Improper Inventory Management, Unsafe API Consumption
- JWT: Algorithm confusion (alg:none, RS256→HS256), weak secrets, claim manipulation
- OAuth: CSRF, redirect_uri bypass, token leakage, implicit flow issues
- GraphQL: Introspection, query depth, batching attacks, field-level injection
- REST: Mass assignment, parameter pollution, HTTP verb tampering

Provide actionable exploitation steps, rate impact by CVSS, and suggest precise remediation."""

    def build_phase_prompt(self, phase: str, target: str, scope: str, context: str) -> str:
        prompts = {
            "api_discovery": f"Analyze API discovery results for {target}. Review found endpoints, API documentation, versioning. Map the complete API attack surface.",
            "auth_testing": f"Analyze API authentication and authorization testing for {target}. Review JWT tokens, API keys, OAuth flows, BOLA/BFLA tests.",
            "injection_testing": f"Analyze injection testing results for {target}'s API. Review SQLi, NoSQLi, GraphQL injection, mass assignment findings.",
            "rate_limiting": f"Analyze rate limiting and business logic findings for {target}. Review rate limit bypass techniques, account enumeration, and business flow abuse.",
            "data_exposure": f"Analyze excessive data exposure findings for {target}. Review API responses for sensitive data, PII leakage, and over-fetching.",
            "graphql_testing": f"Analyze GraphQL security testing for {target}. Review introspection state, query depth limits, batching attacks, and injection points.",
            "ai_synthesis": f"Synthesize ALL API security findings for {target}. Map to OWASP API Top 10, build attack chains, provide CVSS scores and business impact analysis.",
        }
        base = prompts.get(phase, f"Analyze API security findings for {target}.")
        prompt = f"{base}\n\nTarget: {target}\nScope: {scope or 'All API endpoints'}\n\n"
        if context:
            prompt += f"Test results:\n```\n{context[:8000]}\n```\n\n"
        prompt += "Provide technical analysis with severity ratings, exploitation steps, and remediation."
        return prompt

    def get_tool_commands(self, phase: str, target: str, options: dict) -> list[str]:
        commands = {
            "api_discovery": [
                f"curl -sk {target}/api/v1/ {target}/api/ {target}/swagger.json {target}/openapi.json {target}/api-docs {target}/.well-known/openapi 2>/dev/null | head -100",
                f"ffuf -u {target}/FUZZ -w /usr/share/wordlists/seclists/Discovery/Web-Content/api/objects.txt -mc 200,201,204 -quiet 2>/dev/null | head -80",
                f"arjun -u {target}/api/ --stable -q 2>/dev/null | head -50",
                f"gau {target.replace('https://','').replace('http://','')} 2>/dev/null | grep -i 'api\\|graphql\\|v1\\|v2\\|json\\|rest' | head -100",
            ],
            "auth_testing": [
                f"curl -sk {target}/api/v1/users 2>/dev/null | python3 -m json.tool 2>/dev/null | head -50",
                f"jwt_tool -t {target} 2>/dev/null | head -60",
                f"nuclei -u {target} -t vulnerabilities/generic/jwt/ -silent 2>/dev/null | head -30",
            ],
            "injection_testing": [
                f"sqlmap -u {target}/api/v1/users?id=1 --batch --level=3 --risk=2 --technique=B 2>/dev/null | tail -30",
                f"nuclei -u {target} -t vulnerabilities/ -severity high,critical -silent 2>/dev/null | head -50",
            ],
            "rate_limiting": [
                f"for i in {{1..20}}; do curl -sk -o /dev/null -w '%{{http_code}} ' {target}/api/v1/login -d '{{\"user\":\"test\",\"pass\":\"test\"}}' -H 'Content-Type: application/json'; done 2>/dev/null",
            ],
            "data_exposure": [
                f"curl -sk {target}/api/v1/users {target}/api/v1/admin {target}/api/v1/profile 2>/dev/null | python3 -m json.tool 2>/dev/null | head -80",
                f"nuclei -u {target} -t exposures/ -silent 2>/dev/null | head -40",
            ],
            "graphql_testing": [
                f"curl -sk -X POST {target}/graphql -H 'Content-Type: application/json' -d '{{\"query\":\"{{__schema{{types{{name}}}}}}\"}}' 2>/dev/null | python3 -m json.tool 2>/dev/null | head -60",
                f"nuclei -u {target} -t vulnerabilities/graphql/ -silent 2>/dev/null | head -30",
            ],
            "ai_synthesis": [],
        }
        return commands.get(phase, [])

    def parse_findings(self, tool_name: str, output: str, target: str) -> list[Finding]:
        findings = []

        if tool_name == "jwt_tool":
            if "vulnerable" in output.lower() or "none" in output.lower():
                findings.append(Finding(
                    title="JWT Vulnerability Detected",
                    severity="high",
                    description="JWT token vulnerability identified",
                    evidence=output[:300],
                    recommendation="Validate JWT algorithm, use strong secrets, verify signatures",
                    tool="jwt_tool",
                    tags=["jwt", "authentication", "owasp-api-a02"],
                ))

        if tool_name == "curl" and "__schema" in output:
            if '"types"' in output and len(output) > 100:
                findings.append(Finding(
                    title="GraphQL Introspection Enabled",
                    severity="medium",
                    description="GraphQL introspection is enabled, exposing the full schema to attackers",
                    evidence=output[:200],
                    recommendation="Disable introspection in production environments",
                    tool="curl",
                    tags=["graphql", "information-disclosure", "owasp-api-a09"],
                ))

        return findings
