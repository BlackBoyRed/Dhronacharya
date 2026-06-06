"""
Nuclei Template Auto-Generator
────────────────────────────────
After a finding is confirmed, the AI writes a custom Nuclei YAML template
for it. This lets you mass-scan the rest of the infrastructure for the
same vulnerability with a single nuclei run.

Generated templates are saved to:
    ~/.redteam_copilot/nuclei_templates/<category>/<finding_slug>.yaml

Usage:
    gen = NucleiGenerator(ai_engine, console)
    path = gen.generate_for_finding(finding, target)
    gen.run_generated_templates(target)
    gen.generate_for_all_findings(assessment.findings, target)
"""

from __future__ import annotations

import re
import time
import shutil
import subprocess
from pathlib import Path
from typing import Optional

from config.settings import CONFIG_DIR
from modules.base import Finding

TEMPLATES_DIR = CONFIG_DIR / "nuclei_templates"

NUCLEI_TEMPLATE_SYSTEM = """You are a Nuclei security scanner template expert. You write precise, valid Nuclei YAML templates that detect specific vulnerabilities.

Template rules:
- Use valid Nuclei v3 YAML syntax
- ID must be lowercase-kebab-case, max 50 chars
- Include appropriate matchers (status, word, regex, dsl)
- Set correct severity (critical/high/medium/low/info)
- Add relevant tags
- Use {{BaseURL}} for the target URL
- For multi-step vulnerabilities, use a single request with the key indicator
- Prefer passive detection over active exploitation in templates
- Include the CVE reference if known"""

NUCLEI_TEMPLATE_PROMPT = """Generate a Nuclei v3 YAML detection template for this security finding.

Finding: {title}
Severity: {severity}
Description: {description}
Evidence: {evidence}
CVE: {cve}
Target URL: {target}

Write a complete, working Nuclei YAML template that reliably detects this vulnerability.
Output ONLY the YAML content, starting with "id:" — no markdown fences, no explanation."""


class NucleiGenerator:

    def __init__(self, ai_engine, console=None):
        self.ai = ai_engine
        self.console = console
        TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)

    # ── Generate for a single finding ─────────────────────────────────────────

    def generate_for_finding(
        self, finding: Finding, target: str
    ) -> Optional[Path]:
        """Ask AI to write a Nuclei template and save it. Returns path or None."""
        from ai_engine import AISession

        prompt = NUCLEI_TEMPLATE_PROMPT.format(
            title=finding.title,
            severity=finding.severity,
            description=finding.description[:400],
            evidence=finding.evidence[:200] if finding.evidence else "N/A",
            cve=finding.cve or "N/A",
            target=target,
        )

        sess = AISession(
            provider=self.ai.provider_id,
            model=self.ai.model,
            system_prompt=NUCLEI_TEMPLATE_SYSTEM,
        )
        sess.add_user(prompt)

        try:
            response = self.ai.chat(sess)
        except Exception as e:
            if self.console:
                self.console.print(f"  [red]NucleiGen error: {e}[/red]")
            return None

        yaml_content = self._extract_yaml(response)
        if not yaml_content:
            return None

        # Validate basic structure
        if "id:" not in yaml_content or "requests:" not in yaml_content and "http:" not in yaml_content:
            return None

        # Extract template ID for filename
        id_match = re.search(r"^id:\s*(.+)$", yaml_content, re.MULTILINE)
        template_id = id_match.group(1).strip() if id_match else self._slug(finding.title)

        # Categorise by severity
        cat_dir = TEMPLATES_DIR / finding.severity.lower()
        cat_dir.mkdir(parents=True, exist_ok=True)
        path = cat_dir / f"{template_id}.yaml"
        path.write_text(yaml_content, encoding="utf-8")

        if self.console:
            self.console.print(
                f"  [green]✓ Nuclei template:[/green] [dim]{path.name}[/dim]"
            )
        return path

    def generate_for_all_findings(
        self, findings: list[Finding], target: str, min_severity: str = "medium"
    ) -> list[Path]:
        """
        Generate templates for all findings at or above min_severity.
        Returns list of created template paths.
        """
        sev_order = ["critical", "high", "medium", "low", "info"]
        min_idx = sev_order.index(min_severity.lower()) if min_severity.lower() in sev_order else 2

        paths = []
        eligible = [
            f for f in findings
            if sev_order.index(f.severity.lower()) <= min_idx
            if f.severity.lower() in sev_order
        ]

        if self.console and eligible:
            self.console.print(
                f"\n[cyan]Generating Nuclei templates for {len(eligible)} finding(s)...[/cyan]"
            )

        for finding in eligible:
            path = self.generate_for_finding(finding, target)
            if path:
                paths.append(path)

        return paths

    # ── Run generated templates ────────────────────────────────────────────────

    def run_generated_templates(
        self, target: str, severity_filter: str = "critical,high,medium"
    ) -> str:
        """Run all generated templates against the target. Returns output."""
        if not shutil.which("nuclei"):
            return "nuclei not installed"

        if not list(TEMPLATES_DIR.rglob("*.yaml")):
            return "No generated templates found"

        cmd = [
            "nuclei",
            "-u", target,
            "-t", str(TEMPLATES_DIR),
            "-severity", severity_filter,
            "-silent",
            "-timeout", "10",
            "-rate-limit", "20",
        ]

        if self.console:
            self.console.print(
                f"  [cyan]▶ nuclei -u {target} -t {TEMPLATES_DIR} -severity {severity_filter}[/cyan]"
            )

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=300
            )
            output = result.stdout or result.stderr or "(no output)"
            if self.console:
                for line in output.splitlines()[:30]:
                    self.console.print(f"  [dim]{line}[/dim]")
            return output
        except subprocess.TimeoutExpired:
            return "nuclei timed out"
        except Exception as e:
            return str(e)

    def list_templates(self) -> list[dict]:
        templates = []
        for p in TEMPLATES_DIR.rglob("*.yaml"):
            try:
                content = p.read_text(encoding="utf-8")
                id_m   = re.search(r"^id:\s*(.+)$", content, re.MULTILINE)
                sev_m  = re.search(r"severity:\s*(\w+)", content)
                templates.append({
                    "id":       id_m.group(1).strip() if id_m else p.stem,
                    "severity": sev_m.group(1) if sev_m else "unknown",
                    "path":     str(p),
                    "category": p.parent.name,
                })
            except Exception:
                continue
        return templates

    def delete_all_templates(self):
        for p in TEMPLATES_DIR.rglob("*.yaml"):
            p.unlink()

    # ── Helpers ─────────────────────────────────────────────────────────────────

    @staticmethod
    def _extract_yaml(text: str) -> str:
        """Pull YAML from AI response — strip markdown fences if present."""
        # Remove ```yaml ... ``` fences
        m = re.search(r"```(?:yaml)?\s*(.*?)```", text, re.DOTALL)
        if m:
            return m.group(1).strip()
        # If it starts with 'id:' already clean
        if text.strip().startswith("id:"):
            return text.strip()
        # Try to find the start of YAML in a mixed response
        idx = text.find("id:")
        if idx >= 0:
            return text[idx:].strip()
        return ""

    @staticmethod
    def _slug(text: str) -> str:
        return re.sub(r"[^a-z0-9-]", "-", text.lower())[:50].strip("-")
