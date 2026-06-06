"""
Attack Chain Builder
─────────────────────
After all phases complete, this module asks the AI to:
  1. Correlate ALL findings into a realistic multi-step attack narrative
  2. Map each step to MITRE ATT&CK tactics and techniques
  3. Identify the highest-impact path from initial access → goal
  4. Score the overall chain exploitability and impact
  5. Produce a structured chain for the report

The AI outputs a structured JSON chain that is then rendered both in the
terminal and embedded in the HTML report.

Chain schema:
  {
    "title": "Attack Chain Title",
    "objective": "what an attacker achieves",
    "exploitability": "Easy|Moderate|Difficult",
    "impact": "Critical|High|Medium|Low",
    "steps": [
      {
        "step": 1,
        "tactic": "Initial Access",
        "technique": "T1190 — Exploit Public-Facing Application",
        "finding": "Finding title that enables this step",
        "action": "What the attacker does",
        "outcome": "What they achieve",
        "tools": ["sqlmap", "burpsuite"]
      },
      ...
    ],
    "mitigations": ["mitigation 1", "mitigation 2", ...],
    "executive_summary": "Plain-English paragraph for non-technical readers"
  }
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Optional

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text
from rich import box

from ai_engine import AIEngine, AISession


# ── Prompt ─────────────────────────────────────────────────────────────────────

CHAIN_SYSTEM_PROMPT = """You are an elite red team lead with 15+ years of experience constructing
realistic attack chains from vulnerability findings.

Given a list of security findings from a penetration test, you will:
1. Identify which findings can be chained together into a realistic attack path
2. Order them logically from initial access through to the final goal
3. Map each step to a MITRE ATT&CK tactic and technique (with T-number)
4. Assess exploitability and impact realistically
5. Suggest specific mitigations that would break the chain

Think like a real attacker — look for:
- Foothold vulnerabilities that enable initial access
- Lateral movement opportunities
- Privilege escalation paths
- Data exfiltration routes
- The "crown jewel" each chain leads to

If multiple chains exist, describe the highest-impact one in detail and briefly note alternatives."""

CHAIN_USER_PROMPT = """Target: {target}
Assessment Type: {module_name}
Scope: {scope}

FINDINGS ({count} total):
{findings_text}

AI PHASE ANALYSES (key excerpts):
{analyses_text}

Build the most realistic and impactful attack chain from these findings.
Respond with ONLY a valid JSON object matching this schema exactly:

{{
  "title": "string",
  "objective": "string",
  "exploitability": "Easy|Moderate|Difficult",
  "impact": "Critical|High|Medium|Low",
  "steps": [
    {{
      "step": 1,
      "tactic": "MITRE tactic name",
      "technique": "Txxxx — Technique name",
      "finding": "exact finding title or empty string",
      "action": "what attacker does",
      "outcome": "what attacker achieves",
      "tools": ["tool1", "tool2"]
    }}
  ],
  "alternative_chains": ["brief description of chain 2", "brief description of chain 3"],
  "mitigations": ["mitigation 1", "mitigation 2", "mitigation 3"],
  "executive_summary": "2-3 sentences for non-technical stakeholders"
}}"""


# ── Data structures ─────────────────────────────────────────────────────────────

@dataclass
class ChainStep:
    step: int
    tactic: str
    technique: str
    finding: str
    action: str
    outcome: str
    tools: list[str] = field(default_factory=list)


@dataclass
class AttackChain:
    title: str
    objective: str
    exploitability: str
    impact: str
    steps: list[ChainStep]
    alternative_chains: list[str] = field(default_factory=list)
    mitigations: list[str] = field(default_factory=list)
    executive_summary: str = ""
    raw_json: dict = field(default_factory=dict)
    error: str = ""
    build_duration: float = 0.0


# ── Builder ─────────────────────────────────────────────────────────────────────

def build_attack_chain(
    assessment,            # AssessmentSession
    module_name: str,
    ai_engine: AIEngine,
    console: Console,
    module_system_prompt: str = "",
) -> Optional[AttackChain]:
    """
    Build an attack chain from all findings in the assessment.
    Streams the AI response, parses JSON, returns AttackChain.
    """

    if not assessment.findings:
        console.print("[yellow]No findings to build attack chain from.[/yellow]")
        return None

    console.print()
    console.print(Rule(
        "[bold red]⛓  Attack Chain Builder[/bold red]",
        style="red",
    ))
    console.print()

    # ── Build findings text ────────────────────────────────────────────────────
    sorted_findings = sorted(
        assessment.findings,
        key=lambda f: ["critical","high","medium","low","info"].index(f.severity.lower())
        if f.severity.lower() in ["critical","high","medium","low","info"] else 99
    )

    findings_text = ""
    for i, f in enumerate(sorted_findings, 1):
        findings_text += (
            f"{i}. [{f.severity.upper()}] {f.title}\n"
            f"   Description: {f.description[:200]}\n"
            f"   Evidence: {f.evidence[:100] if f.evidence else 'N/A'}\n"
            f"   Tool: {f.tool}\n\n"
        )

    # ── Build AI analyses excerpt ──────────────────────────────────────────────
    analyses_text = ""
    for entry in assessment.ai_analysis[-4:]:  # last 4 phases
        analyses_text += (
            f"[{entry.get('phase_name', entry.get('phase', ''))}]:\n"
            f"{entry.get('analysis', '')[:600]}\n\n"
        )

    # ── Build prompt ───────────────────────────────────────────────────────────
    user_prompt = CHAIN_USER_PROMPT.format(
        target=assessment.target,
        module_name=module_name,
        scope=assessment.scope or "all assets",
        count=len(assessment.findings),
        findings_text=findings_text[:5000],
        analyses_text=analyses_text[:2000],
    )

    system = (module_system_prompt + "\n\n" if module_system_prompt else "") + CHAIN_SYSTEM_PROMPT

    ai_sess = AISession(
        provider=ai_engine.provider_id,
        model=ai_engine.model,
        system_prompt=system,
    )
    ai_sess.add_user(user_prompt)

    # ── Stream AI response ─────────────────────────────────────────────────────
    console.print(Panel(
        f"[dim]Correlating [bold]{len(assessment.findings)}[/bold] findings across "
        f"[bold]{len(assessment.ai_analysis)}[/bold] phases...[/dim]",
        title="[bold red]🤖 Building Attack Chain[/bold red]",
        border_style="red",
        padding=(0, 1),
    ))

    start = time.time()
    raw_response = ""
    try:
        with Live(console=console, refresh_per_second=12) as live:
            for chunk in ai_engine.chat_stream(ai_sess):
                raw_response += chunk
                live.update(
                    Panel(
                        Text(raw_response, overflow="fold"),
                        border_style="dim red",
                        padding=(0, 1),
                    )
                )
        console.print()
    except KeyboardInterrupt:
        console.print("[yellow]Chain building interrupted.[/yellow]")

    duration = time.time() - start

    # ── Parse JSON ─────────────────────────────────────────────────────────────
    chain_data = _extract_json(raw_response)
    if not chain_data:
        console.print("[red]Could not parse attack chain JSON.[/red]")
        return AttackChain(
            title="Parse Error",
            objective="",
            exploitability="Unknown",
            impact="Unknown",
            steps=[],
            error="JSON parse failure",
            build_duration=duration,
        )

    # ── Build AttackChain object ────────────────────────────────────────────────
    steps = []
    for s in chain_data.get("steps", []):
        steps.append(ChainStep(
            step=s.get("step", len(steps) + 1),
            tactic=s.get("tactic", ""),
            technique=s.get("technique", ""),
            finding=s.get("finding", ""),
            action=s.get("action", ""),
            outcome=s.get("outcome", ""),
            tools=s.get("tools", []),
        ))

    chain = AttackChain(
        title=chain_data.get("title", "Attack Chain"),
        objective=chain_data.get("objective", ""),
        exploitability=chain_data.get("exploitability", "Unknown"),
        impact=chain_data.get("impact", "Unknown"),
        steps=steps,
        alternative_chains=chain_data.get("alternative_chains", []),
        mitigations=chain_data.get("mitigations", []),
        executive_summary=chain_data.get("executive_summary", ""),
        raw_json=chain_data,
        build_duration=duration,
    )

    # ── Render in terminal ─────────────────────────────────────────────────────
    _render_chain_terminal(chain, console)

    return chain


def _extract_json(text: str) -> Optional[dict]:
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if m:
        raw = m.group(1)
    else:
        m = re.search(r"\{.*\}", text, re.DOTALL)
        if not m:
            return None
        raw = m.group(0)
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        # Try to fix common issues
        try:
            # Remove trailing commas
            fixed = re.sub(r",\s*([}\]])", r"\1", raw)
            return json.loads(fixed)
        except Exception:
            return None


def _render_chain_terminal(chain: AttackChain, console: Console):
    """Render the attack chain as a rich visual in the terminal."""

    impact_color = {
        "Critical": "bold red", "High": "red",
        "Medium": "yellow", "Low": "blue",
    }.get(chain.impact, "white")

    expl_color = {
        "Easy": "bold red", "Moderate": "yellow", "Difficult": "green",
    }.get(chain.exploitability, "white")

    console.print(Panel(
        f"[bold]{chain.title}[/bold]\n\n"
        f"[dim]Objective:[/dim]       {chain.objective}\n"
        f"[dim]Impact:[/dim]          [{impact_color}]{chain.impact}[/{impact_color}]\n"
        f"[dim]Exploitability:[/dim]  [{expl_color}]{chain.exploitability}[/{expl_color}]\n"
        f"[dim]Steps:[/dim]           {len(chain.steps)}",
        title="[bold red]⛓  Attack Chain Summary[/bold red]",
        border_style="red",
        padding=(1, 2),
    ))

    if chain.steps:
        console.print("\n[bold]Kill Chain:[/bold]\n")
        for step in chain.steps:
            tactic_color = _tactic_color(step.tactic)
            console.print(
                f"  [bold dim]{step.step:02d}[/bold dim]  "
                f"[{tactic_color}]{step.tactic}[/{tactic_color}]  "
                f"[dim]{step.technique}[/dim]"
            )
            console.print(f"       [white]{step.action}[/white]")
            console.print(f"       → [dim]{step.outcome}[/dim]")
            if step.tools:
                console.print(f"       [cyan]Tools: {', '.join(step.tools)}[/cyan]")
            console.print()

    if chain.mitigations:
        console.print("[bold]Chain-Breaking Mitigations:[/bold]")
        for m in chain.mitigations:
            console.print(f"  [green]✓[/green] {m}")
        console.print()

    if chain.executive_summary:
        console.print(Panel(
            chain.executive_summary,
            title="[bold]Executive Summary[/bold]",
            border_style="dim",
            padding=(0, 1),
        ))

    if chain.alternative_chains:
        console.print("\n[dim]Alternative attack paths identified:[/dim]")
        for alt in chain.alternative_chains:
            console.print(f"  [dim]•[/dim] {alt}")
        console.print()


def _tactic_color(tactic: str) -> str:
    mapping = {
        "Reconnaissance": "cyan",
        "Resource Development": "cyan",
        "Initial Access": "yellow",
        "Execution": "yellow",
        "Persistence": "orange3",
        "Privilege Escalation": "red",
        "Defense Evasion": "magenta",
        "Credential Access": "red",
        "Discovery": "blue",
        "Lateral Movement": "orange3",
        "Collection": "magenta",
        "Command and Control": "red",
        "Exfiltration": "bold red",
        "Impact": "bold red",
    }
    for key, color in mapping.items():
        if key.lower() in tactic.lower():
            return color
    return "white"


# ── Serialisation helpers (used by report generator) ──────────────────────────

def chain_to_dict(chain: AttackChain) -> dict:
    return {
        "title": chain.title,
        "objective": chain.objective,
        "exploitability": chain.exploitability,
        "impact": chain.impact,
        "steps": [
            {
                "step": s.step,
                "tactic": s.tactic,
                "technique": s.technique,
                "finding": s.finding,
                "action": s.action,
                "outcome": s.outcome,
                "tools": s.tools,
            }
            for s in chain.steps
        ],
        "alternative_chains": chain.alternative_chains,
        "mitigations": chain.mitigations,
        "executive_summary": chain.executive_summary,
        "build_duration": chain.build_duration,
    }
