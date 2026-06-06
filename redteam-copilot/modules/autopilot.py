"""
Autonomous Assessment Mode (Autopilot)
────────────────────────────────────────
The AI drives the ENTIRE assessment end-to-end:
  1. Starts with a recon phase regardless of module
  2. After each phase, decides what to do next based on findings
  3. Can add phases not in the default list, skip irrelevant ones, loop back
  4. Stops when it declares the assessment "complete" or a hard cap is reached
  5. Human only acts at: authorization gate, report approval

The AI communicates via a structured JSON decision after each phase:

  {
    "action": "next_phase" | "repeat_phase" | "add_phase" | "complete",
    "phase_id": "...",          // next or repeated phase ID
    "custom_phase": {...},      // if action=="add_phase", full phase definition
    "reason": "...",            // why this decision
    "priority_findings": [...], // brief titles of key findings so far
    "confidence": 0-100         // how confident the AI is in completeness
  }

Max phases: MAX_AUTOPILOT_PHASES (default 20)
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Optional, Callable

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.text import Text
from rich.rule import Rule

from ai_engine import AIEngine, AISession
from modules.base import AssessmentSession, BaseModule


MAX_AUTOPILOT_PHASES = 20
CONFIDENCE_THRESHOLD = 80   # AI stops itself when confidence >= this


AUTOPILOT_SYSTEM = """You are an autonomous red team AI agent driving a complete security assessment.
After each phase you analyse all gathered data and decide what to do next.

You MUST respond with ONLY a valid JSON object in one of these forms:

Continue to a standard phase:
```json
{
  "action": "next_phase",
  "phase_id": "<existing phase id>",
  "reason": "<one sentence>",
  "priority_findings": ["<finding 1>", "<finding 2>"],
  "confidence": <0-100>
}
```

Repeat a phase with different focus:
```json
{
  "action": "repeat_phase",
  "phase_id": "<phase id to repeat>",
  "reason": "<one sentence — what to focus on this time>",
  "priority_findings": ["<finding 1>"],
  "confidence": <0-100>
}
```

Add a custom investigation phase (not in the standard list):
```json
{
  "action": "add_phase",
  "custom_phase": {
    "id": "<unique_id>",
    "name": "<Phase Name>",
    "description": "<what this phase does>",
    "commands": ["<shell cmd 1>", "<shell cmd 2>"]
  },
  "reason": "<one sentence>",
  "priority_findings": ["<finding 1>"],
  "confidence": <0-100>
}
```

Declare assessment complete:
```json
{
  "action": "complete",
  "reason": "<one sentence — why coverage is sufficient>",
  "priority_findings": ["<finding 1>", "<finding 2>", "<finding 3>"],
  "confidence": <0-100>
}
```

Decision rules:
- Start with reconnaissance / discovery phases
- Follow critical or high findings immediately
- Do not repeat a phase more than twice
- Declare complete when confidence >= 80 or all high-value attack surfaces are covered
- Never suggest phases that require human interaction (social engineering, physical)
- Skip phases that are clearly irrelevant (e.g. mobile VAPT if target is a web API)"""


@dataclass
class AutopilotDecision:
    action: str                          # next_phase / repeat_phase / add_phase / complete
    phase_id: str = ""
    custom_phase: Optional[dict] = None
    reason: str = ""
    priority_findings: list[str] = field(default_factory=list)
    confidence: int = 0


@dataclass
class AutopilotResult:
    phases_run: list[str]
    decisions: list[AutopilotDecision]
    total_duration: float
    stop_reason: str
    final_confidence: int


class Autopilot:
    """Drives an assessment autonomously using AI decision-making."""

    def __init__(
        self,
        ai_engine: AIEngine,
        module: BaseModule,
        assessment: AssessmentSession,
        console: Console,
        phase_runner: Callable,          # async-compatible phase runner
        tui_event_cb: Optional[Callable] = None,
    ):
        self.ai         = ai_engine
        self.module     = module
        self.assessment = assessment
        self.console    = console
        self._run_phase = phase_runner
        self._tui_cb    = tui_event_cb

        self._ai_sess = AISession(
            provider=ai_engine.provider_id,
            model=ai_engine.model,
            system_prompt=(
                module.system_prompt + "\n\n" + AUTOPILOT_SYSTEM
            ),
        )
        self._phases_run: list[str] = []
        self._phase_counts: dict[str, int] = {}
        self._decisions: list[AutopilotDecision] = []

    # ── Entry point ────────────────────────────────────────────────────────────

    def run(self, options: dict) -> AutopilotResult:
        start = time.time()
        target = self.assessment.target
        scope  = self.assessment.scope

        self.console.print()
        self.console.print(Rule(
            "[bold red]🤖 AUTOPILOT MODE — AUTONOMOUS ASSESSMENT[/bold red]",
            style="red",
        ))
        self.console.print(Panel(
            f"[bold]Target:[/bold] [cyan]{target}[/cyan]\n"
            f"[bold]Module:[/bold] [cyan]{self.module.MODULE_NAME}[/cyan]\n"
            f"[dim]Max phases: {MAX_AUTOPILOT_PHASES}  │  "
            f"Stop at confidence ≥ {CONFIDENCE_THRESHOLD}[/dim]",
            border_style="red",
            padding=(0, 1),
        ))

        # Seed the AI with the initial context
        available_phases = "\n".join(
            f"  {p['id']}: {p['name']} — {p['description']}"
            for p in self.module.PHASES
        )
        self._ai_sess.add_user(
            f"Starting autonomous assessment.\n\n"
            f"Target: {target}\nScope: {scope or 'all assets'}\n\n"
            f"Available phases:\n{available_phases}\n\n"
            f"Decide which phase to run first. "
            f"Respond with only the JSON decision block."
        )

        stop_reason = "max phases reached"
        final_confidence = 0

        for iteration in range(MAX_AUTOPILOT_PHASES):
            self.console.print(
                f"\n[bold magenta]  Autopilot {iteration+1}/{MAX_AUTOPILOT_PHASES}[/bold magenta]"
            )

            # Ask AI what to do
            decision = self._get_decision()
            if decision is None:
                stop_reason = "decision parse failure"
                break

            self._decisions.append(decision)
            final_confidence = decision.confidence

            self.console.print(
                f"  [cyan]Action:[/cyan] [bold]{decision.action}[/bold]  "
                f"[dim]{decision.reason}[/dim]  "
                f"[dim](confidence {decision.confidence}%)[/dim]"
            )

            if self._tui_cb:
                self._tui_cb("autopilot_decision", {
                    "iteration": iteration + 1,
                    "action": decision.action,
                    "reason": decision.reason,
                    "confidence": decision.confidence,
                })

            # ── Complete ─────────────────────────────────────────────────────
            if decision.action == "complete" or decision.confidence >= CONFIDENCE_THRESHOLD:
                stop_reason = decision.reason
                break

            # ── Resolve phase to run ─────────────────────────────────────────
            phase_info = None

            if decision.action == "add_phase" and decision.custom_phase:
                phase_info = decision.custom_phase
            elif decision.action in ("next_phase", "repeat_phase"):
                phase_id = decision.phase_id
                phase_info = next(
                    (p for p in self.module.PHASES if p["id"] == phase_id), None
                )
                # Auto-build a basic phase if unknown ID
                if not phase_info:
                    phase_info = {
                        "id": phase_id,
                        "name": phase_id.replace("_", " ").title(),
                        "description": decision.reason,
                        "commands": [],
                    }

            if not phase_info:
                self.console.print(f"  [yellow]No phase found for decision — skipping.[/yellow]")
                break

            # Enforce repeat limit
            pid = phase_info.get("id", "custom")
            self._phase_counts[pid] = self._phase_counts.get(pid, 0) + 1
            if self._phase_counts[pid] > 2:
                self.console.print(f"  [yellow]Phase '{pid}' already run twice — skipping.[/yellow]")
                self._feed_skip_to_ai(pid)
                continue

            # ── Run the phase ────────────────────────────────────────────────
            self._phases_run.append(pid)

            # Inject custom commands if add_phase
            if decision.action == "add_phase" and decision.custom_phase:
                cmds = decision.custom_phase.get("commands", [])
                analysis = self._run_custom_commands(cmds, phase_info["name"], options)
            else:
                analysis = self._run_phase(
                    module=self.module,
                    phase_id=phase_info["id"],
                    phase_name=phase_info["name"],
                    target=target,
                    scope=scope,
                    options=options,
                    ai_engine=self.ai,
                    assessment=self.assessment,
                    enable_chaining=True,
                    enable_chat=False,   # No chat in autopilot
                )

            # Feed outcome back to the AI
            counts = self.assessment.severity_counts()
            findings_summary = "\n".join(
                f"- [{f.severity.upper()}] {f.title}"
                for f in self.assessment.findings[-10:]
            )
            self._ai_sess.add_assistant(
                f"Phase '{phase_info['name']}' completed.\n"
                f"AI analysis excerpt:\n{str(analysis)[:1000]}\n\n"
                f"Current findings ({sum(counts.values())} total):\n{findings_summary}\n\n"
                f"Critical: {counts['critical']}, High: {counts['high']}, "
                f"Medium: {counts['medium']}, Low: {counts['low']}"
            )
            self._ai_sess.add_user(
                "Decide what to do next. Respond with only the JSON decision block."
            )

        return AutopilotResult(
            phases_run=self._phases_run,
            decisions=self._decisions,
            total_duration=time.time() - start,
            stop_reason=stop_reason,
            final_confidence=final_confidence,
        )

    # ── Internal ───────────────────────────────────────────────────────────────

    def _get_decision(self) -> Optional[AutopilotDecision]:
        raw = ""
        try:
            with Live(console=self.console, refresh_per_second=8) as live:
                for chunk in self.ai.chat_stream(self._ai_sess):
                    raw += chunk
                    live.update(Panel(
                        Text(raw, overflow="fold"),
                        title="[dim magenta]Autopilot decision[/dim magenta]",
                        border_style="dim magenta",
                        padding=(0, 1),
                    ))
            self.console.print()
        except KeyboardInterrupt:
            return None

        self._ai_sess.add_assistant(raw)
        return self._parse_decision(raw)

    def _parse_decision(self, text: str) -> Optional[AutopilotDecision]:
        m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
        raw_json = m.group(1) if m else re.search(r"\{.*\}", text, re.DOTALL)
        if not raw_json:
            return None
        raw_str = raw_json if isinstance(raw_json, str) else raw_json.group(0)
        try:
            d = json.loads(raw_str)
        except json.JSONDecodeError:
            try:
                d = json.loads(re.sub(r",\s*([}\]])", r"\1", raw_str))
            except Exception:
                return None
        return AutopilotDecision(
            action=d.get("action", "complete"),
            phase_id=d.get("phase_id", ""),
            custom_phase=d.get("custom_phase"),
            reason=d.get("reason", ""),
            priority_findings=d.get("priority_findings", []),
            confidence=int(d.get("confidence", 0)),
        )

    def _feed_skip_to_ai(self, phase_id: str):
        self._ai_sess.add_assistant(f"Skipping '{phase_id}' (already run twice).")
        self._ai_sess.add_user("Phase was skipped. Choose a different action. JSON only.")

    def _run_custom_commands(self, commands: list[str], phase_name: str, options: dict) -> str:
        """Execute a custom set of commands injected by the AI."""
        from tools.executor import run_tool
        outputs = []
        for cmd in commands[:5]:
            self.console.print(f"  [cyan]▶ {cmd[:90]}[/cyan]")
            result = run_tool(cmd, timeout=options.get("timeout", 180))
            out = result.stdout or result.stderr or result.error
            outputs.append(f"$ {cmd}\n{out[:1000]}")
            tool = cmd.split()[0]
            self.assessment.add_tool_output(f"autopilot/{tool}", out)
        return "\n\n".join(outputs)
