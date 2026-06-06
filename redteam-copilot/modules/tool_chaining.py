"""
Autonomous Tool Chaining Engine
────────────────────────────────
After a phase runs its default commands, the AI inspects the output and
decides whether more investigation is needed. If so, it proposes specific
follow-up shell commands, executes them, re-analyses, and loops until:
  • It is satisfied with the coverage, OR
  • MAX_ITERATIONS is reached, OR
  • The user interrupts with Ctrl-C

The AI communicates intent through a structured JSON block:
  {"action": "continue", "commands": [...], "reason": "..."}
  {"action": "done", "reason": "..."}

This keeps the AI fully in control of its own investigation depth while
keeping the human in the loop via live output.
"""

from __future__ import annotations

import json
import re
import shutil
import time
from dataclasses import dataclass, field
from typing import Optional

from rich.panel import Panel
from rich.text import Text
from rich.live import Live
from rich.console import Console

from ai_engine import AIEngine, AISession
from tools.executor import run_tool, TOOL_INSTALL_HINTS

MAX_ITERATIONS = 6           # hard cap — prevents runaway loops
MAX_COMMANDS_PER_ITER = 5    # AI can suggest at most this many commands per round
COMMAND_TIMEOUT = 240        # seconds per individual command


# ── Decision schema the AI must follow ────────────────────────────────────────

CHAINING_SYSTEM_PROMPT = """You are an autonomous red team agent driving a security assessment.
After each round of tool output you decide whether to continue or stop investigating.

You MUST respond with a JSON block (and ONLY a JSON block) in one of these two forms:

Continue investigating:
```json
{{
  "action": "continue",
  "reason": "<one sentence — what gap you are filling>",
  "commands": [
    "<shell command 1>",
    "<shell command 2>"
  ],
  "findings_so_far": ["<brief finding 1>", "<brief finding 2>"]
}}
```

Done investigating:
```json
{{
  "action": "done",
  "reason": "<one sentence — why coverage is sufficient>",
  "findings_so_far": ["<brief finding 1>", "<brief finding 2>"]
}}
```

Rules:
- Suggest at most {max_cmds} commands per round
- Commands must be real Kali Linux shell commands (no placeholders)
- Each command must directly address the stated reason
- Stop when you have enough evidence OR have tried all reasonable angles
- Never repeat a command you already ran
- Keep commands focused and time-bounded (use -t / --timeout flags where possible)
"""


@dataclass
class ChainIteration:
    iteration: int
    reason: str
    commands: list[str]
    outputs: dict[str, str]          # tool_name -> stdout
    ai_response: str = ""
    duration: float = 0.0


@dataclass
class ChainResult:
    phase_id: str
    target: str
    iterations: list[ChainIteration] = field(default_factory=list)
    all_tool_outputs: dict[str, str] = field(default_factory=dict)
    final_findings: list[str] = field(default_factory=list)
    total_duration: float = 0.0
    stopped_reason: str = ""


def _extract_json(text: str) -> Optional[dict]:
    """Pull the first JSON block out of the AI response."""
    # Try fenced code block first
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if m:
        raw = m.group(1)
    else:
        # Try bare JSON object
        m = re.search(r"\{.*\}", text, re.DOTALL)
        if not m:
            return None
        raw = m.group(0)
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def _tool_available(cmd: str) -> bool:
    tool = cmd.strip().split()[0] if cmd.strip() else ""
    return bool(shutil.which(tool))


def _run_command(cmd: str, console: Console) -> tuple[str, float]:
    """Run a single command and return (output, duration)."""
    tool = cmd.strip().split()[0]
    lines_seen = 0

    def on_line(line):
        nonlocal lines_seen
        lines_seen += 1
        if lines_seen <= 15:
            console.print(f"  [dim]{line}[/dim]")
        elif lines_seen == 16:
            console.print("  [dim]... (output continues)[/dim]")

    result = run_tool(cmd, timeout=COMMAND_TIMEOUT, live_output_callback=on_line)
    output = result.stdout or result.stderr or result.error or "(no output)"
    return output[:4000], result.duration


# ── Main entry point ───────────────────────────────────────────────────────────

def run_chaining_loop(
    phase_id: str,
    phase_name: str,
    target: str,
    scope: str,
    initial_outputs: list[str],      # outputs already collected in the phase
    module_system_prompt: str,
    ai_engine: AIEngine,
    console: Console,
    assessment=None,                 # AssessmentSession — for live finding registration
    already_ran: Optional[list[str]] = None,
) -> ChainResult:
    """
    Drive the autonomous investigation loop for a single assessment phase.

    Returns a ChainResult containing every iteration's commands and outputs.
    """
    result = ChainResult(phase_id=phase_id, target=target)
    ran_commands: set[str] = set(already_ran or [])
    start_total = time.time()

    # Build the system prompt for the chaining agent
    system = (
        module_system_prompt
        + "\n\n"
        + CHAINING_SYSTEM_PROMPT.format(max_cmds=MAX_COMMANDS_PER_ITER)
    )

    # Seed the conversation with all initial phase output
    ai_sess = AISession(
        provider=ai_engine.provider_id,
        model=ai_engine.model,
        system_prompt=system,
    )

    seed_context = "\n\n".join(initial_outputs)
    ai_sess.add_user(
        f"Target: {target}\nScope: {scope or 'all assets'}\nPhase: {phase_name}\n\n"
        f"Initial tool output collected so far:\n```\n{seed_context[:6000]}\n```\n\n"
        f"Analyse this output. Decide whether more investigation is needed. "
        f"If yes, suggest specific follow-up commands. Respond with only the JSON block."
    )

    console.print()
    console.print(Panel(
        f"[bold cyan]Autonomous chaining active[/bold cyan]  "
        f"[dim]│  max {MAX_ITERATIONS} iterations  │  phase: {phase_name}[/dim]",
        title="[bold magenta]🔗 Tool Chaining Loop[/bold magenta]",
        border_style="magenta",
        padding=(0, 1),
    ))

    for iteration in range(1, MAX_ITERATIONS + 1):
        iter_start = time.time()
        console.print(f"\n[magenta]  ▸ Chaining iteration {iteration}/{MAX_ITERATIONS}[/magenta]")

        # ── Ask AI what to do next ─────────────────────────────────────────────
        ai_response = ""
        try:
            with Live(console=console, refresh_per_second=8) as live:
                for chunk in ai_engine.chat_stream(ai_sess):
                    ai_response += chunk
                    live.update(
                        Panel(
                            Text(ai_response, overflow="fold"),
                            title="[dim]AI decision[/dim]",
                            border_style="dim magenta",
                            padding=(0, 1),
                        )
                    )
        except KeyboardInterrupt:
            console.print("[yellow]  Chaining interrupted by user.[/yellow]")
            result.stopped_reason = "user interrupt"
            break

        decision = _extract_json(ai_response)

        if not decision:
            console.print("[yellow]  Could not parse AI decision — stopping chain.[/yellow]")
            result.stopped_reason = "parse failure"
            break

        action = decision.get("action", "done")
        reason = decision.get("reason", "")
        findings_preview = decision.get("findings_so_far", [])

        # Capture any findings the AI listed
        if findings_preview and assessment:
            from modules.base import Finding
            for brief in findings_preview:
                if brief and len(brief) > 10:
                    existing = {f.title.lower() for f in assessment.findings}
                    if brief.lower() not in existing:
                        assessment.add_finding(Finding(
                            title=brief[:120],
                            severity="info",
                            description=f"AI chaining finding (iteration {iteration})",
                            tool=f"chain-iter-{iteration}",
                            tags=["chain-extracted"],
                        ))

        if action == "done":
            console.print(f"  [green]✓ AI satisfied:[/green] [dim]{reason}[/dim]")
            result.stopped_reason = reason
            result.final_findings = findings_preview
            break

        # ── action == "continue" ───────────────────────────────────────────────
        commands: list[str] = decision.get("commands", [])[:MAX_COMMANDS_PER_ITER]
        if not commands:
            result.stopped_reason = "no commands suggested"
            break

        console.print(f"  [cyan]→ Reason:[/cyan] [dim]{reason}[/dim]")

        chain_iter = ChainIteration(
            iteration=iteration,
            reason=reason,
            commands=commands,
            outputs={},
            ai_response=ai_response,
        )

        iter_outputs_for_ai = []

        for cmd in commands:
            if cmd in ran_commands:
                console.print(f"  [dim]  ↷ Skipping (already ran): {cmd[:80]}[/dim]")
                continue

            console.print(f"\n  [cyan]▶[/cyan] [bold]{cmd[:100]}{'...' if len(cmd) > 100 else ''}[/bold]")

            if not _tool_available(cmd):
                tool = cmd.strip().split()[0]
                hint = TOOL_INSTALL_HINTS.get(tool, "Install manually")
                console.print(f"  [yellow]  ⚠ Tool '{tool}' not found — {hint}[/yellow]")
                output = f"TOOL_NOT_FOUND: {tool}"
            else:
                output, dur = _run_command(cmd, console)
                console.print(f"  [green]  ✓[/green] [dim]{dur:.1f}s[/dim]")

                # Register output with assessment session
                if assessment:
                    tool_name = cmd.strip().split()[0]
                    assessment.add_tool_output(tool_name, output)
                    result.all_tool_outputs[tool_name] = output

            ran_commands.add(cmd)
            chain_iter.outputs[cmd] = output
            iter_outputs_for_ai.append(f"$ {cmd}\n{output}")

        chain_iter.duration = time.time() - iter_start
        result.iterations.append(chain_iter)

        # Feed results back into the AI conversation
        feedback = "\n\n".join(iter_outputs_for_ai)
        ai_sess.add_assistant(ai_response)
        ai_sess.add_user(
            f"Commands executed. Results:\n```\n{feedback[:5000]}\n```\n\n"
            f"Based on these new results, decide: continue or done? "
            f"Respond with only the JSON block."
        )

    result.total_duration = time.time() - start_total
    console.print(
        f"\n[magenta]  Chain complete:[/magenta] "
        f"[dim]{len(result.iterations)} iteration(s) · "
        f"{result.total_duration:.1f}s · {result.stopped_reason}[/dim]\n"
    )
    return result
