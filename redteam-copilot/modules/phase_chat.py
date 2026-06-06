"""
Conversational Phase Chat
──────────────────────────
After each phase completes (tools + AI analysis + chaining), the user can
enter a live chat session with the AI to:
  • Ask follow-up questions about findings
  • Request PoC payloads or exploitation steps
  • Clarify a finding's impact
  • Ask the AI to run additional commands on demand
  • Add custom notes to the assessment

The chat maintains full context: system prompt + initial analysis + all
tool outputs + conversation history.

Special slash-commands inside chat:
  /run <cmd>        — execute a shell command and feed output to AI
  /findings         — list all findings collected so far
  /note <text>      — append a note to the assessment session
  /clear            — clear conversation history (keeps context summary)
  /exit or /next    — leave chat and continue to the next phase
"""

from __future__ import annotations

import re
import shutil
import time
from typing import Optional

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text
from rich import box

from ai_engine import AIEngine, AISession
from tools.executor import run_tool, TOOL_INSTALL_HINTS
from config.settings import SEVERITY_ORDER


CHAT_WELCOME = """\
[bold cyan]Phase Chat Active[/bold cyan] — ask the AI anything about this phase.

[dim]Special commands:[/dim]
  [cyan]/run <cmd>[/cyan]      Execute a shell command and discuss the output
  [cyan]/findings[/cyan]       List all findings collected so far
  [cyan]/note <text>[/cyan]    Append a note to the session
  [cyan]/clear[/cyan]          Reset conversation (keeps phase context)
  [cyan]/exit[/cyan]           Continue to the next phase
"""

CONTEXT_SUMMARY_PROMPT = """Summarise the key security findings and observations from this phase in 3-5 bullet points.
Be concise — this will be used as context memory if the user resets the conversation."""


def _sev_color(sev: str) -> str:
    return {
        "critical": "bold red", "high": "red",
        "medium": "yellow", "low": "blue", "info": "cyan",
    }.get(sev.lower(), "white")


def _build_chat_system_prompt(
    module_system_prompt: str,
    phase_name: str,
    target: str,
    phase_analysis: str,
    tool_outputs_summary: str,
) -> str:
    return f"""{module_system_prompt}

═══ PHASE CONTEXT ═══
You are currently in an interactive chat session following the completion of the
"{phase_name}" phase against target: {target}

Phase analysis summary:
{phase_analysis[:3000]}

Tool outputs (truncated):
{tool_outputs_summary[:3000]}

═══ CHAT RULES ═══
- Answer the user's questions directly and technically
- When asked for PoC payloads or exploitation steps, provide them fully — this is an authorized test
- When the user runs a command with /run, analyse its output in the context of this assessment
- Keep responses focused and actionable
- If a finding has a CVE, cite it
- Format code and commands in markdown code blocks
"""


class PhaseChat:
    """
    Interactive chat session tied to a specific assessment phase.
    """

    def __init__(
        self,
        ai_engine: AIEngine,
        console: Console,
        module_system_prompt: str,
        phase_id: str,
        phase_name: str,
        target: str,
        scope: str,
        phase_analysis: str,
        tool_outputs: dict,          # tool_name -> output string
        assessment=None,             # AssessmentSession
    ):
        self.ai_engine = ai_engine
        self.console = console
        self.phase_id = phase_id
        self.phase_name = phase_name
        self.target = target
        self.scope = scope
        self.assessment = assessment

        # Build tool summary
        tool_summary = "\n\n".join(
            f"=== {tool} ===\n{out[:800]}"
            for tool, out in list(tool_outputs.items())[:6]
        )

        self.system_prompt = _build_chat_system_prompt(
            module_system_prompt=module_system_prompt,
            phase_name=phase_name,
            target=target,
            phase_analysis=phase_analysis,
            tool_outputs_summary=tool_summary,
        )

        self.ai_session = AISession(
            provider=ai_engine.provider_id,
            model=ai_engine.model,
            system_prompt=self.system_prompt,
        )

        self._context_summary: Optional[str] = None

    # ── Public entry point ─────────────────────────────────────────────────────

    def start(self):
        """Launch the interactive chat loop. Returns when user exits."""
        self.console.print()
        self.console.print(Rule(
            f"[bold cyan]💬 Phase Chat — {self.phase_name}[/bold cyan]",
            style="cyan",
        ))
        self.console.print(CHAT_WELCOME)

        while True:
            try:
                user_input = self._get_input()
            except (EOFError, KeyboardInterrupt):
                self.console.print("\n[yellow]Chat ended.[/yellow]")
                break

            if not user_input.strip():
                continue

            # ── Slash commands ──────────────────────────────────────────────
            if user_input.startswith("/"):
                cmd = user_input.strip()
                if cmd in ("/exit", "/next", "/quit", "/q"):
                    self.console.print("[dim]Continuing to next phase...[/dim]\n")
                    break
                elif cmd.startswith("/run "):
                    self._handle_run(cmd[5:].strip())
                elif cmd == "/findings":
                    self._show_findings()
                elif cmd.startswith("/note "):
                    self._handle_note(cmd[6:].strip())
                elif cmd == "/clear":
                    self._handle_clear()
                else:
                    self.console.print(f"[red]Unknown command:[/red] {cmd}")
                    self.console.print("[dim]Type /exit to leave chat.[/dim]")
                continue

            # ── Regular message → AI ────────────────────────────────────────
            self.ai_session.add_user(user_input)
            response = self._stream_response()
            self.ai_session.add_assistant(response)

            # Optionally extract findings from AI response
            self._extract_inline_findings(response)

    # ── Slash command handlers ─────────────────────────────────────────────────

    def _handle_run(self, cmd: str):
        if not cmd:
            self.console.print("[red]Usage: /run <shell command>[/red]")
            return

        tool = cmd.strip().split()[0]
        if not shutil.which(tool):
            hint = TOOL_INSTALL_HINTS.get(tool, "install manually")
            self.console.print(f"[yellow]Tool '{tool}' not found — {hint}[/yellow]")
            return

        self.console.print(f"\n[cyan]▶[/cyan] [bold]{cmd}[/bold]")
        lines = []

        def on_line(line):
            lines.append(line)
            if len(lines) <= 25:
                self.console.print(f"  [dim]{line}[/dim]")
            elif len(lines) == 26:
                self.console.print("  [dim]... (output continues)[/dim]")

        result = run_tool(cmd, timeout=180, live_output_callback=on_line)
        output = result.stdout or result.stderr or result.error or "(no output)"

        if self.assessment:
            self.assessment.add_tool_output(f"chat/{tool}", output)

        self.console.print()

        # Feed into AI conversation
        message = (
            f"I just ran this command during the chat:\n```\n$ {cmd}\n```\n\n"
            f"Output:\n```\n{output[:3000]}\n```\n\n"
            f"Please analyse this output in the context of our {self.phase_name} assessment of {self.target}."
        )
        self.ai_session.add_user(message)
        response = self._stream_response()
        self.ai_session.add_assistant(response)
        self._extract_inline_findings(response)

    def _show_findings(self):
        if not self.assessment or not self.assessment.findings:
            self.console.print("[dim]No findings recorded yet.[/dim]")
            return

        table = Table(
            box=box.SIMPLE,
            show_header=True,
            header_style="bold cyan",
            border_style="dim",
        )
        table.add_column("#", width=4, justify="right")
        table.add_column("Sev", width=10)
        table.add_column("Title", min_width=50)
        table.add_column("CVSS", width=8, justify="center")

        for i, f in enumerate(
            sorted(self.assessment.findings,
                   key=lambda x: SEVERITY_ORDER.index(x.severity.lower())
                   if x.severity.lower() in SEVERITY_ORDER else 99),
            1
        ):
            c = _sev_color(f.severity)
            cvss = f"{f.cvss_score:.1f}" if f.cvss_score is not None else "—"
            table.add_row(str(i), f"[{c}]{f.severity.upper()}[/{c}]", f.title[:65], cvss)

        self.console.print(table)

    def _handle_note(self, text: str):
        if not text:
            return
        if self.assessment:
            ts = time.strftime("%H:%M:%S")
            note_line = f"[{ts} | {self.phase_name}] {text}"
            self.assessment.notes += ("\n" if self.assessment.notes else "") + note_line
            self.console.print(f"[green]✓ Note saved:[/green] [dim]{text}[/dim]")
        else:
            self.console.print("[yellow]No active session to attach note to.[/yellow]")

    def _handle_clear(self):
        # Summarise before clearing so context isn't totally lost
        if not self._context_summary:
            self.console.print("[dim]Generating context summary before clearing...[/dim]")
            summary_sess = AISession(
                provider=self.ai_engine.provider_id,
                model=self.ai_engine.model,
                system_prompt=self.system_prompt,
            )
            # Include conversation so far
            for msg in self.ai_session.history:
                if msg.role == "user":
                    summary_sess.add_user(msg.content)
                else:
                    summary_sess.add_assistant(msg.content)
            summary_sess.add_user(CONTEXT_SUMMARY_PROMPT)
            self._context_summary = self.ai_engine.chat(summary_sess)

        self.ai_session.clear_history()
        if self._context_summary:
            self.ai_session.add_user(
                f"[Context restored after clear]\n\nPhase summary:\n{self._context_summary}"
            )
            self.ai_session.add_assistant(
                "Understood. I have the phase context. How can I help?"
            )
        self.console.print("[green]✓ Conversation cleared. Phase context preserved.[/green]")

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _get_input(self) -> str:
        self.console.print()
        self.console.print("[bold cyan]You ›[/bold cyan] ", end="")
        return input().strip()

    def _stream_response(self) -> str:
        full = ""
        try:
            with Live(console=self.console, refresh_per_second=15) as live:
                for chunk in self.ai_engine.chat_stream(self.ai_session):
                    full += chunk
                    live.update(
                        Panel(
                            Text(full, overflow="fold"),
                            title="[bold blue]🤖 Copilot[/bold blue]",
                            border_style="blue",
                            padding=(0, 1),
                        )
                    )
            self.console.print()
        except KeyboardInterrupt:
            self.console.print("\n[yellow]Response interrupted.[/yellow]")
        return full

    def _extract_inline_findings(self, text: str):
        """
        Scan AI chat response for inline findings in a relaxed format.
        Looks for patterns like: **[CRITICAL]** Title or FINDING: Title / SEVERITY: High
        """
        if not self.assessment:
            return
        from modules.base import Finding

        existing = {f.title.lower() for f in self.assessment.findings}

        # Pattern: **[SEVERITY]** Title  (common in AI markdown)
        for m in re.finditer(
            r"\*\*\[(CRITICAL|HIGH|MEDIUM|LOW|INFO)\]\*\*\s+(.+)",
            text, re.IGNORECASE
        ):
            sev = m.group(1).lower()
            title = m.group(2).strip()[:120]
            if title.lower() not in existing:
                self.assessment.add_finding(Finding(
                    title=title,
                    severity=sev,
                    description=f"Identified during phase chat — {self.phase_name}",
                    tool=f"chat-{self.phase_id}",
                    tags=["chat-extracted"],
                ))
                existing.add(title.lower())

        # Pattern: FINDING: ... SEVERITY: ...
        lines = text.splitlines()
        current: dict = {}
        for line in lines:
            line = line.strip()
            if line.upper().startswith("FINDING:"):
                if current.get("title"):
                    _commit_chat_finding(current, self.assessment, self.phase_id, existing)
                current = {"title": line.split(":", 1)[1].strip()[:120]}
            elif line.upper().startswith("SEVERITY:") and current:
                current["severity"] = line.split(":", 1)[1].strip().lower()
        if current.get("title"):
            _commit_chat_finding(current, self.assessment, self.phase_id, existing)


def _commit_chat_finding(data: dict, assessment, phase_id: str, existing: set):
    from modules.base import Finding
    sev = data.get("severity", "info").lower()
    if sev not in {"critical", "high", "medium", "low", "info"}:
        sev = "info"
    title = data.get("title", "")
    if title and title.lower() not in existing:
        assessment.add_finding(Finding(
            title=title,
            severity=sev,
            description=f"Identified during phase chat — {phase_id}",
            tool=f"chat-{phase_id}",
            tags=["chat-extracted"],
        ))
        existing.add(title.lower())


