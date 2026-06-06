"""
Textual Full TUI — Red Team AI Copilot v3
───────────────────────────────────────────
Split-pane professional terminal interface:

  ┌──────────────────────────────────────────────────────────────────┐
  │  🔴 RED TEAM AI COPILOT  │  example.com  │  web_vapt  │  ⏱ 04:32│
  ├────────────────┬─────────────────────────────────────────────────┤
  │ PHASES         │  [Tool Output▼] [AI Analysis] [Chat] [Findings] │
  │ ✓ Recon        │                                                 │
  │ ⚡ Port Scan   │  nmap -sV -sC -T4 192.168.1.1                  │
  │   Web Finger   │  PORT   STATE  SERVICE  VERSION                 │
  │   Exposure     │  22/tcp open   ssh      OpenSSH 7.4             │
  │   AI Synthesis │  80/tcp open   http     Apache 2.4.49           │
  │                │  443/tcp open  https    Apache 2.4.49           │
  │ FINDINGS       │                                                 │
  │ 💀 2 Critical  │                                                 │
  │ 🔴 5 High      │                                                 │
  │ 🟠 8 Medium    │                                                 │
  │ 🟡 3 Low       │                                                 │
  ├────────────────┴─────────────────────────────────────────────────┤
  │ 💬  Ask the AI anything...     /run  /findings  /note  /exit    │
  └──────────────────────────────────────────────────────────────────┘
"""

from __future__ import annotations

import asyncio
import time
import threading
from queue import Queue, Empty
from typing import Optional, Callable

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, ScrollableContainer
from textual.reactive import reactive
from textual.widgets import (
    Header, Footer, Static, RichLog, Input,
    TabbedContent, TabPane, ListView, ListItem, Label,
    ProgressBar, Button,
)
from textual.widget import Widget
from textual import events, work
from rich.text import Text
from rich.panel import Panel
from rich.table import Table
from rich import box


# ── Event types posted from the assessment worker ─────────────────────────────

class AssessmentEvent:
    PHASE_START    = "phase_start"
    PHASE_COMPLETE = "phase_complete"
    TOOL_LINE      = "tool_line"
    TOOL_COMPLETE  = "tool_complete"
    AI_CHUNK       = "ai_chunk"
    AI_COMPLETE    = "ai_complete"
    FINDING        = "finding"
    CHAIN_START    = "chain_start"
    CHAIN_ITER     = "chain_iter"
    CVSS_SCORED    = "cvss_scored"
    AUTOPILOT      = "autopilot_decision"
    STATUS         = "status"
    COMPLETE       = "complete"
    ERROR          = "error"
    MSF_SESSION    = "msf_session"
    CVE_FOUND      = "cve_found"


SEV_STYLE = {
    "critical": "bold red",
    "high":     "red",
    "medium":   "yellow",
    "low":      "blue",
    "info":     "cyan",
}

SEV_ICON = {
    "critical": "💀",
    "high":     "🔴",
    "medium":   "🟠",
    "low":      "🟡",
    "info":     "🔵",
}


# ── Custom widgets ─────────────────────────────────────────────────────────────

class PhaseListWidget(Static):
    """Left panel: phase progress + finding counters."""

    DEFAULT_CSS = """
    PhaseListWidget {
        width: 26;
        height: 100%;
        border-right: solid $surface-lighten-2;
        padding: 0 1;
        background: $surface;
    }
    """

    def __init__(self):
        super().__init__()
        self._phases: list[dict] = []       # {id, name, status: pending/running/done/skipped}
        self._counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        self._elapsed = 0

    def set_phases(self, phases: list[dict]):
        self._phases = [{"id": p["id"], "name": p["name"], "status": "pending"} for p in phases]
        self._refresh()

    def set_phase_running(self, phase_id: str):
        for p in self._phases:
            if p["id"] == phase_id:
                p["status"] = "running"
        self._refresh()

    def set_phase_done(self, phase_id: str):
        for p in self._phases:
            if p["id"] == phase_id:
                p["status"] = "done"
        self._refresh()

    def add_finding(self, severity: str):
        sev = severity.lower()
        if sev in self._counts:
            self._counts[sev] += 1
        self._refresh()

    def update_elapsed(self, seconds: float):
        self._elapsed = seconds
        self._refresh()

    def _refresh(self):
        lines: list[str] = []

        # Title
        lines.append("[bold red]── PHASES ──────────────[/bold red]")

        status_icon = {"pending": "  ○", "running": "  [bold cyan]⚡[/bold cyan]",
                       "done": "  [green]✓[/green]", "skipped": "  [dim]⊘[/dim]"}
        for p in self._phases:
            icon = status_icon.get(p["status"], "  ○")
            name = p["name"][:18]
            style = "[bold cyan]" if p["status"] == "running" else "[dim]" if p["status"] == "pending" else ""
            end   = "[/bold cyan]" if p["status"] == "running" else "[/dim]" if p["status"] == "pending" else ""
            lines.append(f"{icon} {style}{name}{end}")

        lines.append("")
        lines.append("[bold red]── FINDINGS ────────────[/bold red]")
        total = sum(self._counts.values())

        for sev in ("critical", "high", "medium", "low", "info"):
            cnt = self._counts[sev]
            if cnt == 0:
                continue
            icon = SEV_ICON[sev]
            style = SEV_STYLE[sev]
            lines.append(f"  {icon} [{style}]{cnt:3d} {sev.capitalize()}[/{style}]")

        if total == 0:
            lines.append("  [dim]No findings yet[/dim]")
        else:
            lines.append(f"\n  [dim]Total: {total}[/dim]")

        lines.append("")
        m, s = divmod(int(self._elapsed), 60)
        h, m = divmod(m, 60)
        lines.append(f"  [dim]⏱ {h:02d}:{m:02d}:{s:02d}[/dim]")

        self.update("\n".join(lines))


class StatusBar(Static):
    """Bottom left status text."""
    DEFAULT_CSS = "StatusBar { width: auto; color: $text-muted; }"

    def set_status(self, text: str):
        self.update(text)


# ── Main TUI App ───────────────────────────────────────────────────────────────

class CopilotTUI(App):
    """Full Red Team AI Copilot TUI."""

    CSS = """
    Screen {
        background: #0d1117;
    }
    Header {
        background: #161b22;
        color: #58a6ff;
    }
    Footer {
        background: #161b22;
    }
    #main-layout {
        height: 1fr;
        width: 100%;
    }
    #left-panel {
        width: 26;
        height: 100%;
        background: #161b22;
        border-right: solid #30363d;
    }
    #right-panel {
        width: 1fr;
        height: 100%;
    }
    #tabs-area {
        height: 1fr;
        background: #0d1117;
    }
    #chat-bar {
        height: 3;
        background: #161b22;
        border-top: solid #30363d;
        padding: 0 1;
    }
    #chat-input {
        width: 1fr;
        background: #1c2128;
        border: solid #30363d;
        color: #e6edf3;
    }
    #chat-input:focus {
        border: solid #58a6ff;
    }
    RichLog {
        background: #0d1117;
        color: #a8b3c1;
        padding: 0 1;
        scrollbar-background: #161b22;
        scrollbar-color: #30363d;
    }
    TabbedContent {
        height: 1fr;
    }
    TabPane {
        height: 100%;
        padding: 0;
    }
    .tab-pane-content {
        height: 100%;
    }
    ListView {
        height: 1fr;
        background: #0d1117;
    }
    ListItem {
        padding: 0 1;
        background: #161b22;
        border-bottom: solid #30363d;
    }
    ListItem:hover {
        background: #21262d;
    }
    """

    BINDINGS = [
        Binding("ctrl+c", "quit_app", "Quit",          show=True),
        Binding("ctrl+r", "refresh_ui", "Refresh",     show=False),
        Binding("ctrl+f", "focus_chat", "Chat",        show=True),
        Binding("tab",    "switch_tab",  "Next tab",   show=True),
        Binding("ctrl+s", "save_session","Save",       show=True),
    ]

    TITLE = "🔴 Red Team AI Copilot"

    def __init__(
        self,
        target: str = "",
        module_name: str = "",
        event_queue: Optional[Queue] = None,
        chat_callback: Optional[Callable] = None,
        **kwargs,
    ):
        super().__init__(**kwargs)
        self.target       = target
        self.module_name  = module_name
        self._eq          = event_queue or Queue()
        self._chat_cb     = chat_callback
        self._start_time  = time.time()
        self._tool_log: Optional[RichLog]  = None
        self._ai_log:   Optional[RichLog]  = None
        self._chat_log: Optional[RichLog]  = None
        self._phase_widget: Optional[PhaseListWidget] = None
        self._findings_list: Optional[ListView] = None
        self._cve_log: Optional[RichLog]  = None
        self._msf_log: Optional[RichLog]  = None
        self._assessment_done = False
        self._ai_buffer = ""

    # ── Layout ─────────────────────────────────────────────────────────────────

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)

        with Horizontal(id="main-layout"):
            # Left panel
            with Vertical(id="left-panel"):
                yield PhaseListWidget()

            # Right panel
            with Vertical(id="right-panel"):
                with TabbedContent(id="tabs-area",
                                   initial="tab-tool"):
                    with TabPane("🛠 Tools", id="tab-tool"):
                        yield RichLog(id="tool-log",  highlight=True, markup=True, wrap=True)
                    with TabPane("🤖 AI", id="tab-ai"):
                        yield RichLog(id="ai-log",    highlight=True, markup=True, wrap=True)
                    with TabPane("💬 Chat", id="tab-chat"):
                        yield RichLog(id="chat-log",  highlight=True, markup=True, wrap=True)
                    with TabPane("🔍 Findings", id="tab-findings"):
                        yield ListView(id="findings-list")
                    with TabPane("🔴 CVEs", id="tab-cve"):
                        yield RichLog(id="cve-log",   highlight=True, markup=True, wrap=True)
                    with TabPane("💥 MSF", id="tab-msf"):
                        yield RichLog(id="msf-log",   highlight=True, markup=True, wrap=True)

                with Horizontal(id="chat-bar"):
                    yield Input(
                        placeholder="💬 Ask the AI anything…  /run <cmd>  /findings  /note <text>  /exit",
                        id="chat-input",
                    )

        yield Footer()

    def on_mount(self):
        self._tool_log     = self.query_one("#tool-log",      RichLog)
        self._ai_log       = self.query_one("#ai-log",        RichLog)
        self._chat_log     = self.query_one("#chat-log",      RichLog)
        self._findings_list= self.query_one("#findings-list", ListView)
        self._cve_log      = self.query_one("#cve-log",       RichLog)
        self._msf_log      = self.query_one("#msf-log",       RichLog)
        self._phase_widget = self.query_one(PhaseListWidget)

        self.sub_title = f"{self.target}  ─  {self.module_name}"

        # Start event pump and elapsed timer
        self._start_event_pump()
        self.set_interval(1.0, self._tick_timer)
        self._ai_log.write("[dim]AI analysis will appear here...[/dim]")
        self._chat_log.write("[bold cyan]Phase Chat[/bold cyan] — type a message below.\n"
                             "[dim]Commands: /run <cmd>  /findings  /note <text>  /exit[/dim]\n")

    # ── Event pump (reads from queue posted by assessment thread) ──────────────

    def _start_event_pump(self):
        self.set_interval(0.1, self._drain_queue)

    def _drain_queue(self):
        for _ in range(50):   # max 50 events per tick
            try:
                evt_type, data = self._eq.get_nowait()
                self._handle_event(evt_type, data)
            except Empty:
                break

    def _handle_event(self, evt_type: str, data: dict):
        if evt_type == AssessmentEvent.PHASE_START:
            pid  = data.get("phase_id", "")
            name = data.get("phase_name", pid)
            if self._phase_widget:
                self._phase_widget.set_phase_running(pid)
            self._tool_log.write(f"\n[bold cyan]{'─'*60}[/bold cyan]")
            self._tool_log.write(f"[bold cyan]⚡ PHASE: {name}[/bold cyan]")
            self._tool_log.write(f"[bold cyan]{'─'*60}[/bold cyan]\n")

        elif evt_type == AssessmentEvent.PHASE_COMPLETE:
            pid = data.get("phase_id", "")
            if self._phase_widget:
                self._phase_widget.set_phase_done(pid)

        elif evt_type == AssessmentEvent.TOOL_LINE:
            line = data.get("line", "")
            self._tool_log.write(f"[dim]{line}[/dim]")

        elif evt_type == AssessmentEvent.TOOL_COMPLETE:
            tool = data.get("tool", "")
            dur  = data.get("duration", 0)
            self._tool_log.write(f"[green]  ✓ {tool} ({dur:.1f}s)[/green]")

        elif evt_type == AssessmentEvent.AI_CHUNK:
            chunk = data.get("chunk", "")
            self._ai_buffer += chunk
            # Refresh AI log — rewrite last ~200 chars
            self._ai_log.clear()
            self._ai_log.write(self._ai_buffer[-4000:])

        elif evt_type == AssessmentEvent.AI_COMPLETE:
            phase = data.get("phase", "")
            self._ai_buffer = ""
            self._ai_log.write(f"\n[dim]── Analysis complete: {phase} ──[/dim]\n")

        elif evt_type == AssessmentEvent.FINDING:
            f = data.get("finding", {})
            sev   = f.get("severity", "info").lower()
            title = f.get("title", "")
            style = SEV_STYLE.get(sev, "white")
            icon  = SEV_ICON.get(sev, "⚪")
            if self._phase_widget:
                self._phase_widget.add_finding(sev)
            # Add to findings list
            cvss_str = f" CVSS {f['cvss_score']:.1f}" if f.get("cvss_score") else ""
            label = f"{icon} [{style}]{sev.upper()}{cvss_str}[/{style}]  {title[:55]}"
            self._findings_list.append(ListItem(Label(label)))
            # Also log to tool view
            self._tool_log.write(
                f"  [bold]{icon}[/bold] [{style}][{sev.upper()}][/{style}] {title[:70]}"
            )

        elif evt_type == AssessmentEvent.CHAIN_START:
            self._tool_log.write("\n[bold magenta]🔗 Autonomous chaining loop started[/bold magenta]")

        elif evt_type == AssessmentEvent.CHAIN_ITER:
            n      = data.get("iteration", 0)
            reason = data.get("reason", "")
            self._tool_log.write(f"  [magenta]Chain iter {n}:[/magenta] [dim]{reason}[/dim]")

        elif evt_type == AssessmentEvent.CVSS_SCORED:
            title = data.get("title", "")
            score = data.get("score", 0)
            sev   = data.get("severity", "")
            self._tool_log.write(f"  [yellow]CVSS {score} {sev}[/yellow] — [dim]{title[:60]}[/dim]")

        elif evt_type == AssessmentEvent.CVE_FOUND:
            svc   = data.get("service", "")
            ver   = data.get("version", "")
            total = data.get("total", 0)
            top   = data.get("top_cvss", 0)
            self._cve_log.write(
                f"[bold red]{svc} {ver}[/bold red] — "
                f"[red]{total} CVEs[/red]  max CVSS [bold]{top}[/bold]"
            )
            for cve_item in data.get("cves", []):
                cid  = cve_item.get("cve_id", "")
                desc = cve_item.get("description", "")[:80]
                sev  = cve_item.get("severity", "")
                cvss = cve_item.get("cvss_v3") or cve_item.get("cvss_v2") or "?"
                expl = " [bold red]⚡EXPLOIT[/bold red]" if cve_item.get("exploit_available") else ""
                self._cve_log.write(
                    f"  [cyan]{cid}[/cyan] [{SEV_STYLE.get(sev,'white')}]{sev.upper()}[/{SEV_STYLE.get(sev,'white')}]"
                    f" CVSS:{cvss}{expl} — [dim]{desc}[/dim]"
                )
            self.query_one(TabbedContent).active = "tab-cve"

        elif evt_type == AssessmentEvent.MSF_SESSION:
            sess = data.get("session", {})
            self._msf_log.write(
                f"[bold green]💥 MSF SESSION OPENED[/bold green]  "
                f"ID:{sess.get('session_id')}  "
                f"Type:[bold]{sess.get('session_type')}[/bold]  "
                f"Peer:{sess.get('tunnel_peer')}  "
                f"Via:{sess.get('via_exploit')}"
            )
            self.query_one(TabbedContent).active = "tab-msf"

        elif evt_type == AssessmentEvent.AUTOPILOT:
            action     = data.get("action", "")
            reason     = data.get("reason", "")
            confidence = data.get("confidence", 0)
            iteration  = data.get("iteration", 0)
            self._tool_log.write(
                f"\n[bold magenta]🤖 Autopilot {iteration}[/bold magenta]  "
                f"[cyan]{action}[/cyan]  [dim]{reason}[/dim]  "
                f"[yellow]confidence {confidence}%[/yellow]"
            )

        elif evt_type == AssessmentEvent.STATUS:
            msg   = data.get("message", "")
            level = data.get("level", "info")
            icons = {"info": "ℹ️", "success": "✅", "warning": "⚠️", "error": "❌"}
            self._tool_log.write(f"  {icons.get(level,'•')} [dim]{msg}[/dim]")

        elif evt_type == AssessmentEvent.COMPLETE:
            self._assessment_done = True
            counts = data.get("counts", {})
            self._tool_log.write(
                f"\n[bold green]{'═'*60}[/bold green]\n"
                f"[bold green]✅ ASSESSMENT COMPLETE[/bold green]  "
                f"Critical:{counts.get('critical',0)}  "
                f"High:{counts.get('high',0)}  "
                f"Medium:{counts.get('medium',0)}\n"
                f"[bold green]{'═'*60}[/bold green]\n"
            )
            self.sub_title += "  ✅ Done"

        elif evt_type == AssessmentEvent.ERROR:
            self._tool_log.write(f"[bold red]❌ {data.get('message', 'Error')}[/bold red]")

    # ── Timer tick ─────────────────────────────────────────────────────────────

    def _tick_timer(self):
        if self._phase_widget and not self._assessment_done:
            self._phase_widget.update_elapsed(time.time() - self._start_time)

    # ── Chat input ─────────────────────────────────────────────────────────────

    def on_input_submitted(self, event: Input.Submitted) -> None:
        text = event.value.strip()
        if not text:
            return
        event.input.value = ""
        self.query_one(TabbedContent).active = "tab-chat"
        self._chat_log.write(f"\n[bold cyan]You ›[/bold cyan] {text}")
        if self._chat_cb:
            threading.Thread(
                target=self._dispatch_chat,
                args=(text,),
                daemon=True,
            ).start()

    def _dispatch_chat(self, text: str):
        """Run chat callback in thread, post AI chunks back to queue."""
        if self._chat_cb:
            self._chat_cb(text, self._eq)

    # ── Keybindings ─────────────────────────────────────────────────────────────

    def action_quit_app(self):
        self.exit()

    def action_focus_chat(self):
        self.query_one("#chat-input", Input).focus()

    def action_switch_tab(self):
        tc = self.query_one(TabbedContent)
        tabs = ["tab-tool", "tab-ai", "tab-chat", "tab-findings", "tab-cve", "tab-msf"]
        curr = tc.active
        idx  = tabs.index(curr) if curr in tabs else 0
        tc.active = tabs[(idx + 1) % len(tabs)]

    def action_save_session(self):
        self._eq.put((AssessmentEvent.STATUS, {"message": "Session saved.", "level": "success"}))

    def action_refresh_ui(self):
        self.refresh()

    # ── Phase initialisation (called by assessment runner) ─────────────────────

    def init_phases(self, phases: list[dict]):
        if self._phase_widget:
            self._phase_widget.set_phases(phases)


# ── TUI runner helper ──────────────────────────────────────────────────────────

class TUIRunner:
    """
    Manages the relationship between the assessment runner (thread) and the TUI (main thread).
    The assessment runner posts events to the queue; the TUI drains them every 100ms.
    """

    def __init__(self, target: str, module_name: str):
        self.event_queue: Queue = Queue()
        self._app = CopilotTUI(
            target=target,
            module_name=module_name,
            event_queue=self.event_queue,
        )
        self._assessment_thread: Optional[threading.Thread] = None

    def post(self, event_type: str, data: dict):
        """Called from the assessment thread to send an event to the TUI."""
        self.event_queue.put((event_type, data))

    def set_chat_callback(self, callback: Callable):
        self._app._chat_cb = callback

    def init_phases(self, phases: list[dict]):
        self._app.init_phases(phases)

    def start_assessment_thread(self, target_fn: Callable, *args, **kwargs):
        """Run the assessment function in a daemon thread."""
        self._assessment_thread = threading.Thread(
            target=target_fn,
            args=args,
            kwargs=kwargs,
            daemon=True,
        )
        self._assessment_thread.start()

    def run(self):
        """Block until the user quits the TUI."""
        self._app.run()
