"""
Dronacharya — REPL Interface
─────────────────────────────
Slash-command-driven terminal REPL built on Textual.

Layout:
  ┌──────────────────────────────────────────────────────┐
  │  dronacharya  ·  find the weakness · expose it       │  header
  ├──────────────────────────────────────────────────────┤
  │                                                       │
  │   (scrollable log — output, AI responses, findings)  │
  │                                                       │
  ├──────────────────────────────────────────────────────┤
  │  R·I·F·T  Recon  scope:2  finds:0  model:claude      │  status bar
  ├──────────────────────────────────────────────────────┤
  │  > _                                                  │  input
  └──────────────────────────────────────────────────────┘

Slash commands:
  /scope [show|add <t>|rm <t>|clear|dry]
  /stage [R|I|F|T]
  /run [module] [--autopilot] [--all]
  /findings [--sev critical|high|...]
  /finding <id>
  /report [html|executive|pdf|json|all]
  /exploits
  /model [name]
  /sessions  /resume <id>  /new
  /doctor    /clear        /help    /exit

Anything else → AI chat
"""

from __future__ import annotations

import shutil
import threading
import time
from pathlib import Path
from queue import Empty, Queue
from typing import Callable, Optional

from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.css.query import NoMatches
from textual.reactive import reactive
from textual.widgets import Footer, Input, RichLog, Static

from config.settings import ASSESSMENT_MODULES, load_config, save_config
from ui.tui import AssessmentEvent


# ── REPL state ─────────────────────────────────────────────────────────────────

STAGES = {
    "R": "Recon",
    "I": "Intrusion",
    "F": "Foothold",
    "T": "Takeover",
}

HELP_TEXT = """\
[bold]Engagement[/bold]

  [cyan]/scope[/cyan] — show scope · [cyan]/scope add 10.0.0.0/24 example.com[/cyan] · [cyan]/scope rm <t>[/cyan] · [cyan]/scope clear[/cyan]
  [cyan]/stage [R|I|F|T][/cyan] — show or set the stage (Recon / Intrusion / Foothold / Takeover)
  [cyan]/run [module][/cyan] — start an assessment (omit module to pick interactively)
  [cyan]/run --autopilot[/cyan] — let Dronacharya drive the entire engagement
  [cyan]/findings[/cyan] — list findings (severity-sorted) · [cyan]/finding <id>[/cyan] — show one
  [cyan]/hosts[/cyan] · [cyan]/services[/cyan] — discovered infrastructure
  [cyan]/report [html|executive|pdf|json|all][/cyan] — write a report to ~/.dronacharya/reports/
  [cyan]/exploits[/cyan] — list generated PoC exploit scripts
  [cyan]/timeline[/cyan] — engagement activity log

[bold]Settings & sessions[/bold]

  [cyan]/model [name][/cyan] — show or switch the AI model
  [cyan]/config[/cyan] — open settings · [cyan]/doctor[/cyan] — check which tools are installed
  [cyan]/sessions[/cyan] · [cyan]/resume <id>[/cyan] · [cyan]/new[/cyan] — manage sessions
  [cyan]/clear[/cyan] — clear the screen · [cyan]/help[/cyan] — show this · [cyan]/exit[/cyan] — quit

[dim]Type anything else to task the AI.  ↑/↓ recall input · PgUp/PgDn scroll · Esc cancel.[/dim]\
"""

TOOLS_CHECKED = [
    "nmap", "naabu", "subfinder", "httpx", "nuclei", "gobuster", "ffuf",
    "nikto", "sqlmap", "feroxbuster", "amass", "masscan", "netexec",
    "bloodhound-python", "impacket-GetUserSPNs", "hydra", "medusa",
    "apktool", "jadx", "frida", "objection", "prowler", "trufflehog",
    "theHarvester", "recon-ng", "arjun",
]


# ── Widgets ────────────────────────────────────────────────────────────────────

class StatusBar(Static):
    """Bottom status line — stage indicators, scope, findings, model."""

    DEFAULT_CSS = """
    StatusBar {
        background: #0d0f1a;
        color: #4a5568;
        height: 1;
        padding: 0 2;
        border-top: tall #1a1d2e;
    }
    """

    stage:    reactive[str] = reactive("R")
    scope_n:  reactive[int] = reactive(0)
    finds_n:  reactive[int] = reactive(0)
    model_id: reactive[str] = reactive("—")
    running:  reactive[bool] = reactive(False)

    def render(self) -> Text:
        t = Text()

        # Stage pills
        for s, label in STAGES.items():
            if s == self.stage:
                t.append(f" {s} ", style="bold white on #1e2235")
            else:
                t.append(f" {s} ", style="#2d3452")
        t.append("  ")

        active = STAGES.get(self.stage, "Recon")
        t.append(active, style="white")
        t.append("  ")

        t.append(f"scope:{self.scope_n}", style="#4a5568" if self.scope_n == 0 else "cyan")
        t.append("  ")
        t.append(f"finds:{self.finds_n}", style="#4a5568" if self.finds_n == 0 else (
            "bold red" if self.finds_n > 0 else "dim"
        ))
        t.append("  ")
        t.append(f"model:{self.model_id}", style="#2d3452")

        if self.running:
            t.append("  ", style="")
            t.append("●", style="bold green blink")

        return t


# ── Main REPL app ──────────────────────────────────────────────────────────────

class DronacharyaREPL(App):
    """Main Dronacharya REPL terminal application."""

    CSS = """
    Screen {
        background: #0b0d15;
        layers: base overlay;
    }

    #header {
        background: #0b0d15;
        color: #2d3452;
        height: 1;
        padding: 0 2;
        border-bottom: tall #111420;
    }

    #log {
        background: #0b0d15;
        color: #c9d1d9;
        border: none;
        scrollbar-background: #0b0d15;
        scrollbar-color: #1e2235;
        scrollbar-color-hover: #2d3452;
        height: 1fr;
        padding: 0 2;
    }

    #input-bar {
        background: #0b0d15;
        border-top: tall #111420;
        height: 3;
        padding: 0 2;
    }

    #prompt {
        background: #0b0d15;
        color: #c9d1d9;
        border: none;
        height: 1;
    }

    #prompt:focus {
        border: none;
        background: #0b0d15;
    }

    Input.-valid {
        border: none;
    }

    Input.-invalid {
        border: none;
    }
    """

    BINDINGS = [
        Binding("ctrl+c", "quit", "Quit",     show=False),
        Binding("escape", "cancel", "Cancel",  show=False),
        Binding("ctrl+l", "clear_log", "Clear", show=False),
        Binding("page_up",   "scroll_up",   "Scroll up",   show=False),
        Binding("page_down", "scroll_down", "Scroll down", show=False),
    ]

    def __init__(self, config: dict, event_queue: Queue | None = None):
        super().__init__()
        self.cfg       = config
        self._q        = event_queue or Queue()
        self._history:  list[str] = []
        self._hist_idx: int = -1

        # Engagement state
        self._scope:    list[str] = []
        self._stage:    str = "R"
        self._session   = None          # AssessmentSession | None
        self._findings: list = []
        self._running:  bool = False
        self._cancel_ev = threading.Event()
        self._input_buf: str = ""

        # Model display
        prov  = config.get("ai_provider", "?")
        model = config.get("ai_model", "") or "default"
        self._model_str = f"{prov}/{model}"

    # ── Compose ────────────────────────────────────────────────────────────────

    def compose(self) -> ComposeResult:
        yield Static(
            "  [bold #3d5a80]dronacharya[/bold #3d5a80]"
            "  [#2d3452]·[/#2d3452]"
            "  [#2d3452]find the weakness · expose it · harden it[/#2d3452]",
            id="header",
        )
        yield RichLog(id="log", markup=True, highlight=False,
                      wrap=True, auto_scroll=True)
        yield StatusBar(id="status")
        yield Input(placeholder=">", id="prompt")

    def on_mount(self):
        self._sync_status()
        self._drain_timer = self.set_interval(0.12, self._drain_queue)
        log = self.query_one("#log", RichLog)
        log.write(HELP_TEXT)
        log.write("")
        self._log_dim(f"  Session started. Config: {self.cfg.get('ai_provider','?')} / {self.cfg.get('ai_model') or 'default'}")
        log.write("")

    # ── Input handling ─────────────────────────────────────────────────────────

    def on_input_submitted(self, event: Input.Submitted):
        raw = event.value.strip()
        if not raw:
            return
        self._history.append(raw)
        self._hist_idx = -1
        self.query_one("#prompt", Input).clear()

        self._log_input(raw)

        if raw.startswith("/"):
            self._handle_slash(raw)
        else:
            self._handle_natural(raw)

    def on_key(self, event):
        if event.key == "up":
            if self._history:
                self._hist_idx = min(self._hist_idx + 1, len(self._history) - 1)
                self.query_one("#prompt", Input).value = self._history[-(self._hist_idx + 1)]
        elif event.key == "down":
            if self._hist_idx > 0:
                self._hist_idx -= 1
                self.query_one("#prompt", Input).value = self._history[-(self._hist_idx + 1)]
            elif self._hist_idx == 0:
                self._hist_idx = -1
                self.query_one("#prompt", Input).value = ""

    # ── Actions ────────────────────────────────────────────────────────────────

    def action_quit(self):
        self._cancel_ev.set()
        self.exit()

    def action_cancel(self):
        if self._running:
            self._cancel_ev.set()
            self._log_dim("  Cancelling…")

    def action_clear_log(self):
        self.query_one("#log", RichLog).clear()

    def action_scroll_up(self):
        self.query_one("#log", RichLog).scroll_up(10)

    def action_scroll_down(self):
        self.query_one("#log", RichLog).scroll_down(10)

    # ── Slash command router ───────────────────────────────────────────────────

    def _handle_slash(self, raw: str):
        parts = raw.lstrip("/").split()
        if not parts:
            return
        cmd   = parts[0].lower()
        args  = parts[1:]

        router = {
            "help":    self._cmd_help,
            "h":       self._cmd_help,
            "scope":   self._cmd_scope,
            "stage":   self._cmd_stage,
            "run":     self._cmd_run,
            "findings":self._cmd_findings,
            "finding": self._cmd_finding,
            "hosts":   self._cmd_hosts,
            "services":self._cmd_services,
            "report":  self._cmd_report,
            "exploits":self._cmd_exploits,
            "timeline":self._cmd_timeline,
            "model":   self._cmd_model,
            "config":  self._cmd_config,
            "doctor":  self._cmd_doctor,
            "sessions":self._cmd_sessions,
            "resume":  self._cmd_resume,
            "new":     self._cmd_new,
            "clear":   self._cmd_clear,
            "exit":    lambda _: self.action_quit(),
            "quit":    lambda _: self.action_quit(),
        }

        fn = router.get(cmd)
        if fn:
            fn(args)
        else:
            self._log_err(f"  Unknown command /{cmd} — type /help")

    # ── Commands ───────────────────────────────────────────────────────────────

    def _cmd_help(self, _):
        self.query_one("#log", RichLog).write(HELP_TEXT)
        self.query_one("#log", RichLog).write("")

    def _cmd_scope(self, args: list[str]):
        log = self.query_one("#log", RichLog)
        if not args or args[0] == "show":
            if not self._scope:
                self._log_dim("  scope is empty — use /scope add <target>")
            else:
                for t in self._scope:
                    log.write(f"  [cyan]+[/cyan]  {t}")
        elif args[0] == "add":
            targets = args[1:]
            for t in targets:
                if t not in self._scope:
                    self._scope.append(t)
                    log.write(f"  [green]in-scope[/green] += {t}")
            self._sync_status()
        elif args[0] == "rm" and len(args) > 1:
            t = args[1]
            if t in self._scope:
                self._scope.remove(t)
                self._log_dim(f"  removed {t} from scope")
            else:
                self._log_dim(f"  {t} not in scope")
            self._sync_status()
        elif args[0] == "clear":
            self._scope.clear()
            self._log_dim("  scope cleared")
            self._sync_status()
        elif args[0] == "dry":
            if self._scope:
                self._log_dim("  dry-run scope:")
                for t in self._scope:
                    log.write(f"  [dim]–[/dim]  {t}")
            else:
                self._log_dim("  scope is empty")
        else:
            self._log_err("  usage: /scope [show|add <t>|rm <t>|clear|dry]")

    def _cmd_stage(self, args: list[str]):
        log = self.query_one("#log", RichLog)
        if not args:
            for s, label in STAGES.items():
                marker = "[bold white]→[/bold white]" if s == self._stage else " "
                log.write(f"  {marker} [cyan]{s}[/cyan]  {label}")
        else:
            s = args[0].upper()
            if s in STAGES:
                self._stage = s
                self._log_ok(f"  stage → {STAGES[s]}")
                self._sync_status()
            else:
                self._log_err(f"  unknown stage '{s}' — use R, I, F, or T")

    def _cmd_run(self, args: list[str]):
        if self._running:
            self._log_err("  assessment already running — Esc to cancel")
            return
        if not self._scope and "--target" not in " ".join(args):
            self._log_err("  no scope set — use /scope add <target> first")
            return
        if not self.cfg.get("api_key"):
            self._log_err("  no API key — use /config to set one")
            return

        autopilot  = "--autopilot" in args
        all_phases = "--all" in args
        args_clean = [a for a in args if not a.startswith("--")]

        # Module resolution
        if args_clean:
            module_id = args_clean[0]
            if module_id not in ASSESSMENT_MODULES:
                # fuzzy match
                matches = [m for m in ASSESSMENT_MODULES if module_id in m]
                if len(matches) == 1:
                    module_id = matches[0]
                else:
                    self._log_err(
                        f"  unknown module '{module_id}'\n"
                        f"  available: {', '.join(ASSESSMENT_MODULES.keys())}"
                    )
                    return
        else:
            # Show picker
            self.query_one("#log", RichLog).write("")
            for i, (mid, m) in enumerate(ASSESSMENT_MODULES.items(), 1):
                self.query_one("#log", RichLog).write(
                    f"  [dim]{i:2}[/dim]  {m['icon']}  [bold]{m['name']}[/bold]"
                )
            self.query_one("#log", RichLog).write(
                "\n  [dim]type: /run <module_id> to start[/dim]\n"
            )
            return

        target = self._scope[0] if self._scope else args_clean[1] if len(args_clean) > 1 else ""
        scope  = " ".join(self._scope)

        self._log_ok(
            f"  starting [bold]{module_id}[/bold] on [cyan]{target}[/cyan]"
            + (" [magenta][autopilot][/magenta]" if autopilot else "")
        )
        self._running = True
        self._cancel_ev.clear()
        self._sync_status()
        self._run_assessment_bg(module_id, target, scope, autopilot, all_phases)

    def _cmd_findings(self, args: list[str]):
        log = self.query_one("#log", RichLog)
        if not self._findings:
            self._log_dim("  no findings yet")
            return

        sev_filter = None
        for a in args:
            if a.startswith("--sev"):
                parts = a.split("=")
                if len(parts) == 2:
                    sev_filter = parts[1].lower()

        from config.settings import SEVERITY_ORDER
        sorted_f = sorted(
            self._findings,
            key=lambda f: SEVERITY_ORDER.index(f.severity.lower())
            if f.severity.lower() in SEVERITY_ORDER else 99,
        )

        log.write("")
        for i, f in enumerate(sorted_f):
            if sev_filter and f.severity.lower() != sev_filter:
                continue
            color = _sev_color(f.severity)
            log.write(
                f"  [dim]{i:3}[/dim]  [{color}]{f.severity.upper()[:4]}[/{color}]  {f.title}"
                + (f"  [dim]({f.tool})[/dim]" if f.tool else "")
            )
        log.write("")

    def _cmd_finding(self, args: list[str]):
        log = self.query_one("#log", RichLog)
        if not args:
            self._log_err("  usage: /finding <id>")
            return
        try:
            idx = int(args[0])
            from config.settings import SEVERITY_ORDER
            sorted_f = sorted(
                self._findings,
                key=lambda f: SEVERITY_ORDER.index(f.severity.lower())
                if f.severity.lower() in SEVERITY_ORDER else 99,
            )
            f = sorted_f[idx]
            color = _sev_color(f.severity)
            log.write("")
            log.write(f"  [bold]{f.title}[/bold]")
            log.write(f"  [{color}]{f.severity.upper()}[/{color}]"
                      + (f"  CVSS {f.cvss_score}" if f.cvss_score else "")
                      + (f"  [{f.cve}]" if f.cve else ""))
            log.write(f"  [dim]{f.description}[/dim]")
            if f.evidence:
                log.write(f"  evidence   {f.evidence[:200]}")
            if f.recommendation:
                log.write(f"  [cyan]→[/cyan] {f.recommendation}")
            log.write("")
        except (IndexError, ValueError):
            self._log_err(f"  no finding #{args[0]}")

    def _cmd_hosts(self, _):
        if not self._session:
            self._log_dim("  no active session")
            return
        log = self.query_one("#log", RichLog)
        outputs = self._session.tool_outputs if self._session else {}
        hosts: set[str] = set()
        import re
        for raw in outputs.values():
            text = "\n".join(raw) if isinstance(raw, list) else raw
            hosts.update(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text))
            hosts.update(re.findall(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", text))
        if hosts:
            log.write("")
            for h in sorted(hosts)[:50]:
                log.write(f"  [dim]·[/dim]  {h}")
            log.write("")
        else:
            self._log_dim("  no hosts discovered yet")

    def _cmd_services(self, _):
        if not self._session:
            self._log_dim("  no active session")
            return
        import re
        log = self.query_one("#log", RichLog)
        outputs = self._session.tool_outputs if self._session else {}
        services = []
        for raw in outputs.values():
            text = "\n".join(raw) if isinstance(raw, list) else raw
            for m in re.finditer(r"(\d+)/tcp\s+open\s+(\S+)\s*(.*)", text):
                services.append((m.group(1), m.group(2), m.group(3).strip()[:40]))
        if services:
            log.write("")
            for port, svc, ver in sorted(services, key=lambda x: int(x[0]))[:30]:
                log.write(f"  [cyan]{port:6}[/cyan]  {svc:16}  [dim]{ver}[/dim]")
            log.write("")
        else:
            self._log_dim("  no services discovered yet")

    def _cmd_report(self, args: list[str]):
        if not self._session:
            self._log_err("  no active session — run an assessment first")
            return
        fmt = args[0].lower() if args else "html"

        self._log_ok("  generating report…")
        self._run_report_bg(fmt)

    def _cmd_exploits(self, _):
        try:
            from modules.exploit_writer import ExploitWriter, EXPLOITS_DIR
            items = ExploitWriter(None).list_exploits() if EXPLOITS_DIR.exists() else []
        except Exception:
            items = []
        log = self.query_one("#log", RichLog)
        if not items:
            self._log_dim("  no exploits generated yet — run an assessment first")
            return
        log.write("")
        for e in items:
            color = _sev_color(e["severity"])
            log.write(
                f"  [{color}]{e['severity'][:4].upper()}[/{color}]"
                f"  [bold]{e['name']}[/bold]  [dim]{e['language']}[/dim]"
                f"\n         [dim]{e['path']}[/dim]"
            )
        log.write("")

    def _cmd_timeline(self, _):
        if not self._session or not self._session.ai_analysis:
            self._log_dim("  no activity yet")
            return
        log = self.query_one("#log", RichLog)
        log.write("")
        for entry in self._session.ai_analysis:
            ts   = time.strftime("%H:%M:%S", time.localtime(entry.get("timestamp", 0)))
            name = entry.get("phase_name", entry.get("phase", "?"))
            log.write(f"  [dim]{ts}[/dim]  {name}")
        log.write("")

    def _cmd_model(self, args: list[str]):
        log = self.query_one("#log", RichLog)
        if not args:
            log.write(f"  provider  {self.cfg.get('ai_provider','?')}")
            log.write(f"  model     {self.cfg.get('ai_model') or 'default'}")
        else:
            self.cfg["ai_model"] = args[0]
            save_config(self.cfg)
            self._model_str = f"{self.cfg.get('ai_provider','?')}/{args[0]}"
            self._log_ok(f"  model → {args[0]}")
            self._sync_status()

    def _cmd_config(self, _):
        log = self.query_one("#log", RichLog)
        log.write("")
        log.write("  [dim]Edit ~/.dronacharya/config.json or use /model to switch model.[/dim]")
        log.write("")
        for key in ("ai_provider", "ai_model", "exploit_min_severity",
                    "nuclei_auto_generate", "msf_enabled", "use_tui"):
            val = self.cfg.get(key, "—")
            log.write(f"  [cyan]{key:30}[/cyan]  {val}")
        log.write("")

    def _cmd_doctor(self, _):
        log = self.query_one("#log", RichLog)
        log.write("")
        log.write("  [dim]Checking installed tools…[/dim]")
        log.write("")
        missing = []
        for tool in TOOLS_CHECKED:
            found = shutil.which(tool.split()[0]) is not None
            if found:
                log.write(f"  [green]✓[/green]  {tool}")
            else:
                log.write(f"  [dim]–[/dim]  [dim]{tool}[/dim]")
                missing.append(tool)
        log.write("")
        if missing:
            log.write(f"  [yellow]{len(missing)} tool(s) not found.[/yellow]"
                      f"  [dim]Run install.sh to install missing tools.[/dim]")
        else:
            log.write("  [green]All tools present.[/green]")
        log.write("")

    def _cmd_sessions(self, _):
        try:
            from managers.session_manager import SessionManager
            sessions = SessionManager().list_sessions()
        except Exception:
            sessions = []
        log = self.query_one("#log", RichLog)
        if not sessions:
            self._log_dim("  no saved sessions")
            return
        log.write("")
        for s in sessions[:10]:
            log.write(
                f"  [cyan]{s.get('session_id','?')[:22]}[/cyan]"
                f"  {s.get('module_id','?'):14}"
                f"  [dim]{s.get('target','?')}[/dim]"
                f"  {s.get('finding_count',0)} finds"
            )
        log.write(f"\n  [dim]use /resume <id> to continue[/dim]\n")

    def _cmd_resume(self, args: list[str]):
        if not args:
            self._log_err("  usage: /resume <session_id>")
            return
        self._log_ok(f"  resuming {args[0]}…")
        self._run_resume_bg(args[0])

    def _cmd_new(self, _):
        self._session  = None
        self._findings = []
        self._scope    = []
        self._stage    = "R"
        self._log_ok("  new engagement — scope and session cleared")
        self._sync_status()

    def _cmd_clear(self, _):
        self.query_one("#log", RichLog).clear()

    # ── Natural language → AI ──────────────────────────────────────────────────

    def _handle_natural(self, text: str):
        if not self.cfg.get("api_key"):
            self._log_err("  no API key — use /config")
            return
        self._run_ai_chat_bg(text)

    # ── Background workers ─────────────────────────────────────────────────────

    @work(thread=True)
    def _run_assessment_bg(
        self,
        module_id: str,
        target: str,
        scope: str,
        autopilot: bool,
        all_phases: bool,
    ):
        """Run a full assessment in background; posts events to queue."""
        try:
            from ai_engine import AIEngine
            from modules import MODULE_REGISTRY, AssessmentSession
            from modules.autopilot import Autopilot
            from copilot import run_phase, _extract_ai_findings
            from managers.session_manager import SessionManager

            ai   = AIEngine(self.cfg)
            Cls  = MODULE_REGISTRY.get(module_id)
            if not Cls:
                self._q.put((AssessmentEvent.ERROR, {"text": f"Module '{module_id}' not found"}))
                return

            from rich.console import Console as _C
            mod  = Cls(ai_engine=ai, console=_C(quiet=True))

            self._session = AssessmentSession(
                module_id=module_id,
                target=target,
                scope=scope,
            )
            self.app.call_from_thread(self._sync_status)

            phases_to_run = mod.PHASES if all_phases else mod.PHASES
            sm = SessionManager()

            if autopilot:
                pilot = Autopilot(
                    ai_engine=ai,
                    module=mod,
                    assessment=self._session,
                    console=_C(quiet=True),
                    phase_runner=lambda **kw: run_phase(tui_runner=None, **kw),
                    tui_event_cb=lambda et, d: self._q.put((et, d)),
                )
                pilot.run({})
            else:
                for phase in phases_to_run:
                    if self._cancel_ev.is_set():
                        break
                    analysis = run_phase(
                        module=mod,
                        phase_id=phase["id"],
                        phase_name=phase["name"],
                        target=target,
                        scope=scope,
                        options={},
                        ai_engine=ai,
                        assessment=self._session,
                        enable_chaining=True,
                        enable_chat=False,
                        tui_runner=None,
                        payload_manager=None,
                        cve_intel=None,
                    )
                    sm.save_checkpoint(
                        self._session, [], [p["id"] for p in phases_to_run], {}
                    )

            self._findings = list(self._session.findings)
            self._q.put((AssessmentEvent.COMPLETE, {
                "total": len(self._findings),
                "counts": self._session.severity_counts(),
            }))
        except Exception as e:
            self._q.put((AssessmentEvent.ERROR, {"text": str(e)}))
        finally:
            self._running = False
            self.app.call_from_thread(self._sync_status)

    @work(thread=True)
    def _run_ai_chat_bg(self, text: str):
        """Stream AI response for natural-language input."""
        try:
            from ai_engine import AIEngine, AISession
            ai  = AIEngine(self.cfg)
            sys = (
                "You are Dronacharya, an elite red team AI assistant. "
                "Answer security questions concisely and precisely. "
                "If the question is about a live assessment, refer to context provided."
            )
            if self._session:
                findings_ctx = "\n".join(
                    f"- [{f.severity.upper()}] {f.title}"
                    for f in self._findings[-10:]
                )
                sys += f"\n\nCurrent engagement target: {self._session.target}\nRecent findings:\n{findings_ctx}"

            sess = AISession(provider=ai.provider_id, model=ai.model, system_prompt=sys)
            sess.add_user(text)

            log = self.query_one("#log", RichLog)
            self.app.call_from_thread(log.write, "")

            buf = ""
            for chunk in ai.chat_stream(sess):
                buf += chunk
                self._q.put(("ai_repl_chunk", {"chunk": chunk}))

            self._q.put(("ai_repl_done", {}))
        except Exception as e:
            self._q.put((AssessmentEvent.ERROR, {"text": str(e)}))

    @work(thread=True)
    def _run_report_bg(self, fmt: str):
        try:
            from reports import (
                generate_html_report, generate_executive_report,
                generate_pdf_report, generate_json_report, generate_all_reports,
            )
            paths: dict[str, Path] = {}
            if fmt == "all":
                paths = generate_all_reports(self._session)
            elif fmt == "html":
                paths["html"] = generate_html_report(self._session)
            elif fmt == "executive":
                paths["executive"] = generate_executive_report(self._session)
            elif fmt == "pdf":
                try:
                    paths["pdf"] = generate_pdf_report(self._session)
                except RuntimeError as e:
                    self._q.put((AssessmentEvent.ERROR, {"text": str(e)}))
                    return
            elif fmt == "json":
                paths["json"] = generate_json_report(self._session)
            else:
                paths["html"] = generate_html_report(self._session)

            for label, p in paths.items():
                self._q.put((AssessmentEvent.STATUS, {"text": f"report saved: {p.name}"}))
        except Exception as e:
            self._q.put((AssessmentEvent.ERROR, {"text": f"report error: {e}"}))

    @work(thread=True)
    def _run_resume_bg(self, session_id: str):
        try:
            from managers.session_manager import SessionManager
            sm = SessionManager()
            chk = sm.load_checkpoint(session_id)
            if not chk:
                self._q.put((AssessmentEvent.ERROR, {"text": f"checkpoint '{session_id}' not found"}))
                return
            assessment, completed, pending, opts = sm.restore_session(chk)
            self._session  = assessment
            self._findings = list(assessment.findings)
            if assessment.scope:
                self._scope = assessment.scope.split()
            self._q.put((AssessmentEvent.STATUS, {
                "text": f"session restored — {len(self._findings)} findings · {len(pending)} phases pending"
            }))
        except Exception as e:
            self._q.put((AssessmentEvent.ERROR, {"text": str(e)}))
        finally:
            self.app.call_from_thread(self._sync_status)

    # ── Queue drain ────────────────────────────────────────────────────────────

    def _drain_queue(self):
        log = self.query_one("#log", RichLog)
        try:
            while True:
                event_type, data = self._q.get_nowait()
                self._handle_event(log, event_type, data)
        except Empty:
            pass

    _ai_buf: str = ""

    def _handle_event(self, log: RichLog, event_type: str, data: dict):
        if event_type == AssessmentEvent.PHASE_START:
            log.write(f"\n  [dim]─── {data.get('phase_name','')} ───[/dim]")

        elif event_type == AssessmentEvent.PHASE_COMPLETE:
            pass  # separator already printed

        elif event_type == AssessmentEvent.TOOL_LINE:
            line = data.get("text", "")
            if line:
                log.write(f"  [dim]{line[:120]}[/dim]")

        elif event_type == AssessmentEvent.AI_CHUNK:
            self._ai_buf += data.get("chunk", "")
            # Rewrite last line with current buffer (simple streaming effect)
            log.write(f"  [#4a6fa5]{data.get('chunk','')}[/#4a6fa5]")

        elif event_type == AssessmentEvent.AI_COMPLETE:
            self._ai_buf = ""
            log.write("")

        elif event_type == "ai_repl_chunk":
            log.write(f"[#c9d1d9]{data.get('chunk','')}[/#c9d1d9]")

        elif event_type == "ai_repl_done":
            log.write("")

        elif event_type == AssessmentEvent.FINDING:
            color = _sev_color(data.get("severity", "info"))
            self._finds_count = len(self._findings)
            log.write(
                f"  [{color}]{data.get('severity','?').upper()[:4]}[/{color}]"
                f"  {data.get('title','?')}"
            )
            self._findings = [f for f in (self._session.findings if self._session else [])]
            self._sync_status()

        elif event_type == AssessmentEvent.COMPLETE:
            counts = data.get("counts", {})
            self._findings = list(self._session.findings) if self._session else self._findings
            log.write(
                f"\n  [green]✓[/green]  assessment complete  "
                f"[bold red]{counts.get('critical',0)}C[/bold red]  "
                f"[red]{counts.get('high',0)}H[/red]  "
                f"[yellow]{counts.get('medium',0)}M[/yellow]  "
                f"[blue]{counts.get('low',0)}L[/blue]"
                f"\n  [dim]use /report to export[/dim]\n"
            )
            self._running = False
            self._sync_status()

        elif event_type == AssessmentEvent.STATUS:
            self._log_dim(f"  {data.get('text','')}")

        elif event_type == AssessmentEvent.ERROR:
            self._log_err(f"  {data.get('text','')}")

    # ── Log helpers ────────────────────────────────────────────────────────────

    def _log_input(self, text: str):
        self.query_one("#log", RichLog).write(
            f"\n  [#2d3452]>[/#2d3452]  [white]{text}[/white]"
        )

    def _log_ok(self, text: str):
        self.query_one("#log", RichLog).write(
            Text.from_markup(f"[green]{text}[/green]")
        )

    def _log_err(self, text: str):
        self.query_one("#log", RichLog).write(
            Text.from_markup(f"[red]{text}[/red]")
        )

    def _log_dim(self, text: str):
        self.query_one("#log", RichLog).write(
            Text.from_markup(f"[dim]{text}[/dim]")
        )

    # ── Status sync ────────────────────────────────────────────────────────────

    def _sync_status(self):
        try:
            sb = self.query_one("#status", StatusBar)
            sb.stage    = self._stage
            sb.scope_n  = len(self._scope)
            sb.finds_n  = len(self._findings)
            sb.model_id = self._model_str
            sb.running  = self._running
        except NoMatches:
            pass


# ── Convenience helpers ────────────────────────────────────────────────────────

def _sev_color(sev: str) -> str:
    return {
        "critical": "bold red", "high": "red",
        "medium": "yellow", "low": "blue", "info": "cyan",
    }.get(sev.lower(), "white")


# ── Entry point ────────────────────────────────────────────────────────────────

def launch_repl(config: dict | None = None):
    """Start the Dronacharya REPL. Blocks until the user exits."""
    cfg = config or load_config()
    app = DronacharyaREPL(config=cfg)
    app.run()
