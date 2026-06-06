#!/usr/bin/env python3
"""
Dronacharya — AI Red Team Copilot  (v3.1)
Kali Linux AI-powered assessment platform

Usage:
    python3 copilot.py                        # REPL (default)
    python3 copilot.py --module web_vapt --target https://example.com
    python3 copilot.py --module asm --target example.com --autopilot
    python3 copilot.py --resume <session_id>
    python3 copilot.py --no-repl              # old menu-driven flow
    python3 copilot.py --configure
"""

from __future__ import annotations

import sys
import time
import shutil
import signal
import argparse
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from rich.prompt import Confirm, Prompt
from rich.panel import Panel
from rich.rule import Rule
from rich.console import Console

from config import load_config, save_config, ASSESSMENT_MODULES
from ai_engine import AIEngine, AISession
from modules import (
    MODULE_REGISTRY, AssessmentSession, Finding,
    score_all_findings,
    run_chaining_loop,
    PhaseChat,
    build_attack_chain, chain_to_dict,
    NucleiGenerator,
    Autopilot,
    ExploitWriter,
)
from tools import run_tool, TOOL_INSTALL_HINTS
from reports import (
    generate_html_report, generate_executive_report,
    generate_pdf_report, generate_json_report, generate_all_reports,
)
from managers import SessionManager, PayloadManager
from ui import (
    console, print_banner, print_separator, print_status,
    module_selection_menu, configure_ai, show_help,
    get_target_info, phase_selection_menu,
    display_findings_summary, prompt_report_options,
    TUIRunner, AssessmentEvent, launch_repl,
)

# Optional integrations — graceful fallback if not installed
try:
    from integrations import MetasploitClient, CVEIntel
    _INTEGRATIONS_AVAILABLE = True
except ImportError:
    _INTEGRATIONS_AVAILABLE = False


# ── Signal handler ─────────────────────────────────────────────────────────────

def _handle_sigint(sig, frame):
    console.print("\n\n[yellow]  Ctrl-C received. Type /exit inside chat, or Q at the menu.[/yellow]")

signal.signal(signal.SIGINT, _handle_sigint)


# ── Colour helper ──────────────────────────────────────────────────────────────

def _sev_color(sev: str) -> str:
    return {
        "critical": "bold red", "high": "red",
        "medium": "yellow", "low": "blue", "info": "cyan",
    }.get(sev.lower(), "white")


# ── Phase runner ───────────────────────────────────────────────────────────────

def run_phase(
    module,
    phase_id: str,
    phase_name: str,
    target: str,
    scope: str,
    options: dict,
    ai_engine: AIEngine,
    assessment: AssessmentSession,
    enable_chaining: bool = True,
    enable_chat: bool = True,
    tui_runner: TUIRunner | None = None,
    payload_manager: PayloadManager | None = None,
    cve_intel=None,
) -> str:
    """
    Full phase pipeline:
      1. Run default tool commands (live output → TUI tool tab)
      2. AI phase analysis (streamed → TUI AI tab)
      3. Extract structured findings (→ TUI Findings tab)
      4. Autonomous tool chaining loop (optional)
      5. Conversational phase chat (optional, disabled in autopilot)

    Returns the full AI analysis text for the phase.
    """
    def _emit(event_type: str, data):
        if tui_runner:
            tui_runner.emit(event_type, data)

    _emit(AssessmentEvent.PHASE_START, {"phase_id": phase_id, "phase_name": phase_name})

    if not tui_runner:
        print_separator(f"PHASE: {phase_name}", style="bright_cyan")

    # ── 1. Default tool commands ───────────────────────────────────────────────
    commands = module.get_tool_commands(phase_id, target, options)
    tool_outputs_for_ai: list[str] = []
    ran_commands: list[str] = []

    # Inject AI-generated wordlists when payload_manager is available
    if payload_manager and options.get("inject_wordlists"):
        _inject_wordlists(commands, payload_manager, target, ai_engine)

    if commands:
        if not tui_runner:
            console.print(f"[dim]Running {len(commands)} tool command(s)...[/dim]\n")

        for cmd in commands:
            tool_name = cmd.split()[0]
            if not tui_runner:
                console.print(
                    f"[cyan]▶[/cyan] [bold]{cmd[:100]}{'...' if len(cmd) > 100 else ''}[/bold]"
                )
            _emit(AssessmentEvent.TOOL_LINE, {"text": f"▶ {cmd[:120]}", "tool": tool_name})

            if not shutil.which(tool_name):
                hint = TOOL_INSTALL_HINTS.get(tool_name, "Install manually")
                msg = f"[{tool_name}]: NOT INSTALLED — {hint}"
                if not tui_runner:
                    print_status(f"Tool '{tool_name}' not found — {hint}", "warning")
                _emit(AssessmentEvent.TOOL_LINE, {"text": msg, "tool": tool_name})
                tool_outputs_for_ai.append(msg)
                continue

            output_lines: list[str] = []

            def on_line(line, _t=tool_name):
                output_lines.append(line)
                _emit(AssessmentEvent.TOOL_LINE, {"text": line, "tool": _t})
                if not tui_runner:
                    if len(output_lines) <= 20:
                        console.print(f"  [dim]{line}[/dim]")
                    elif len(output_lines) == 21:
                        console.print("  [dim]... (output continues)[/dim]")

            result = run_tool(cmd, timeout=options.get("timeout", 300),
                              live_output_callback=on_line)

            full_output = result.stdout or result.stderr or result.error
            if result.timed_out:
                if not tui_runner:
                    print_status(f"{tool_name} timed out ({result.duration:.0f}s)", "warning")
            elif result.error:
                if not tui_runner:
                    print_status(f"{tool_name}: {result.error}", "warning")
            else:
                if not tui_runner:
                    print_status(f"{tool_name} completed in {result.duration:.1f}s", "success")

            _emit(AssessmentEvent.TOOL_COMPLETE, {
                "tool": tool_name,
                "duration": result.duration,
                "timed_out": result.timed_out,
            })

            assessment.add_tool_output(tool_name, full_output)
            tool_outputs_for_ai.append(f"=== {tool_name} ===\n{full_output[:3000]}")
            ran_commands.append(cmd)

            for f in module.parse_findings(tool_name, full_output, target):
                assessment.add_finding(f)
                _emit(AssessmentEvent.FINDING, {
                    "title": f.title, "severity": f.severity,
                    "description": f.description, "tool": f.tool,
                })
                if not tui_runner:
                    c = _sev_color(f.severity)
                    console.print(
                        f"  [bold]Finding:[/bold] [{c}]{f.severity.upper()}[/{c}] {f.title}"
                    )

            # Auto-enrich nmap output with CVE intel
            if cve_intel and tool_name in ("nmap", "masscan"):
                try:
                    context = cve_intel.build_ai_context(full_output)
                    if context:
                        _emit(AssessmentEvent.CVE_FOUND, {"text": context[:2000]})
                        tool_outputs_for_ai.append(f"=== CVE Intelligence ===\n{context[:2000]}")
                except Exception:
                    pass

            if not tui_runner:
                console.print()
    else:
        if not tui_runner:
            console.print("[dim]No automated tools for this phase.[/dim]\n")

    # ── 2. AI Phase Analysis ───────────────────────────────────────────────────
    combined = "\n\n".join(tool_outputs_for_ai)
    prompt = module.build_phase_prompt(phase_id, target, scope, combined)

    ai_sess = AISession(
        provider=ai_engine.provider_id,
        model=ai_engine.model,
        system_prompt=module.system_prompt,
    )
    ai_sess.add_user(prompt)

    if not tui_runner:
        console.print(Panel(
            f"[dim]Phase:[/dim] [bold cyan]{phase_name}[/bold cyan]  "
            f"[dim]│  Model:[/dim] [cyan]{ai_engine.model}[/cyan]",
            title="[bold blue]🤖 AI Copilot Analysis[/bold blue]",
            border_style="blue",
            padding=(0, 1),
        ))

    full_ai_response = ""
    try:
        if tui_runner:
            for chunk in ai_engine.chat_stream(ai_sess):
                full_ai_response += chunk
                _emit(AssessmentEvent.AI_CHUNK, {"chunk": chunk, "phase": phase_id})
        else:
            from rich.live import Live
            from rich.text import Text
            with Live(console=console, refresh_per_second=15) as live:
                for chunk in ai_engine.chat_stream(ai_sess):
                    full_ai_response += chunk
                    live.update(Panel(
                        Text(full_ai_response, overflow="fold"),
                        border_style="dim blue", padding=(0, 1),
                    ))
            console.print()
    except KeyboardInterrupt:
        if not tui_runner:
            console.print("\n[yellow]AI analysis interrupted.[/yellow]")

    _emit(AssessmentEvent.AI_COMPLETE, {"phase": phase_id, "length": len(full_ai_response)})

    assessment.ai_analysis.append({
        "phase": phase_id,
        "phase_name": phase_name,
        "analysis": full_ai_response,
        "model": ai_engine.model,
        "provider": ai_engine.provider_id,
        "timestamp": time.time(),
    })

    # ── 3. Extract structured findings ────────────────────────────────────────
    if full_ai_response and len(full_ai_response) > 100:
        before = len(assessment.findings)
        _extract_ai_findings(ai_engine, module, assessment, full_ai_response, phase_id, target)
        new_findings = assessment.findings[before:]
        for f in new_findings:
            _emit(AssessmentEvent.FINDING, {
                "title": f.title, "severity": f.severity,
                "description": f.description, "tool": f.tool,
            })

    # ── 4. Autonomous Tool Chaining ────────────────────────────────────────────
    if enable_chaining and phase_id != "ai_synthesis":
        chain_result = run_chaining_loop(
            phase_id=phase_id,
            phase_name=phase_name,
            target=target,
            scope=scope,
            initial_outputs=tool_outputs_for_ai,
            module_system_prompt=module.system_prompt,
            ai_engine=ai_engine,
            console=console,
            assessment=assessment,
            already_ran=ran_commands,
        )
        for tool_name, out in chain_result.all_tool_outputs.items():
            assessment.add_tool_output(f"chain/{tool_name}", out)

    # ── 5. Phase Chat ──────────────────────────────────────────────────────────
    if enable_chat and not tui_runner:
        phase_tool_outputs = {
            k: "\n".join(v) if isinstance(v, list) else v
            for k, v in assessment.tool_outputs.items()
        }
        chat = PhaseChat(
            ai_engine=ai_engine,
            console=console,
            module_system_prompt=module.system_prompt,
            phase_id=phase_id,
            phase_name=phase_name,
            target=target,
            scope=scope,
            phase_analysis=full_ai_response,
            tool_outputs=phase_tool_outputs,
            assessment=assessment,
        )
        chat.start()

    _emit(AssessmentEvent.PHASE_COMPLETE, {
        "phase_id": phase_id,
        "phase_name": phase_name,
        "finding_count": len(assessment.findings),
    })

    return full_ai_response


# ── Wordlist injection helper ──────────────────────────────────────────────────

def _inject_wordlists(commands: list, pm: PayloadManager, target: str, ai_engine):
    """Replace placeholder tokens in commands with payload manager paths."""
    for i, cmd in enumerate(commands):
        for token, wl_name in [
            ("WORDLIST_SUBDOMAINS", "subdomains_common"),
            ("WORDLIST_DIRS",       "api_endpoints"),
            ("WORDLIST_PASSWORDS",  "passwords_common"),
        ]:
            if token in cmd:
                path = pm.get_wordlist_file(wl_name)
                if path:
                    commands[i] = cmd.replace(token, str(path))


# ── Finding extraction helpers ────────────────────────────────────────────────

def _extract_ai_findings(ai_engine, module, assessment, ai_analysis, phase_id, target):
    extraction_prompt = """Based on your analysis above, extract ALL security findings.

For each finding use EXACTLY this format:
FINDING: <title>
SEVERITY: <Critical|High|Medium|Low|Info>
DESCRIPTION: <one sentence>
RECOMMENDATION: <one sentence>
---

Only confirmed or strongly suspected findings. No informational notes."""

    sess = AISession(
        provider=ai_engine.provider_id,
        model=ai_engine.model,
        system_prompt=module.system_prompt,
    )
    sess.add_user(f"Previous analysis:\n{ai_analysis[:3000]}\n\n{extraction_prompt}")
    try:
        resp = ai_engine.chat(sess)
        _parse_structured_findings(resp, phase_id, assessment)
    except Exception:
        pass


def _parse_structured_findings(text, phase_id, assessment):
    current = {}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("FINDING:"):
            if current.get("title"):
                _commit_finding(current, assessment, phase_id)
            current = {"title": line[8:].strip()}
        elif line.startswith("SEVERITY:") and current:
            current["severity"] = line[9:].strip().lower()
        elif line.startswith("DESCRIPTION:") and current:
            current["description"] = line[12:].strip()
        elif line.startswith("RECOMMENDATION:") and current:
            current["recommendation"] = line[15:].strip()
        elif line == "---" and current.get("title"):
            _commit_finding(current, assessment, phase_id)
            current = {}
    if current.get("title"):
        _commit_finding(current, assessment, phase_id)


def _commit_finding(data, assessment, phase_id):
    sev = data.get("severity", "info").lower()
    if sev not in {"critical", "high", "medium", "low", "info"}:
        sev = "info"
    title = data.get("title", "Unnamed Finding")
    existing = {f.title.lower() for f in assessment.findings}
    if title.lower() not in existing:
        assessment.add_finding(Finding(
            title=title,
            severity=sev,
            description=data.get("description", ""),
            recommendation=data.get("recommendation", ""),
            tool=f"ai-{phase_id}",
            tags=["ai-extracted"],
        ))


# ── Assessment runner ──────────────────────────────────────────────────────────

def run_assessment(
    module_id: str,
    config: dict,
    target: str = None,
    scope: str = None,
    options: dict = None,
    selected_phases: list = None,
    enable_chaining: bool = True,
    enable_chat: bool = True,
    enable_cvss: bool = True,
    enable_attack_chain: bool = True,
    enable_autopilot: bool = False,
    enable_tui: bool = True,
    resume_session_id: str = None,
):
    ModuleClass = MODULE_REGISTRY.get(module_id)
    if not ModuleClass:
        print_status(f"Module '{module_id}' not found.", "error")
        return

    ai_engine  = AIEngine(config)
    session_mgr = SessionManager()
    payload_mgr = PayloadManager()

    # ── Optional integrations ─────────────────────────────────────────────────
    cve_intel = None
    msf_client = None
    if _INTEGRATIONS_AVAILABLE:
        if config.get("cve_auto_enrich"):
            cve_intel = CVEIntel(
                nvd_api_key=config.get("nvd_api_key", ""),
                vulners_api_key=config.get("vulners_api_key", ""),
            )
        if config.get("msf_enabled"):
            msf_client = MetasploitClient(
                host=config.get("msf_host", "127.0.0.1"),
                port=config.get("msf_port", 55553),
                password=config.get("msf_password", "msfrpc"),
                ssl=config.get("msf_ssl", False),
            )
            try:
                msf_client.login()
                console.print("[green]  ✓ Metasploit RPC connected[/green]")
            except Exception as e:
                console.print(f"[yellow]  ⚠ Metasploit not available: {e}[/yellow]")
                msf_client = None

    # ── Resume checkpoint ─────────────────────────────────────────────────────
    completed_phases: list[str] = []
    if resume_session_id:
        checkpoint = session_mgr.load_checkpoint(resume_session_id)
        if not checkpoint:
            print_status(f"Checkpoint '{resume_session_id}' not found.", "error")
            return
        assessment, completed_phases, pending_phases, saved_options = \
            session_mgr.restore_session(checkpoint)
        module_id  = assessment.module_id
        target     = target or assessment.target
        scope      = scope  or assessment.scope
        options    = saved_options
        ModuleClass = MODULE_REGISTRY.get(module_id)
        module = ModuleClass(ai_engine=ai_engine, console=console)
        selected_phases = pending_phases
        console.print(Panel(
            f"[bold green]Resuming session {resume_session_id}[/bold green]\n"
            f"Completed phases: {', '.join(completed_phases) or 'none'}\n"
            f"Pending phases:   {', '.join(pending_phases)}",
            border_style="green", padding=(0, 1),
        ))
    else:
        module = ModuleClass(ai_engine=ai_engine, console=console)

        if not target:
            target, scope, options = get_target_info(module_id)

        options = options or {}
        safe_target = target.replace("://", "_").replace("/", "_").replace(":", "_")
        output_dir  = f"/tmp/rtcopilot_{module_id}_{safe_target}_{int(time.time())}"
        options["output_dir"] = output_dir
        try:
            Path(output_dir).mkdir(parents=True, exist_ok=True)
        except Exception:
            pass

        assessment = AssessmentSession(
            module_id=module_id,
            target=target,
            scope=scope or "",
        )

    mod_info = ASSESSMENT_MODULES.get(module_id, {})

    # ── Authorization gate ────────────────────────────────────────────────────
    if not resume_session_id:
        console.print(Panel(
            f"[bold]{mod_info.get('icon','🔴')}  {mod_info.get('name', module_id)}[/bold]\n\n"
            f"[dim]Target:[/dim]   [bold cyan]{target}[/bold cyan]\n"
            f"[dim]Scope:[/dim]    [dim]{scope or 'All assets'}[/dim]\n"
            f"[dim]AI:[/dim]       [cyan]{config.get('ai_provider','anthropic')}[/cyan] — "
            f"[cyan]{config.get('ai_model') or 'default'}[/cyan]\n\n"
            f"[dim]Features:[/dim] "
            f"{'[green]✓[/green]' if enable_chaining else '[red]✗[/red]'} Chaining  "
            f"{'[green]✓[/green]' if enable_chat else '[red]✗[/red]'} Chat  "
            f"{'[green]✓[/green]' if enable_cvss else '[red]✗[/red]'} CVSS  "
            f"{'[green]✓[/green]' if enable_attack_chain else '[red]✗[/red]'} Attack Chain\n"
            f"{'[bold magenta]🤖 AUTOPILOT MODE[/bold magenta]' if enable_autopilot else ''}",
            title="[bold red]🔴 ASSESSMENT STARTED[/bold red]",
            border_style="red",
            padding=(1, 2),
        ))
        console.print("[bold red]⚠  IMPORTANT:[/bold red] [yellow]Authorized security testing only.[/yellow]")
        console.print("[yellow]   Ensure you have written permission before proceeding.[/yellow]\n")
        if not Confirm.ask("[bold]I confirm I have authorization to test this target[/bold]", default=False):
            print_status("Cancelled — authorization not confirmed.", "warning")
            return

    phases = module.PHASES
    if not selected_phases:
        selected_phases = phase_selection_menu(phases)

    # ── Set up TUI ─────────────────────────────────────────────────────────────
    tui_runner: TUIRunner | None = None
    if enable_tui:
        try:
            tui_runner = TUIRunner(
                module_name=mod_info.get("name", module_id),
                target=target,
                phases=[p for p in phases if p["id"] in selected_phases],
            )
        except Exception as e:
            console.print(f"[yellow]TUI unavailable ({e}), using plain console.[/yellow]")
            tui_runner = None

    def _assessment_thread():
        """All assessment logic runs in this thread; TUI runs in main thread."""
        _run_assessment_body(
            assessment=assessment,
            module=module,
            module_id=module_id,
            mod_info=mod_info,
            phases=phases,
            selected_phases=selected_phases,
            completed_phases=completed_phases,
            target=target,
            scope=scope or "",
            options=options,
            ai_engine=ai_engine,
            config=config,
            enable_chaining=enable_chaining,
            enable_chat=enable_chat,
            enable_cvss=enable_cvss,
            enable_attack_chain=enable_attack_chain,
            enable_autopilot=enable_autopilot,
            session_mgr=session_mgr,
            payload_mgr=payload_mgr,
            cve_intel=cve_intel,
            msf_client=msf_client,
            tui_runner=tui_runner,
        )

    if tui_runner:
        t = threading.Thread(target=_assessment_thread, daemon=True)
        t.start()
        tui_runner.run()   # blocks until TUI exits
        t.join(timeout=5)
    else:
        _run_assessment_body(
            assessment=assessment,
            module=module,
            module_id=module_id,
            mod_info=mod_info,
            phases=phases,
            selected_phases=selected_phases,
            completed_phases=completed_phases,
            target=target,
            scope=scope or "",
            options=options,
            ai_engine=ai_engine,
            config=config,
            enable_chaining=enable_chaining,
            enable_chat=enable_chat,
            enable_cvss=enable_cvss,
            enable_attack_chain=enable_attack_chain,
            enable_autopilot=enable_autopilot,
            session_mgr=session_mgr,
            payload_mgr=payload_mgr,
            cve_intel=cve_intel,
            msf_client=msf_client,
            tui_runner=None,
        )

    return assessment


# ── Core assessment body (runs in thread when TUI is active) ──────────────────

def _run_assessment_body(
    assessment, module, module_id, mod_info, phases,
    selected_phases, completed_phases, target, scope, options,
    ai_engine, config, enable_chaining, enable_chat,
    enable_cvss, enable_attack_chain, enable_autopilot,
    session_mgr, payload_mgr, cve_intel, msf_client, tui_runner,
):
    def _emit(event_type, data):
        if tui_runner:
            tui_runner.emit(event_type, data)

    _emit(AssessmentEvent.STATUS, {"text": "Assessment started"})

    # ── Autopilot mode ─────────────────────────────────────────────────────────
    if enable_autopilot:
        pilot = Autopilot(
            ai_engine=ai_engine,
            module=module,
            assessment=assessment,
            console=console,
            phase_runner=lambda **kw: run_phase(
                tui_runner=tui_runner,
                payload_manager=payload_mgr,
                cve_intel=cve_intel,
                **kw,
            ),
            tui_event_cb=_emit if tui_runner else None,
        )
        result = pilot.run(options)
        _emit(AssessmentEvent.STATUS, {
            "text": f"Autopilot complete — {result.stop_reason} (confidence {result.final_confidence}%)"
        })
        if not tui_runner:
            console.print(Panel(
                f"[bold]Autopilot finished[/bold]\n"
                f"Phases run: {', '.join(result.phases_run)}\n"
                f"Stop reason: {result.stop_reason}\n"
                f"Final confidence: {result.final_confidence}%\n"
                f"Duration: {result.total_duration:.0f}s",
                border_style="magenta", padding=(0, 1),
            ))
    else:
        # ── Manual / standard phase loop ───────────────────────────────────────
        for phase in phases:
            if phase["id"] not in selected_phases:
                continue
            if phase["id"] in completed_phases:
                _emit(AssessmentEvent.STATUS, {"text": f"Skipping (already done): {phase['name']}"})
                continue

            run_phase(
                module=module,
                phase_id=phase["id"],
                phase_name=phase["name"],
                target=target,
                scope=scope,
                options=options,
                ai_engine=ai_engine,
                assessment=assessment,
                enable_chaining=enable_chaining,
                enable_chat=enable_chat,
                tui_runner=tui_runner,
                payload_manager=payload_mgr,
                cve_intel=cve_intel,
            )

            # Checkpoint after each phase
            remaining = [
                p["id"] for p in phases
                if p["id"] in selected_phases and p["id"] != phase["id"]
                and p["id"] not in completed_phases
            ]
            session_mgr.save_checkpoint(
                assessment=assessment,
                completed_phases=completed_phases + [phase["id"]],
                pending_phases=remaining,
                options=options,
            )
            completed_phases.append(phase["id"])
            _emit(AssessmentEvent.STATUS, {"text": f"Checkpoint saved after: {phase['name']}"})

    assessment.end_time = time.time()

    # ── CVE enrichment of findings ─────────────────────────────────────────────
    if cve_intel and assessment.findings:
        try:
            enriched = cve_intel.enrich_findings(assessment.findings)
            if enriched and not tui_runner:
                print_status(f"CVE intel enriched {enriched} finding(s).", "info")
        except Exception:
            pass

    # ── CVSS Scoring ───────────────────────────────────────────────────────────
    if enable_cvss and assessment.findings:
        _emit(AssessmentEvent.STATUS, {"text": "Running CVSS v3.1 scoring..."})
        if not tui_runner:
            print_separator("CVSS v3.1 SCORING", style="yellow")
        unscored = [f for f in assessment.findings if f.cvss_score is None]
        if unscored:
            if not tui_runner:
                console.print(f"[dim]Scoring {len(unscored)} finding(s) via AI...[/dim]\n")
            scored = score_all_findings(
                ai_engine=ai_engine,
                findings=assessment.findings,
                system_prompt=module.system_prompt,
                console=console,
            )
            for f in assessment.findings:
                if f.cvss_score is not None:
                    _emit(AssessmentEvent.CVSS_SCORED, {
                        "title": f.title, "score": f.cvss_score, "vector": f.cvss_vector
                    })
            if not tui_runner:
                print_status(f"CVSS scores assigned to {scored} finding(s).", "success")

    # ── AI Exploit Writer ──────────────────────────────────────────────────────
    if config.get("exploit_auto_generate", True) and assessment.findings:
        _emit(AssessmentEvent.STATUS, {"text": "Generating PoC exploits..."})
        ew = ExploitWriter(
            ai_engine=ai_engine,
            console=console if not tui_runner else None,
        )
        min_sev = config.get("exploit_min_severity", "high")
        exploit_results = ew.write_for_session(assessment, target, min_severity=min_sev)
        if exploit_results:
            saved = [r for r in exploit_results if r.path]
            _emit(AssessmentEvent.STATUS, {
                "text": f"PoC exploits: {len(saved)} generated"
            })

    # ── Nuclei template generation ─────────────────────────────────────────────
    if config.get("nuclei_auto_generate") and assessment.findings:
        _emit(AssessmentEvent.STATUS, {"text": "Generating Nuclei templates..."})
        nuclei_gen = NucleiGenerator(ai_engine=ai_engine, console=console if not tui_runner else None)
        min_sev = config.get("nuclei_min_severity", "medium")
        paths = nuclei_gen.generate_for_all_findings(assessment.findings, target, min_sev)
        if paths:
            _emit(AssessmentEvent.STATUS, {"text": f"Generated {len(paths)} Nuclei template(s)"})
            if not tui_runner:
                print_status(f"Nuclei templates: {len(paths)} generated.", "success")

    # ── Attack Chain Builder ───────────────────────────────────────────────────
    chain = None
    if enable_attack_chain and assessment.findings:
        _emit(AssessmentEvent.STATUS, {"text": "Building attack chain..."})
        chain = build_attack_chain(
            assessment=assessment,
            module_name=mod_info.get("name", module_id),
            ai_engine=ai_engine,
            console=console,
            module_system_prompt=module.system_prompt,
        )
        if chain and not chain.error:
            assessment.attack_chain = chain_to_dict(chain)

    # ── Metasploit: suggest exploits for critical/high findings ───────────────
    if msf_client and assessment.findings:
        crit_high = [f for f in assessment.findings if f.severity in ("critical", "high")]
        for finding in crit_high[:3]:  # limit to top 3 to avoid noise
            try:
                suggestions = msf_client.suggest_exploits_for_finding(ai_engine, finding)
                if suggestions:
                    _emit(AssessmentEvent.MSF_SESSION, {
                        "finding": finding.title,
                        "modules": [s.get("full_name") for s in suggestions[:3]],
                    })
            except Exception:
                pass

    # ── Final Summary ──────────────────────────────────────────────────────────
    counts  = assessment.severity_counts()
    total   = len(assessment.findings)
    duration = assessment.end_time - assessment.start_time

    if not tui_runner:
        print_separator("ASSESSMENT COMPLETE", style="green")
        console.print(
            f"\n[bold]Findings:[/bold]  "
            f"[bold red]Critical: {counts['critical']}[/bold red]  "
            f"[red]High: {counts['high']}[/red]  "
            f"[yellow]Medium: {counts['medium']}[/yellow]  "
            f"[blue]Low: {counts['low']}[/blue]  "
            f"[cyan]Info: {counts['info']}[/cyan]  "
            f"[dim]({total} total · {duration:.0f}s)[/dim]\n"
        )
        if assessment.findings:
            display_findings_summary(assessment.findings)

    _emit(AssessmentEvent.COMPLETE, {
        "counts": counts, "total": total, "duration": duration
    })

    session_file = assessment.save()
    if not tui_runner:
        print_status(f"Session saved: {session_file}", "success")

    # ── Report generation ──────────────────────────────────────────────────────
    if not tui_runner:
        formats = prompt_report_options()
        generated: dict[str, Path] = {}

        with console.status("  Generating reports…"):
            if formats.get("html_tech"):
                generated["Technical HTML"] = generate_html_report(assessment)
            if formats.get("html_exec"):
                generated["Executive HTML"] = generate_executive_report(assessment)
            if formats.get("json"):
                generated["JSON"] = generate_json_report(assessment)
            for kind, label in (("tech", "Technical PDF"), ("exec", "Executive PDF")):
                if formats.get(f"pdf_{kind}"):
                    try:
                        generated[label] = generate_pdf_report(assessment, report_type=kind.replace("tech","technical").replace("exec","executive"))
                    except RuntimeError as e:
                        print_status(str(e), "warning")
                    except Exception as e:
                        print_status(f"PDF failed: {e}", "warning")

        console.print()
        first_html = None
        for label, path in generated.items():
            print_status(f"{label}: [bold]{path.name}[/bold]", "success")
            if not first_html and path.suffix == ".html":
                first_html = path

        if first_html:
            try:
                import subprocess
                subprocess.Popen(["xdg-open", str(first_html)], stderr=subprocess.DEVNULL)
            except Exception:
                pass
    else:
        # Auto-generate both HTML formats when TUI is active
        try:
            report_path = generate_html_report(assessment)
            exec_path   = generate_executive_report(assessment)
            _emit(AssessmentEvent.STATUS, {"text": f"Reports saved: {report_path.name} · {exec_path.name}"})
        except Exception as e:
            _emit(AssessmentEvent.ERROR, {"text": f"Report generation failed: {e}"})

    console.print()


# ── CLI ────────────────────────────────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        description="Dronacharya — AI-powered red team copilot",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  python3 copilot.py                                              # REPL (default)
  python3 copilot.py --module asm --target example.com           # headless run
  python3 copilot.py --module web_vapt --target https://x.com --autopilot
  python3 copilot.py --resume <session_id>
  python3 copilot.py --no-repl --module network_vapt --target 192.168.1.0/24
  python3 copilot.py --configure
""",
    )
    parser.add_argument("--module",       choices=list(MODULE_REGISTRY.keys()))
    parser.add_argument("--target")
    parser.add_argument("--scope",        default="")
    parser.add_argument("--all-phases",   action="store_true")
    parser.add_argument("--configure",    action="store_true")
    parser.add_argument("--list-modules", action="store_true")
    parser.add_argument("--list-sessions",action="store_true")
    parser.add_argument("--resume",       metavar="SESSION_ID")
    parser.add_argument("--autopilot",    action="store_true")
    parser.add_argument("--no-repl",      action="store_true",   help="Use old menu flow instead of REPL")
    parser.add_argument("--tui",          action="store_true")
    parser.add_argument("--no-tui",       action="store_true")
    parser.add_argument("--msf",          action="store_true")
    parser.add_argument("--no-chat",      action="store_true")
    parser.add_argument("--no-chain",     action="store_true")
    parser.add_argument("--no-cvss",      action="store_true")
    parser.add_argument("--no-attack-chain", action="store_true")
    return parser.parse_args()


def main():
    args   = parse_args()
    config = load_config()

    if args.msf:  config["msf_enabled"] = True
    if args.tui:  config["use_tui"]     = True
    if args.no_tui: config["use_tui"]   = False

    # ── Quick list utilities ───────────────────────────────────────────────────
    if args.list_modules:
        for mid, mod in ASSESSMENT_MODULES.items():
            console.print(f"  [dim]{mid:20}[/dim]  {mod['icon']}  {mod['name']}")
        return

    if args.list_sessions:
        sm       = SessionManager()
        sessions = sm.list_sessions()
        if not sessions:
            console.print("  [dim]no saved sessions[/dim]")
        else:
            for s in sessions:
                console.print(
                    f"  [cyan]{s.get('session_id','?')[:22]}[/cyan]"
                    f"  {s.get('module_id','?'):14}"
                    f"  [dim]{s.get('target','?')}[/dim]"
                    f"  {s.get('finding_count',0)} finds"
                )
        return

    if args.configure:
        configure_ai(config)
        return

    # ── Headless / scripted run ────────────────────────────────────────────────
    if (args.module and args.target) or args.resume:
        if not config.get("api_key"):
            print_status("no API key — run: python3 copilot.py --configure", "error")
            sys.exit(1)

        phases    = None
        module_id = args.module
        if args.all_phases and module_id:
            phases = [p["id"] for p in MODULE_REGISTRY[module_id].PHASES]

        run_assessment(
            module_id=module_id or "",
            config=config,
            target=args.target,
            scope=args.scope,
            selected_phases=phases,
            enable_chat=not args.no_chat,
            enable_chaining=not args.no_chain,
            enable_cvss=not args.no_cvss,
            enable_attack_chain=not args.no_attack_chain,
            enable_autopilot=args.autopilot,
            enable_tui=config.get("use_tui", True) and not args.no_tui,
            resume_session_id=args.resume,
        )
        return

    # ── Default: REPL ─────────────────────────────────────────────────────────
    if not args.no_repl:
        if not config.get("api_key"):
            print_banner()
            console.print("  [dim]no API key configured — running setup[/dim]\n")
            config = configure_ai(config)
            console.print()
        launch_repl(config)
        return

    # ── Fallback: old menu-driven flow (--no-repl) ─────────────────────────────
    print_banner()

    if not config.get("api_key"):
        console.print("  [dim]first run — configure your AI provider[/dim]\n")
        config = configure_ai(config)
        console.print()
        print_banner()

    enable_chaining  = Confirm.ask("  tool chaining?",  default=True)
    enable_chat      = Confirm.ask("  phase chat?",      default=True)
    enable_cvss      = Confirm.ask("  CVSS scoring?",    default=True)
    enable_ac        = Confirm.ask("  attack chain?",    default=True)
    enable_autopilot = Confirm.ask("  autopilot mode?",  default=False)
    use_tui          = Confirm.ask("  Textual TUI?",     default=config.get("use_tui", True))
    console.print()

    while True:
        choice = module_selection_menu()

        if choice is None:
            console.print("\n  [dim]goodbye[/dim]\n")
            break
        elif choice == "configure":
            config = configure_ai(config)
        elif choice == "help":
            show_help()
        elif choice == "sessions":
            sm = SessionManager()
            for s in sm.list_sessions()[:5]:
                console.print(
                    f"  [cyan]{s.get('session_id','?')[:20]}[/cyan]  "
                    f"{s.get('module_id','?')}  [dim]{s.get('target','?')}[/dim]"
                )
            sid = Prompt.ask("  resume ID (blank to skip)", default="")
            if sid:
                run_assessment("", config, resume_session_id=sid.strip(), enable_tui=use_tui)
        elif choice == "retry":
            continue
        elif choice in MODULE_REGISTRY:
            if not config.get("api_key"):
                print_status("no API key — configure first", "error")
                continue
            run_assessment(
                choice, config,
                enable_chaining=enable_chaining,
                enable_chat=enable_chat,
                enable_cvss=enable_cvss,
                enable_attack_chain=enable_ac,
                enable_autopilot=enable_autopilot,
                enable_tui=use_tui,
            )
            if not Confirm.ask("\n  run another?", default=True):
                console.print("\n  [dim]goodbye[/dim]\n")
                break
        else:
            print_status("unknown selection", "warning")


if __name__ == "__main__":
    main()
