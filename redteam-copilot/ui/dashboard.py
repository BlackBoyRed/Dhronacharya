"""
Dronacharya — console utilities (non-TUI fallback mode).
Plain, minimal output: no ASCII art, no heavy borders, no emoji noise.
Matches the aesthetic of the REPL — left-aligned text, dim separators,
single cyan accent.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.live import Live
from rich.prompt import Confirm, Prompt
from rich.rule import Rule
from rich.syntax import Syntax
from rich.text import Text
from rich import box
from rich.table import Table

from config.settings import (
    ASSESSMENT_MODULES, PROVIDERS, SEVERITY_ORDER,
    load_config, save_config,
)

console = Console()


# ── Banner ─────────────────────────────────────────────────────────────────────

def print_banner():
    console.print()
    console.print(
        "  [bold #3d5a80]dronacharya[/bold #3d5a80]"
        "  [dim]·  find the weakness · expose it · harden it[/dim]"
    )
    console.print("  [dim]v3.1  —  authorized security testing only[/dim]")
    console.print()


# ── Primitives ─────────────────────────────────────────────────────────────────

def print_separator(title: str = "", style: str = "dim"):
    console.print()
    if title:
        console.print(Rule(f" {title} ", style=style, align="left"))
    else:
        console.print(Rule(style=style))
    console.print()


def print_status(message: str, status: str = "info"):
    marker, color = {
        "info":    ("·", ""),
        "success": ("✓", "green"),
        "warning": ("!", "yellow"),
        "error":   ("✗", "red"),
        "running": ("…", "cyan"),
    }.get(status, ("·", ""))
    icon = f"[{color}]{marker}[/{color}]" if color else marker
    msg  = f"[{color}]{message}[/{color}]" if color else message
    console.print(f"  {icon}  {msg}")


def print_finding(title: str, severity: str, description: str = "", tool: str = ""):
    color = _sev_color(severity)
    badge = f"[{color}]{severity.upper()[:4]}[/{color}]"
    console.print(f"  {badge}  {title}  [dim]{f'({tool})' if tool else ''}[/dim]")
    if description:
        console.print(f"        [dim]{description[:110]}[/dim]")


def _sev_color(sev: str) -> str:
    return {
        "critical": "bold red", "high": "red",
        "medium": "yellow", "low": "blue", "info": "cyan",
    }.get(sev.lower(), "white")


# ── Module selection ───────────────────────────────────────────────────────────

def module_selection_menu() -> Optional[str]:
    console.print()
    console.print(Rule(style="dim"))
    console.print()

    module_ids = list(ASSESSMENT_MODULES.keys())
    for i, mid in enumerate(module_ids, 1):
        m = ASSESSMENT_MODULES[mid]
        console.print(
            f"  [dim]{i:2}[/dim]  {m['icon']}  [bold]{m['name']}[/bold]"
            f"  [dim]{m['description']}[/dim]"
        )

    console.print()
    console.print("  [dim] C  configure AI    S  sessions    H  help    Q  quit[/dim]")
    console.print()

    raw = Prompt.ask("[cyan]>[/cyan]", default="Q").strip().upper()

    if raw == "Q":  return None
    if raw == "C":  return "configure"
    if raw == "H":  return "help"
    if raw == "S":  return "sessions"
    try:
        idx = int(raw) - 1
        if 0 <= idx < len(module_ids):
            return module_ids[idx]
    except ValueError:
        pass

    console.print("  [dim]unknown choice[/dim]")
    return "retry"


# ── AI configuration ───────────────────────────────────────────────────────────

def configure_ai(config: dict) -> dict:
    console.print()
    console.print(Rule(" configure AI provider ", style="cyan", align="left"))
    console.print()

    providers = list(PROVIDERS.keys())
    for i, pid in enumerate(providers, 1):
        p   = PROVIDERS[pid]
        cur = "  [green]← current[/green]" if pid == config.get("ai_provider") else ""
        console.print(f"  [dim]{i}[/dim]  [bold]{p['name']}[/bold]  [dim]{p['default_model']}[/dim]{cur}")

    console.print()
    choice = Prompt.ask("[cyan]provider[/cyan]", default="1")
    try:
        provider_id = providers[int(choice) - 1]
    except (ValueError, IndexError):
        provider_id = config.get("ai_provider", "anthropic")

    config["ai_provider"] = provider_id
    provider = PROVIDERS[provider_id]
    console.print(f"  [dim]→ {provider['name']}[/dim]\n")

    # Model
    if provider["models"]:
        for i, m in enumerate(provider["models"], 1):
            console.print(f"  [dim]{i}[/dim]  {m}")
        console.print()
        m_choice = Prompt.ask("[cyan]model[/cyan]", default=provider["default_model"])
        try:
            midx = int(m_choice) - 1
            if 0 <= midx < len(provider["models"]):
                m_choice = provider["models"][midx]
        except ValueError:
            pass
        config["ai_model"] = m_choice
    else:
        config["ai_model"] = Prompt.ask("[cyan]model name[/cyan]", default="")

    # Credentials
    if provider_id == "ollama":
        config["api_key"]      = "ollama"
        config["api_base_url"] = Prompt.ask(
            "[cyan]ollama URL[/cyan]", default="http://localhost:11434/v1"
        )
    elif provider_id == "custom":
        config["api_base_url"] = Prompt.ask("[cyan]base URL[/cyan]", default="")
        config["api_key"]      = Prompt.ask("[cyan]API key[/cyan]", default="", password=True)
    else:
        config["api_base_url"] = ""
        key = Prompt.ask("[cyan]API key[/cyan]", default="", password=True)
        if key:
            config["api_key"] = key

    save_config(config)
    print_status("saved", "success")

    if Confirm.ask("\n  test connection?", default=True):
        from ai_engine import AIEngine
        engine = AIEngine(config)
        with console.status("  connecting…"):
            ok, msg = engine.test_connection()
        print_status(msg, "success" if ok else "error")

    console.print()
    return config


# ── Help ───────────────────────────────────────────────────────────────────────

def show_help():
    console.print()
    console.print(Rule(" help ", style="cyan", align="left"))
    console.print("""
  [bold]Engagement modules[/bold]
    asm               attack surface — subdomains, ports, exposure
    web_vapt          web app — OWASP Top 10, injections, auth
    api_vapt          REST/GraphQL — BOLA, JWT, mass assignment
    mobile_vapt       Android/iOS — static + dynamic analysis
    network_vapt      network — service exploitation, credentials
    cloud_security    AWS/Azure/GCP — misconfigurations, IAM
    ad_assessment     Active Directory — Kerberoasting, BloodHound
    social_engineering  OSINT, phishing prep

  [bold]CLI flags[/bold]
    --autopilot       AI drives the entire assessment
    --resume <id>     continue from checkpoint
    --no-tui          plain console output
    --msf             enable Metasploit RPC

  [bold]Reports[/bold]
    html              full technical report (dark-themed)
    executive         management summary — risk narrative, priorities
    pdf               both formats (requires: pip install weasyprint)
    json              machine-readable export

  [bold]Output paths[/bold]
    reports           ~/.dronacharya/reports/
    exploits          ~/.dronacharya/exploits/
    sessions          ~/.dronacharya/sessions/
    nuclei templates  ~/.dronacharya/nuclei_templates/
""")
    Prompt.ask("  [dim]enter to continue[/dim]", default="")


# ── Target input ───────────────────────────────────────────────────────────────

def get_target_info(module_name: str) -> tuple[str, str, dict]:
    console.print()
    console.print(Rule(f" target — {module_name.replace('_',' ')} ", style="green", align="left"))
    console.print()

    target = Prompt.ask("  [cyan]target[/cyan]").strip()
    scope  = Prompt.ask("  [cyan]scope[/cyan]   (optional)", default="").strip()
    options: dict = {}

    if "mobile" in module_name:
        options["apk_path"] = Prompt.ask("  apk / ipa path", default=target)

    if "network" in module_name or "ad" in module_name:
        if Confirm.ask("  add credentials?", default=False):
            options["user"]     = Prompt.ask("  username", default="")
            options["password"] = Prompt.ask("  password", default="", password=True)
            if "ad" in module_name:
                options["domain"] = Prompt.ask("  domain",  default=target)
                options["dc_ip"]  = Prompt.ask("  DC IP",   default="")

    if "cloud" in module_name:
        options["cloud_provider"] = Prompt.ask(
            "  cloud provider", choices=["aws","azure","gcp","all"], default="aws"
        )

    console.print()
    return target, scope, options


# ── Phase selection ────────────────────────────────────────────────────────────

def phase_selection_menu(phases: list[dict]) -> list[str]:
    console.print()
    console.print(Rule(" phases ", style="yellow", align="left"))
    console.print()

    for i, p in enumerate(phases, 1):
        console.print(
            f"  [dim]{i:2}[/dim]  [bold]{p['name']}[/bold]"
            f"  [dim]{p['description']}[/dim]"
        )

    console.print()
    raw = Prompt.ask(
        "  [cyan]select[/cyan]  (1,2,3  or  [bold]all[/bold])",
        default="all",
    ).strip().lower()

    ids = [p["id"] for p in phases]
    if raw in ("all", "a", ""):
        return ids

    selected = []
    for part in raw.split(","):
        try:
            idx = int(part.strip()) - 1
            if 0 <= idx < len(phases):
                selected.append(phases[idx]["id"])
        except ValueError:
            pass
    return selected or ids


# ── AI streaming ──────────────────────────────────────────────────────────────

def render_ai_response_stream(engine, session_obj, prompt: str, phase: str) -> str:
    from ai_engine import AISession

    sess = AISession(
        provider=engine.provider_id,
        model=engine.model,
        system_prompt=getattr(session_obj, "system_prompt", ""),
    )
    sess.add_user(prompt)
    console.print(f"\n  [dim]{phase.replace('_',' ')} — AI[/dim]\n")

    full = ""
    try:
        with Live(console=console, refresh_per_second=12) as live:
            for chunk in engine.chat_stream(sess):
                full += chunk
                live.update(Text(full, overflow="fold"))
        console.print()
    except KeyboardInterrupt:
        console.print("\n  [dim]interrupted[/dim]")
    return full


# ── Tool output ───────────────────────────────────────────────────────────────

def display_tool_output(tool: str, output: str, max_lines: int = 30):
    lines  = output.strip().splitlines()
    shown  = "\n".join(lines[:max_lines])
    if len(lines) > max_lines:
        shown += f"\n[dim]… {len(lines)-max_lines} more lines[/dim]"
    console.print(f"\n  [dim]$ {tool}[/dim]")
    console.print(shown or "[dim](no output)[/dim]")
    console.print()


# ── Findings summary ──────────────────────────────────────────────────────────

def display_findings_summary(findings: list):
    if not findings:
        return
    console.print()
    sev_sorted = sorted(
        findings,
        key=lambda f: SEVERITY_ORDER.index(f.severity.lower())
        if f.severity.lower() in SEVERITY_ORDER else 99,
    )
    for f in sev_sorted:
        c = _sev_color(f.severity)
        console.print(
            f"  [{c}]{f.severity.upper()[:4]}[/{c}]  {f.title[:70]}"
            f"  [dim]{f.tool or ''}[/dim]"
        )
    console.print()


# ── Report format picker ──────────────────────────────────────────────────────

def prompt_report_options() -> dict:
    console.print()
    console.print(Rule(" export report ", style="cyan", align="left"))
    console.print("""
  [dim]1[/dim]  HTML Technical  — full findings, tools, attack chain
  [dim]2[/dim]  HTML Executive  — risk summary for management
  [dim]3[/dim]  PDF Technical   — requires weasyprint
  [dim]4[/dim]  PDF Executive   — requires weasyprint
  [dim]5[/dim]  JSON            — machine-readable
  [dim]A[/dim]  All of the above
""")
    raw = Prompt.ask(
        "  [cyan]formats[/cyan]  (1,2 … or A)",
        default="1,2",
    ).strip().upper()

    keys = ["html_tech", "html_exec", "pdf_tech", "pdf_exec", "json"]
    if raw == "A":
        return {k: True for k in keys}

    sel = {k: False for k in keys}
    for part in raw.split(","):
        try:
            idx = int(part.strip()) - 1
            if 0 <= idx < len(keys):
                sel[keys[idx]] = True
        except ValueError:
            pass
    return sel
