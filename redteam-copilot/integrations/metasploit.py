"""
Metasploit RPC Integration
───────────────────────────
Connects to a running msfrpcd over HTTP/MSGPACK and provides:
  • Module search by CVE / service / keyword
  • Exploit execution with live session monitoring
  • Session interaction (shell, meterpreter)
  • AI-guided exploit selection based on findings

Start msfrpcd:
    msfrpcd -P password -S -a 127.0.0.1
Or via msfconsole:
    load msgrpc Pass=password ServerHost=127.0.0.1

Default: host=127.0.0.1, port=55553, ssl=False
"""

from __future__ import annotations

import time
import json
from typing import Optional, Any
from dataclasses import dataclass, field

import httpx


# ── Data structures ────────────────────────────────────────────────────────────

@dataclass
class MSFModule:
    fullname: str          # exploit/multi/handler
    name: str
    rank: str              # excellent / great / good / normal / average / low
    description: str
    references: list[str] = field(default_factory=list)   # CVE-XXXX-YYYY, EDB-XXXXX
    platform: str = ""
    arch: str = ""


@dataclass
class MSFSession:
    session_id: str
    session_type: str      # shell / meterpreter
    tunnel_peer: str
    via_exploit: str
    info: str = ""
    opened_at: float = field(default_factory=time.time)


@dataclass
class ExploitResult:
    module: str
    target: str
    success: bool
    session: Optional[MSFSession] = None
    output: str = ""
    error: str = ""
    duration: float = 0.0


# ── MSFRPC client ──────────────────────────────────────────────────────────────

class MetasploitClient:
    """
    Thin MSFRPC HTTP client.
    Uses JSON encoding (simpler than msgpack; works with msfrpcd --json).
    Falls back gracefully when msfrpcd is not running.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 55553,
        password: str = "password",
        ssl: bool = False,
        timeout: int = 30,
    ):
        scheme = "https" if ssl else "http"
        self.base_url = f"{scheme}://{host}:{port}/api/1.0"
        self.password = password
        self.timeout = timeout
        self._token: Optional[str] = None
        self._client = httpx.Client(timeout=timeout, verify=False)

    # ── Auth ────────────────────────────────────────────────────────────────────

    def login(self) -> tuple[bool, str]:
        try:
            r = self._rpc("auth.login", [self.password])
            if r.get("result") == "success":
                self._token = r["token"]
                return True, f"Connected to msfrpcd (token: {self._token[:8]}...)"
            return False, r.get("error_message", "Login failed")
        except httpx.ConnectError:
            return False, f"Cannot reach msfrpcd at {self.base_url} — run: msfrpcd -P {self.password} -S -a 127.0.0.1"
        except Exception as e:
            return False, str(e)

    def logout(self):
        if self._token:
            try:
                self._rpc("auth.logout", [self._token])
            except Exception:
                pass
            self._token = None
        self._client.close()

    @property
    def connected(self) -> bool:
        return self._token is not None

    # ── Module operations ───────────────────────────────────────────────────────

    def search_modules(self, query: str, module_type: str = "exploit") -> list[MSFModule]:
        """Search for modules matching a keyword, CVE, or service name."""
        self._ensure_auth()
        try:
            r = self._rpc("module.search", [query])
            modules = []
            for m in r.get("modules", []):
                if module_type and not m.get("type", "").startswith(module_type):
                    continue
                modules.append(MSFModule(
                    fullname=m.get("fullname", ""),
                    name=m.get("name", ""),
                    rank=m.get("rank", ""),
                    description=m.get("description", ""),
                    references=m.get("references", []),
                    platform=m.get("platform", ""),
                    arch=m.get("arch", ""),
                ))
            return modules
        except Exception as e:
            return []

    def search_by_cve(self, cve: str) -> list[MSFModule]:
        """Find exploit modules for a specific CVE."""
        return self.search_modules(cve.upper(), module_type="exploit")

    def search_by_service(self, service: str, port: int = 0) -> list[MSFModule]:
        """Find modules for a service name (e.g. 'smb', 'http', 'ssh')."""
        results = self.search_modules(service, module_type="exploit")
        if port:
            # Prefer modules that mention the port
            results.sort(
                key=lambda m: 0 if str(port) in m.description else 1
            )
        return results

    def get_module_info(self, fullname: str) -> dict:
        """Get detailed info including options for a module."""
        self._ensure_auth()
        try:
            parts = fullname.split("/", 1)
            mtype = parts[0] if len(parts) > 1 else "exploit"
            mname = parts[1] if len(parts) > 1 else fullname
            return self._rpc("module.info", [mtype, mname])
        except Exception:
            return {}

    def get_module_options(self, fullname: str) -> dict:
        """Return the options dict for a module."""
        self._ensure_auth()
        try:
            parts = fullname.split("/", 1)
            mtype = parts[0] if len(parts) > 1 else "exploit"
            mname = parts[1] if len(parts) > 1 else fullname
            return self._rpc("module.options", [mtype, mname])
        except Exception:
            return {}

    # ── Console execution ───────────────────────────────────────────────────────

    def run_exploit(
        self,
        module_fullname: str,
        options: dict,
        payload: str = "",
        timeout: int = 60,
        output_callback=None,
    ) -> ExploitResult:
        """
        Execute an exploit module via msfconsole RPC.
        Creates a console, runs the commands, waits for output.
        """
        self._ensure_auth()
        start = time.time()

        try:
            # Create a console
            cid = self._rpc("console.create", [])["id"]

            # Build commands
            cmds = [
                f"use {module_fullname}",
                *[f"set {k} {v}" for k, v in options.items()],
            ]
            if payload:
                cmds.append(f"set PAYLOAD {payload}")
            cmds.append("run -j")

            commands_str = "\n".join(cmds) + "\n"
            self._rpc("console.write", [cid, commands_str])

            # Collect output
            full_output = ""
            deadline = time.time() + timeout
            session_id = None

            while time.time() < deadline:
                time.sleep(1)
                r = self._rpc("console.read", [cid])
                chunk = r.get("data", "")
                if chunk:
                    full_output += chunk
                    if output_callback:
                        output_callback(chunk)
                    # Check for session opened
                    if "session" in chunk.lower() and "opened" in chunk.lower():
                        # Parse session ID
                        import re
                        m = re.search(r"session (\d+) opened", chunk, re.IGNORECASE)
                        if m:
                            session_id = m.group(1)
                            break
                if not r.get("busy", True) and full_output:
                    break

            self._rpc("console.destroy", [cid])

            session = None
            if session_id:
                sessions = self.list_sessions()
                session = sessions.get(session_id)

            return ExploitResult(
                module=module_fullname,
                target=options.get("RHOSTS", options.get("RHOST", "unknown")),
                success=session_id is not None,
                session=session,
                output=full_output,
                duration=time.time() - start,
            )

        except Exception as e:
            return ExploitResult(
                module=module_fullname,
                target="",
                success=False,
                error=str(e),
                duration=time.time() - start,
            )

    # ── Session management ──────────────────────────────────────────────────────

    def list_sessions(self) -> dict[str, MSFSession]:
        """Return all open sessions keyed by session ID."""
        self._ensure_auth()
        try:
            r = self._rpc("session.list", [])
            sessions = {}
            for sid, info in r.items():
                sessions[str(sid)] = MSFSession(
                    session_id=str(sid),
                    session_type=info.get("type", "shell"),
                    tunnel_peer=info.get("tunnel_peer", ""),
                    via_exploit=info.get("via_exploit", ""),
                    info=info.get("info", ""),
                )
            return sessions
        except Exception:
            return {}

    def run_session_command(self, session_id: str, command: str, timeout: int = 15) -> str:
        """Run a command in an existing shell/meterpreter session."""
        self._ensure_auth()
        try:
            self._rpc("session.shell_write", [session_id, command + "\n"])
            time.sleep(1)
            output = ""
            deadline = time.time() + timeout
            while time.time() < deadline:
                r = self._rpc("session.shell_read", [session_id, 65535])
                chunk = r.get("data", "")
                output += chunk
                if not chunk:
                    break
                time.sleep(0.5)
            return output
        except Exception as e:
            return f"Error: {e}"

    def kill_session(self, session_id: str):
        self._ensure_auth()
        try:
            self._rpc("session.stop", [session_id])
        except Exception:
            pass

    # ── AI-guided exploit selection ─────────────────────────────────────────────

    def suggest_exploits_for_finding(
        self, ai_engine, finding, system_prompt: str
    ) -> list[MSFModule]:
        """
        Ask the AI which MSF module to use for a finding, then search for it.
        Returns a ranked list of modules.
        """
        from ai_engine import AISession

        prompt = f"""Given this security finding, suggest the most appropriate Metasploit module.

Finding: {finding.title}
Severity: {finding.severity}
Description: {finding.description}
CVE: {finding.cve or 'N/A'}

Respond with ONLY:
MSF_MODULE: <module name or CVE or search keyword>
MSF_PAYLOAD: <suggested payload, e.g. linux/x64/meterpreter/reverse_tcp>
MSF_NOTES: <one sentence on why this module>"""

        sess = AISession(
            provider=ai_engine.provider_id,
            model=ai_engine.model,
            system_prompt=system_prompt,
        )
        sess.add_user(prompt)

        try:
            response = ai_engine.chat(sess)
            import re
            mod_match = re.search(r"MSF_MODULE:\s*(.+)", response)
            if mod_match:
                keyword = mod_match.group(1).strip()
                return self.search_modules(keyword)
        except Exception:
            pass

        if finding.cve:
            return self.search_by_cve(finding.cve)
        return []

    # ── Internal ─────────────────────────────────────────────────────────────────

    def _rpc(self, method: str, params: list) -> Any:
        payload = {"method": method, "params": params}
        if self._token and method != "auth.login":
            payload["params"] = [self._token] + params
        r = self._client.post(
            f"{self.base_url}/",
            json=payload,
            headers={"Content-Type": "application/json"},
        )
        r.raise_for_status()
        return r.json()

    def _ensure_auth(self):
        if not self._token:
            ok, msg = self.login()
            if not ok:
                raise ConnectionError(msg)

    def __enter__(self):
        self.login()
        return self

    def __exit__(self, *_):
        self.logout()


# ── Convenience: auto-exploit a finding ────────────────────────────────────────

def auto_exploit_finding(
    client: MetasploitClient,
    finding,
    target_ip: str,
    ai_engine=None,
    system_prompt: str = "",
    console=None,
) -> Optional[ExploitResult]:
    """
    High-level helper: search for modules, pick the best rank, run it.
    Returns ExploitResult or None if no suitable module found.
    """
    if ai_engine:
        modules = client.suggest_exploits_for_finding(ai_engine, finding, system_prompt)
    elif finding.cve:
        modules = client.search_by_cve(finding.cve)
    else:
        return None

    if not modules:
        return None

    RANK_ORDER = ["excellent", "great", "good", "normal", "average", "low", "manual"]
    modules.sort(key=lambda m: RANK_ORDER.index(m.rank.lower()) if m.rank.lower() in RANK_ORDER else 99)
    best = modules[0]

    if console:
        console.print(f"  [cyan]MSF:[/cyan] Using [bold]{best.fullname}[/bold] (rank: {best.rank})")

    options = {"RHOSTS": target_ip, "RHOST": target_ip}

    def on_output(chunk):
        if console:
            for line in chunk.splitlines():
                if line.strip():
                    console.print(f"  [dim]{line}[/dim]")

    return client.run_exploit(best.fullname, options, output_callback=on_output)
