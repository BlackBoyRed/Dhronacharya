"""
Session Manager — Resume & Checkpointing
──────────────────────────────────────────
Saves a complete checkpoint after every phase so that interrupted
assessments can be resumed from exactly where they left off.

Checkpoint format (JSON):
  {
    "session_id": "web_vapt_example.com_1720000000",
    "module_id": "web_vapt",
    "target": "https://example.com",
    "scope": "",
    "start_time": 1720000000.0,
    "completed_phases": ["recon_mapping", "authentication"],
    "pending_phases": ["injection", "xss_csrf", "ai_synthesis"],
    "findings": [...],
    "tool_outputs": {...},
    "ai_analysis": [...],
    "attack_chain": null,
    "notes": "",
    "checkpoint_time": 1720001234.5,
    "version": 3
  }

Usage:
    sm = SessionManager()
    sm.save_checkpoint(assessment, completed_phases, pending_phases)
    cp = sm.load_checkpoint("web_vapt_example.com_1720000000")
    sessions = sm.list_sessions()
"""

from __future__ import annotations

import json
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

from config.settings import SESSIONS_DIR
from modules.base import AssessmentSession, Finding

CHECKPOINT_VERSION = 3


class SessionManager:

    def __init__(self):
        SESSIONS_DIR.mkdir(parents=True, exist_ok=True)

    # ── Save ───────────────────────────────────────────────────────────────────

    def save_checkpoint(
        self,
        assessment: AssessmentSession,
        completed_phases: list[str],
        pending_phases: list[str],
        options: dict = None,
    ) -> Path:
        """Persist a checkpoint after a phase completes."""
        sid = self._session_id(assessment)
        path = SESSIONS_DIR / f"{sid}.checkpoint.json"

        data = {
            "version": CHECKPOINT_VERSION,
            "session_id": sid,
            "module_id": assessment.module_id,
            "target": assessment.target,
            "scope": assessment.scope,
            "start_time": assessment.start_time,
            "end_time": assessment.end_time,
            "completed_phases": completed_phases,
            "pending_phases": pending_phases,
            "options": options or {},
            "findings": [self._finding_to_dict(f) for f in assessment.findings],
            "tool_outputs": assessment.tool_outputs,
            "ai_analysis": assessment.ai_analysis,
            "attack_chain": assessment.attack_chain,
            "notes": assessment.notes,
            "checkpoint_time": time.time(),
        }
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return path

    # ── Load ───────────────────────────────────────────────────────────────────

    def load_checkpoint(self, session_id: str) -> Optional[dict]:
        """Load a checkpoint by session ID. Returns raw dict or None."""
        path = SESSIONS_DIR / f"{session_id}.checkpoint.json"
        if not path.exists():
            # Try without the .checkpoint suffix
            for p in SESSIONS_DIR.glob(f"{session_id}*.json"):
                path = p
                break
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def restore_session(self, checkpoint: dict) -> tuple[AssessmentSession, list[str], list[str], dict]:
        """
        Reconstruct an AssessmentSession from a checkpoint dict.
        Returns (session, completed_phases, pending_phases, options).
        """
        findings = [
            self._dict_to_finding(f) for f in checkpoint.get("findings", [])
        ]

        session = AssessmentSession(
            module_id=checkpoint["module_id"],
            target=checkpoint["target"],
            scope=checkpoint.get("scope", ""),
            start_time=checkpoint["start_time"],
            end_time=checkpoint.get("end_time"),
        )
        session.findings = findings
        session.tool_outputs = checkpoint.get("tool_outputs", {})
        session.ai_analysis = checkpoint.get("ai_analysis", [])
        session.attack_chain = checkpoint.get("attack_chain")
        session.notes = checkpoint.get("notes", "")

        return (
            session,
            checkpoint.get("completed_phases", []),
            checkpoint.get("pending_phases", []),
            checkpoint.get("options", {}),
        )

    # ── List ───────────────────────────────────────────────────────────────────

    def list_sessions(self, module_filter: str = "") -> list[dict]:
        """List all saved checkpoints, newest first."""
        checkpoints = []
        for p in sorted(SESSIONS_DIR.glob("*.checkpoint.json"), key=lambda x: x.stat().st_mtime, reverse=True):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if module_filter and data.get("module_id") != module_filter:
                    continue
                completed = data.get("completed_phases", [])
                pending   = data.get("pending_phases", [])
                checkpoints.append({
                    "session_id":       data.get("session_id", p.stem),
                    "module_id":        data.get("module_id", ""),
                    "target":           data.get("target", ""),
                    "completed_phases": len(completed),
                    "pending_phases":   len(pending),
                    "findings":         len(data.get("findings", [])),
                    "checkpoint_time":  data.get("checkpoint_time", 0),
                    "checkpoint_dt":    datetime.fromtimestamp(
                        data.get("checkpoint_time", 0)
                    ).strftime("%Y-%m-%d %H:%M"),
                    "path":             str(p),
                    "resumable":        len(pending) > 0,
                })
            except Exception:
                continue
        return checkpoints

    def delete_checkpoint(self, session_id: str):
        path = SESSIONS_DIR / f"{session_id}.checkpoint.json"
        if path.exists():
            path.unlink()

    # ── Helpers ─────────────────────────────────────────────────────────────────

    @staticmethod
    def _session_id(assessment: AssessmentSession) -> str:
        safe = assessment.target.replace("://", "_").replace("/", "_").replace(":", "_")
        return f"{assessment.module_id}_{safe}_{int(assessment.start_time)}"

    @staticmethod
    def _finding_to_dict(f: Finding) -> dict:
        return {
            "title": f.title, "severity": f.severity, "description": f.description,
            "evidence": f.evidence, "recommendation": f.recommendation,
            "cvss_score": f.cvss_score, "cvss_vector": f.cvss_vector,
            "cvss_rationale": f.cvss_rationale, "cve": f.cve,
            "tags": f.tags, "tool": f.tool,
        }

    @staticmethod
    def _dict_to_finding(d: dict) -> Finding:
        return Finding(
            title=d.get("title", ""), severity=d.get("severity", "info"),
            description=d.get("description", ""), evidence=d.get("evidence", ""),
            recommendation=d.get("recommendation", ""), cvss_score=d.get("cvss_score"),
            cvss_vector=d.get("cvss_vector"), cvss_rationale=d.get("cvss_rationale"),
            cve=d.get("cve"), tags=d.get("tags", []), tool=d.get("tool", ""),
        )
