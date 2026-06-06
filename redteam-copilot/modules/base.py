"""
Base class for all assessment modules.
Each module defines its phases, tools, and AI system prompt.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional
import time
import json
from pathlib import Path

from config.settings import SESSIONS_DIR


@dataclass
class Finding:
    title: str
    severity: str  # critical / high / medium / low / info
    description: str
    evidence: str = ""
    recommendation: str = ""
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None        # e.g. CVSS:3.1/AV:N/AC:L/...
    cvss_rationale: Optional[str] = None     # one-liner from AI
    cve: Optional[str] = None
    tags: list[str] = field(default_factory=list)
    tool: str = ""


@dataclass
class AssessmentSession:
    module_id: str
    target: str
    scope: str = ""
    start_time: float = field(default_factory=time.time)
    end_time: Optional[float] = None
    findings: list[Finding] = field(default_factory=list)
    tool_outputs: dict = field(default_factory=dict)
    ai_analysis: list[dict] = field(default_factory=list)
    attack_chain: Optional[dict] = None      # serialised AttackChain dict
    notes: str = ""

    def add_finding(self, finding: Finding):
        self.findings.append(finding)

    def add_tool_output(self, tool: str, output: str):
        if tool not in self.tool_outputs:
            self.tool_outputs[tool] = []
        self.tool_outputs[tool].append(output)

    def severity_counts(self) -> dict:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            s = f.severity.lower()
            if s in counts:
                counts[s] += 1
        return counts

    def save(self):
        SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
        ts = int(self.start_time)
        fname = SESSIONS_DIR / f"{self.module_id}_{self.target.replace('/', '_')}_{ts}.json"
        data = {
            "module_id": self.module_id,
            "target": self.target,
            "scope": self.scope,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "findings": [vars(f) for f in self.findings],
            "tool_outputs": self.tool_outputs,
            "ai_analysis": self.ai_analysis,
            "attack_chain": self.attack_chain,
            "notes": self.notes,
        }
        with open(fname, "w") as fp:
            json.dump(data, fp, indent=2)
        return fname


class BaseModule(ABC):
    MODULE_ID: str = ""
    MODULE_NAME: str = ""
    DESCRIPTION: str = ""

    # Tool groups used in this module
    REQUIRED_TOOLS: list[str] = []
    OPTIONAL_TOOLS: list[str] = []

    # Assessment phases — each phase has a name and list of sub-steps
    PHASES: list[dict] = []

    def __init__(self, ai_engine, console):
        self.ai = ai_engine
        self.console = console

    @property
    @abstractmethod
    def system_prompt(self) -> str:
        """The AI system prompt that establishes the expert persona for this module."""
        ...

    @abstractmethod
    def build_phase_prompt(self, phase: str, target: str, scope: str, context: str) -> str:
        """Build the user message for a specific phase."""
        ...

    @abstractmethod
    def get_tool_commands(self, phase: str, target: str, options: dict) -> list[str]:
        """Return shell commands to run for a given phase and target."""
        ...

    @abstractmethod
    def parse_findings(self, tool_name: str, output: str, target: str) -> list[Finding]:
        """Parse tool output into structured findings."""
        ...
