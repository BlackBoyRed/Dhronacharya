"""
CVSS v3.1 Calculator
────────────────────
Parses CVSS v3.1 vector strings and computes base scores.
Also provides an AI prompt builder that asks the model to score a finding,
and a parser that extracts the vector + score from the AI response.
"""

from __future__ import annotations
import math
import re
from dataclasses import dataclass, field
from typing import Optional


# ── Metric weights (CVSS v3.1 specification) ──────────────────────────────────

AV  = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}   # Attack Vector
AC  = {"L": 0.77, "H": 0.44}                           # Attack Complexity
PR  = {                                                  # Privileges Required
    "N": {"U": 0.85, "C": 0.85},                        #   Scope Unchanged / Changed
    "L": {"U": 0.62, "C": 0.68},
    "H": {"U": 0.27, "C": 0.50},
}
UI  = {"N": 0.85, "R": 0.62}                           # User Interaction
S   = {"U": "unchanged", "C": "changed"}               # Scope
C_  = {"N": 0.00, "L": 0.22, "H": 0.56}               # Confidentiality
I_  = {"N": 0.00, "L": 0.22, "H": 0.56}               # Integrity
A_  = {"N": 0.00, "L": 0.22, "H": 0.56}               # Availability

METRIC_NAMES = {
    "AV": "Attack Vector",
    "AC": "Attack Complexity",
    "PR": "Privileges Required",
    "UI": "User Interaction",
    "S":  "Scope",
    "C":  "Confidentiality",
    "I":  "Integrity",
    "A":  "Availability",
}

METRIC_VALUE_NAMES = {
    "AV": {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
    "AC": {"L": "Low", "H": "High"},
    "PR": {"N": "None", "L": "Low", "H": "High"},
    "UI": {"N": "None", "R": "Required"},
    "S":  {"U": "Unchanged", "C": "Changed"},
    "C":  {"N": "None", "L": "Low", "H": "High"},
    "I":  {"N": "None", "L": "Low", "H": "High"},
    "A":  {"N": "None", "L": "Low", "H": "High"},
}


@dataclass
class CVSSResult:
    vector: str                        # e.g. "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    base_score: float                  # 0.0 – 10.0
    severity: str                      # None / Low / Medium / High / Critical
    iss: float = 0.0                   # Impact Sub-Score
    ess: float = 0.0                   # Exploitability Sub-Score
    metrics: dict = field(default_factory=dict)
    error: str = ""

    @property
    def score_str(self) -> str:
        return f"{self.base_score:.1f}"

    @property
    def color(self) -> str:
        m = {"Critical": "bold red", "High": "red", "Medium": "yellow",
             "Low": "blue", "None": "dim"}
        return m.get(self.severity, "white")

    @property
    def html_color(self) -> str:
        m = {"Critical": "#dc2626", "High": "#ea580c", "Medium": "#d97706",
             "Low": "#2563eb", "None": "#6b7280"}
        return m.get(self.severity, "#6b7280")


def _roundup(x: float) -> float:
    """CVSS 3.1 Roundup function — rounds to nearest 0.1 away from zero."""
    return math.ceil(x * 10) / 10


def calculate(vector: str) -> CVSSResult:
    """
    Calculate CVSS v3.1 Base Score from a vector string.
    Accepts full form: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
    or short form:     AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
    """
    v = vector.strip()
    if v.upper().startswith("CVSS:3"):
        v = v.split("/", 1)[1]

    parts = {}
    for segment in v.split("/"):
        if ":" in segment:
            k, val = segment.split(":", 1)
            parts[k.upper()] = val.upper()

    required = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
    for r in required:
        if r not in parts:
            return CVSSResult(vector=vector, base_score=0.0, severity="None",
                              error=f"Missing metric: {r}")

    try:
        scope_changed = parts["S"] == "C"
        pr_val = PR[parts["PR"]]["C" if scope_changed else "U"]

        iss_base = (
            1 - (1 - C_[parts["C"]]) * (1 - I_[parts["I"]]) * (1 - A_[parts["A"]])
        )

        if scope_changed:
            iss = 7.52 * (iss_base - 0.029) - 3.25 * (iss_base - 0.02) ** 15
        else:
            iss = 6.42 * iss_base

        ess = (
            8.22
            * AV[parts["AV"]]
            * AC[parts["AC"]]
            * pr_val
            * UI[parts["UI"]]
        )

        if iss <= 0:
            base = 0.0
        elif scope_changed:
            base = _roundup(min(1.08 * (iss + ess), 10))
        else:
            base = _roundup(min(iss + ess, 10))

        if base == 0.0:
            sev = "None"
        elif base < 4.0:
            sev = "Low"
        elif base < 7.0:
            sev = "Medium"
        elif base < 9.0:
            sev = "High"
        else:
            sev = "Critical"

        metrics = {
            k: METRIC_VALUE_NAMES.get(k, {}).get(v, v)
            for k, v in parts.items()
        }

        return CVSSResult(
            vector=f"CVSS:3.1/{'/'.join(f'{k}:{parts[k]}' for k in required)}",
            base_score=base,
            severity=sev,
            iss=round(iss, 2),
            ess=round(ess, 2),
            metrics=metrics,
        )

    except (KeyError, ValueError) as e:
        return CVSSResult(vector=vector, base_score=0.0, severity="None",
                          error=f"Calculation error: {e}")


# ── AI scoring helpers ─────────────────────────────────────────────────────────

CVSS_SCORE_PROMPT = """For the following security finding, provide a CVSS v3.1 Base Score.

Finding: {title}
Description: {description}
Evidence: {evidence}

Respond using EXACTLY this format (no extra text before or after):

CVSS_VECTOR: AV:<X>/AC:<X>/PR:<X>/UI:<X>/S:<X>/C:<X>/I:<X>/A:<X>
CVSS_SCORE: <score>
CVSS_SEVERITY: <None|Low|Medium|High|Critical>
CVSS_RATIONALE: <one sentence explaining the key drivers>

Metric reference:
AV: N=Network A=Adjacent L=Local P=Physical
AC: L=Low H=High
PR: N=None L=Low H=High
UI: N=None R=Required
S: U=Unchanged C=Changed
C/I/A: N=None L=Low H=High"""


def build_scoring_prompt(title: str, description: str, evidence: str = "") -> str:
    return CVSS_SCORE_PROMPT.format(
        title=title,
        description=description[:400],
        evidence=evidence[:200],
    )


def parse_cvss_from_ai(text: str) -> Optional[CVSSResult]:
    """Extract CVSS vector from AI response and calculate score."""
    vec_match = re.search(r"CVSS_VECTOR:\s*([A-Z0-9:/]+)", text, re.IGNORECASE)
    if not vec_match:
        # Try to find bare vector pattern
        vec_match = re.search(r"AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]", text)
    if not vec_match:
        return None

    vector = vec_match.group(1) if "CVSS_VECTOR" in text else vec_match.group(0)
    result = calculate(vector)

    # Try to pull rationale
    rat_match = re.search(r"CVSS_RATIONALE:\s*(.+)", text)
    if rat_match:
        result.metrics["rationale"] = rat_match.group(1).strip()

    return result


def score_finding_with_ai(ai_engine, finding, system_prompt: str) -> Optional[CVSSResult]:
    """
    Ask the AI to score a Finding and return a CVSSResult.
    Mutates finding.cvss_score and finding.cvss_vector in-place if successful.
    """
    from ai_engine import AISession

    prompt = build_scoring_prompt(finding.title, finding.description, finding.evidence)
    sess = AISession(
        provider=ai_engine.provider_id,
        model=ai_engine.model,
        system_prompt=system_prompt or "You are a CVSS v3.1 scoring expert.",
    )
    sess.add_user(prompt)

    try:
        response = ai_engine.chat(sess)
        result = parse_cvss_from_ai(response)
        if result and not result.error:
            finding.cvss_score = result.base_score
            finding.cvss_vector = result.vector
            finding.cvss_rationale = getattr(result.metrics, "get", lambda k, d=None: d)("rationale", "")
        return result
    except Exception:
        return None


def score_all_findings(ai_engine, findings: list, system_prompt: str, console=None) -> int:
    """
    Score every finding that doesn't already have a CVSS score.
    Returns count of findings successfully scored.
    """
    scored = 0
    for f in findings:
        if f.cvss_score is not None:
            continue
        result = score_finding_with_ai(ai_engine, f, system_prompt)
        if result and not result.error:
            scored += 1
            if console:
                console.print(
                    f"  [dim]CVSS[/dim] [{result.color}]{result.score_str} {result.severity}[/{result.color}]"
                    f" [dim]— {f.title[:60]}[/dim]"
                )
    return scored
