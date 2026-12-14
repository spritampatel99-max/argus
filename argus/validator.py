#!/usr/bin/env python3
"""
Validator: candidates are never reported as bugs until they pass a gate.

Proof levels (from the strix-pentest skill):
  L0 scanner/heuristic signal only
  L1 behavior reproduced, no security impact proven
  L2 security control bypass reproduced
  L3 safe impact demonstrated (canary / non-sensitive proof)
  L4 exploit chain or broader impact without destructive action

Triage gate (7 questions, from bug-bounty skill libraries):
every candidate must answer all of them before it can be reported.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

PROOF_LEVELS = {
    0: "L0 scanner signal only",
    1: "L1 behavior reproduced",
    2: "L2 control bypass reproduced",
    3: "L3 safe impact demonstrated",
    4: "L4 exploit chain / broader impact",
}

VERDICTS = ("validated", "potential", "false_positive", "duplicate")

TRIAGE_QUESTIONS = (
    "in_scope",
    "reproducible",
    "security_impact",
    "non_destructive_evidence",
    "unique_root_cause",
    "root_cause_known",
    "actionable",
)


@dataclass
class Candidate:
    title: str
    evidence: str = ""
    proof_level: int = 0
    answers: Dict[str, bool] = field(default_factory=dict)
    verdict: str = "potential"
    proof_level_name: str = ""
    notes: str = ""
    cvss: Optional[Dict[str, Any]] = None
    candidate_id: str = field(default_factory=lambda: uuid.uuid4().hex[:10])

    def failed_questions(self) -> List[str]:
        return [q for q in TRIAGE_QUESTIONS if not self.answers.get(q, False)]


class Validator:
    """Deterministic triage: a candidate becomes 'validated' only with proof L2+ and a full gate."""

    def __init__(self):
        self.candidates: List[Candidate] = []

    def add(self, title: str, evidence: str = "", proof_level: int = 0, answers: Optional[Dict[str, bool]] = None,
            cvss: Optional[Dict[str, Any]] = None) -> Candidate:
        try:
            proof_level = int(proof_level)
        except (TypeError, ValueError):
            proof_level = 0
        proof_level = max(0, min(proof_level, 4))  # clamp: 99 must not become "validated+"
        answers = dict(answers or {})
        has_evidence = bool(str(evidence or "").strip())
        answers.setdefault("in_scope", True)
        answers.setdefault("non_destructive_evidence", has_evidence)
        answers.setdefault("reproducible", proof_level >= 1 and has_evidence)
        answers.setdefault("security_impact", proof_level >= 2 and has_evidence)
        answers.setdefault("unique_root_cause", True)
        answers.setdefault("root_cause_known", proof_level >= 1 and has_evidence)
        answers.setdefault("actionable", proof_level >= 2 and has_evidence)
        cand = Candidate(title=title, evidence=(evidence or "")[:2000], proof_level=proof_level, answers=answers, cvss=cvss)
        cand.proof_level_name = PROOF_LEVELS.get(proof_level, PROOF_LEVELS[0])
        self.candidates.append(cand)
        return cand

    def triage(self, cand: Candidate) -> Candidate:
        cand.proof_level = max(0, min(int(cand.proof_level or 0), 4))
        cand.proof_level_name = PROOF_LEVELS.get(cand.proof_level, PROOF_LEVELS[0])
        failed = cand.failed_questions()
        if not str(cand.evidence or "").strip() and "evidence" not in failed:
            failed = failed + ["evidence (empty)"]
        dup = any(
            c is not cand and c.verdict == "validated" and c.title.split(":")[0] == cand.title.split(":")[0]
            for c in self.candidates
        )
        if dup:
            cand.verdict = "duplicate"
        elif not failed and cand.proof_level >= 2:
            cand.verdict = "validated"
        elif cand.proof_level >= 1 and not set(failed) - {"security_impact", "actionable"}:
            cand.verdict = "potential"
        else:
            cand.verdict = "false_positive"
        if failed:
            cand.notes = "failed: " + ", ".join(failed)
        return cand

    def validate_all(self) -> List[Candidate]:
        for c in self.candidates:
            self.triage(c)
        return self.candidates

    def summary(self) -> Dict[str, Any]:
        self.validate_all()
        counts: Dict[str, int] = {}
        for c in self.candidates:
            counts[c.verdict] = counts.get(c.verdict, 0) + 1
        return {
            "counts": counts,
            "validated": [c.title for c in self.candidates if c.verdict == "validated"],
            "potential": [c.title for c in self.candidates if c.verdict == "potential"],
        }

    def render(self) -> str:
        lines = ["## Validation", ""]
        for c in self.candidates:
            sev = f", {c.cvss.get('severity', 'unknown')} {c.cvss.get('score', '')}" if c.cvss else ""
            lines.append(f"- **[{c.verdict.upper()}]** {c.title} ({c.proof_level_name}{sev})")
            if c.notes:
                lines.append(f"  - {c.notes}")
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        """Minimal SARIF 2.1.0 export for CI integration."""
        results = []
        rules = {}
        for c in self.candidates:
            if c.verdict not in ("validated", "potential"):
                continue
            rule_id = c.title.split(":")[0].strip().replace(" ", "-")
            rules[rule_id] = {"id": rule_id, "name": rule_id, "shortDescription": {"text": c.title}}
            result = {
                "ruleId": rule_id,
                "level": "error" if c.verdict == "validated" else "warning",
                "message": {"text": f"{c.title} ({c.proof_level_name})"},
                "properties": {"proofLevel": c.proof_level, "verdict": c.verdict},
            }
            if c.cvss and c.cvss.get("score") is not None:
                result["properties"]["security-severity"] = str(c.cvss.get("score"))
                result["properties"]["cvss"] = c.cvss
            results.append(result)
        return {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "Argus", "informationUri": "https://opencode.ai", "rules": list(rules.values())}}, "results": results}],
        }
