#!/usr/bin/env python3
"""
CVSS v3.1 base score calculator.

Vector example: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H
Used by the validator so every reported finding carries a defensible score.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, Optional

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(value: float) -> float:
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def severity(score: float) -> str:
    if score == 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


@dataclass
class Cvss:
    av: str = "N"
    ac: str = "L"
    pr: str = "N"
    ui: str = "N"
    s: str = "U"
    c: str = "H"
    i: str = "H"
    a: str = "H"

    @property
    def vector(self) -> str:
        return f"CVSS:3.1/AV:{self.av}/AC:{self.ac}/PR:{self.pr}/UI:{self.ui}/S:{self.s}/C:{self.c}/I:{self.i}/A:{self.a}"

    def score(self) -> float:
        changed = self.s == "C"
        iss = 1 - ((1 - CIA[self.c]) * (1 - CIA[self.i]) * (1 - CIA[self.a]))
        if changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        pr = (PR_CHANGED if changed else PR_UNCHANGED)[self.pr]
        exploitability = 8.22 * AV[self.av] * AC[self.ac] * pr * UI[self.ui]
        if impact <= 0:
            return 0.0
        if changed:
            return _roundup(min(1.08 * (impact + exploitability), 10))
        return _roundup(min(impact + exploitability, 10))

    @property
    def severity(self) -> str:
        return severity(self.score())

    def to_dict(self) -> Dict[str, object]:
        return {"vector": self.vector, "score": self.score(), "severity": self.severity}

    @staticmethod
    def parse(vector: str) -> "Cvss":
        parts: Dict[str, str] = {}
        for chunk in vector.replace("CVSS:3.1/", "").replace("CVSS:3.0/", "").split("/"):
            if ":" in chunk:
                k, v = chunk.split(":", 1)
                parts[k] = v
        return Cvss(
            av=parts.get("AV", "N"),
            ac=parts.get("AC", "L"),
            pr=parts.get("PR", "N"),
            ui=parts.get("UI", "N"),
            s=parts.get("S", "U"),
            c=parts.get("C", "H"),
            i=parts.get("I", "H"),
            a=parts.get("A", "H"),
        )
