"""
Risk scoring - transparent and rule based.

Every analyzer produces two lists:

* checks   - one entry per check that was run, with a status:
               "passed"       nothing suspicious found
               "flagged"      something suspicious found
               "unavailable"  the check could not run (no API key, offline, ...)
               "skipped"      the check does not apply to this input
* findings - one entry per suspicious indicator, with the number of points
             it adds to the risk score and a plain-English explanation.

The final score is simply the sum of all finding points, capped at 100.
A CONFIRMED threat intelligence match always raises the score to at least 90,
because that is evidence, not a guess.
"""
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone

# Severity labels shown in the UI, chosen from the number of points
def severity_for(points: int) -> str:
    if points >= 30:
        return "critical"
    if points >= 18:
        return "high"
    if points >= 8:
        return "medium"
    return "low"


@dataclass
class Finding:
    title: str
    explanation: str
    points: int
    # "indicator" = suspicious sign found by our rules
    # "threat_intel" = confirmed match in an external threat database
    kind: str = "indicator"
    evidence: str = ""

    def to_dict(self):
        data = asdict(self)
        data["severity"] = severity_for(self.points) if self.kind != "threat_intel" else "critical"
        return data


@dataclass
class Check:
    name: str
    status: str  # passed | flagged | unavailable | skipped
    detail: str = ""

    def to_dict(self):
        return asdict(self)


@dataclass
class Investigation:
    """Collects checks and findings while an analyzer runs."""
    type: str            # "url" | "email" | "website"
    target: str          # what was investigated
    checks: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)   # limitations / extra context

    def check(self, name, status, detail=""):
        self.checks.append(Check(name, status, detail))

    def flag(self, title, explanation, points, kind="indicator", evidence=""):
        self.findings.append(Finding(title, explanation, points, kind, evidence))

    def note(self, text):
        if text not in self.notes:
            self.notes.append(text)

    # ------------------------------------------------------------------
    def build_report(self) -> dict:
        """Turn everything collected into the final report dictionary."""
        score = min(100, sum(f.points for f in self.findings))
        confirmed = [f for f in self.findings if f.kind == "threat_intel"]
        if confirmed:
            score = max(score, 90)
        level = risk_level(score)

        findings = sorted(
            (f.to_dict() for f in self.findings),
            key=lambda f: (f["kind"] != "threat_intel", -f["points"]),
        )
        return {
            "type": self.type,
            "target": self.target,
            "risk_score": score,
            "risk_level": level,
            "confirmed_threat": bool(confirmed),
            "summary": build_summary(self.type, score, level, confirmed, self.findings),
            "findings": findings,
            "checks": [c.to_dict() for c in self.checks],
            "notes": self.notes,
            "recommendations": recommendations(self.type, level, bool(confirmed)),
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }


def risk_level(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def build_summary(kind, score, level, confirmed, findings) -> str:
    what = {"url": "URL", "email": "email", "website": "website"}[kind]
    if confirmed:
        return (f"This {what} matched a known-threat database. Treat it as dangerous. "
                f"{len(findings)} indicator(s) were found in total.")
    if not findings:
        return (f"No suspicious indicators were found in this {what}. This does NOT prove "
                f"it is safe - new phishing pages often look clean. Stay cautious.")
    return (f"{len(findings)} suspicious indicator(s) were found, giving a risk score of "
            f"{score}/100 ({level}). These are warning signs found by rules, not a "
            f"confirmed threat-database match.")


def recommendations(kind, level, confirmed) -> list:
    """Safety advice that depends on the risk level."""
    recs = []
    if confirmed or level in ("Critical", "High"):
        recs += [
            "Do not click links, open attachments or enter any information.",
            "Do not reply to the sender or call phone numbers given in the message.",
            "Report it to your IT/security team or the impersonated organisation.",
        ]
        if kind == "email":
            recs.append("Mark the email as phishing/spam in your mail client, then delete it.")
        recs.append("If you already entered a password, change it immediately and enable two-factor authentication.")
    elif level == "Medium":
        recs += [
            "Be careful - verify the source through an official channel before trusting it.",
            "Type the organisation's official web address yourself instead of using the link.",
            "Never share passwords, OTPs or banking details through links or email.",
        ]
    else:
        recs += [
            "No strong warning signs were found, but always stay alert.",
            "Check the address bar shows the exact official domain before logging in.",
            "Never share one-time passwords (OTPs) with anyone, even if they claim to be support.",
        ]
    return recs
