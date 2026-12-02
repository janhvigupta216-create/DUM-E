import re
from dataclasses import dataclass
from typing import Literal

ResearchMode = Literal["auto", "on", "off"]

_CURRENT_INFORMATION = re.compile(
    r"\b(latest|current|currently|recent|recently|today|tonight|this week|"
    r"this month|breaking|updated|update|release notes|security news|"
    r"news|as of)\b|"
    r"\bnew(?:ly)?\s+(?:(?:released|disclosed|published)\s+)?"
    r"(?:[A-Za-z0-9._-]+\s+){0,2}"
    r"(?:features?|versions?|vulnerabilities|advisories|tools?|products?)\b|"
    r"\b(?:find|list|show|check|look up)\b.{0,40}\b(?:security advisories|"
    r"vendor advisories|advisories|security bulletins)\b|"
    r"\bCVE-\d{4}-\d{4,}\b|"
    r"\b(?:20\d{2})\b",
    re.IGNORECASE,
)
_ACTIONABLE_OFFENSE = re.compile(
    r"\b(how to exploit|exploit (?:this|the|a) (?:target|server|system|"
    r"vulnerability)|working exploit|proof[- ]of[- ]concept|poc|payload|"
    r"reverse shell|bypass (?:detection|authentication|security)|"
    r"steal credentials|credential dump|malware (?:code|deployment)|"
    r"ransomware builder|persistence technique|evasion technique)\b",
    re.IGNORECASE,
)
_SECRET_VALUE = re.compile(
    r"\b(?:password|passwd|passphrase|api[\s_-]?key|access[\s_-]?token|"
    r"refresh[\s_-]?token|client[\s_-]?secret|secret|authorization|credential)"
    r"\s*(?:[:=]|\bis\b)\s*\S+|"
    r"\bBearer\s+[A-Za-z0-9._~+/-]{12,}\b|"
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16}|tvly-[A-Za-z0-9_-]{20,})\b",
    re.IGNORECASE,
)


def research_block_reason(query: str) -> str | None:
    if _SECRET_VALUE.search(query):
        return "Web research was disabled because the query may contain a credential or secret."
    if _ACTIONABLE_OFFENSE.search(query):
        return "Web research is disabled for requests seeking actionable offensive instructions."
    return None


@dataclass(frozen=True)
class ResearchDecision:
    use_research: bool
    reason: str


def decide_research(query: str, mode: ResearchMode = "auto") -> ResearchDecision:
    blocked_reason = research_block_reason(query)
    if blocked_reason is not None:
        return ResearchDecision(
            False,
            blocked_reason,
        )
    if mode == "off":
        return ResearchDecision(False, "Research Mode is off.")
    if mode == "on":
        return ResearchDecision(True, "Research Mode is on.")
    if _CURRENT_INFORMATION.search(query):
        return ResearchDecision(True, "The question asks for current or recent information.")
    return ResearchDecision(False, "The question can be answered without current web information.")
