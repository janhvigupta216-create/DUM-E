from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections import OrderedDict
from dataclasses import asdict, dataclass, field, replace
from threading import Lock
from typing import Any, Literal

from app.services.ollama import InstalledModel, OllamaError, OllamaService, ollama_service
from app.services.screen_context import is_sensitive_window, sensitive_content_rule

TerminalSource = Literal["manual", "screen_observation"]
AnalysisStatus = Literal["analyzed", "empty", "unrecognized", "blocked"]
RiskLevel = Literal["info", "low", "medium", "high"]
AnalysisCategory = Literal[
    "nmap_scan",
    "metasploit_output",
    "network_traffic",
    "service_ports",
    "python_error",
    "package_error",
    "permission_error",
    "network_error",
    "installation_error",
    "linux_command",
    "unrecognized",
    "empty_input",
    "privacy_blocked",
]
AiAnalysisStatus = Literal["not_requested", "completed", "unavailable", "skipped_privacy", "error"]

MAX_TERMINAL_INPUT_CHARS = 12000
_CACHE_MAX_ITEMS = 64

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_TERMINAL_PRIVATE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key_block",
        re.compile(r"-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA|PGP)?\s*PRIVATE\s+KEY-----", re.IGNORECASE),
    ),
    (
        "env_secret_assignment",
        re.compile(
            r"\b(?:export\s+)?[A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PASSWORD|PASSWD|PRIVATE_KEY)\s*=\s*\S+",
            re.IGNORECASE,
        ),
    ),
)

_CATEGORY_LABELS: dict[AnalysisCategory, str] = {
    "nmap_scan": "Nmap Scan Analysis",
    "metasploit_output": "Metasploit Output",
    "network_traffic": "Network Traffic Analysis",
    "service_ports": "Service & Port Information",
    "python_error": "Python Error",
    "package_error": "Package Management Error",
    "permission_error": "Permission Error",
    "network_error": "Network Error",
    "installation_error": "Installation / Build Error",
    "linux_command": "Linux Command Output",
    "unrecognized": "Unrecognized Output",
    "empty_input": "Empty Input",
    "privacy_blocked": "Sensitive Information Filtered",
}

_SENSITIVE_PORTS: dict[int, str] = {
    21: "FTP uses cleartext authentication and data transfer unless FTPS/SFTP is used.",
    23: "Telnet transmits credentials and commands in cleartext.",
    80: "Plain HTTP is unencrypted; verify whether sensitive data or admin panels are exposed without TLS.",
    445: "SMB (445) should be restricted to trusted internal segments and patched against known SMB flaws.",
    3389: "RDP (3389) exposed broadly can attract brute-force attempts; verify network access controls and MFA.",
    5900: "VNC (5900) often lacks strong encryption by default; verify tunneling and authentication.",
}

_NMAP_HEADER_RE = re.compile(
    r"(?:^|\n)\s*(?:Starting Nmap\b|Nmap scan report for\b|Nmap done:|PORT\s+STATE\s+SERVICE)",
    re.IGNORECASE,
)
_NMAP_TARGET_RE = re.compile(r"Nmap scan report for\s+([^\n]+)", re.IGNORECASE)
_NMAP_DONE_RE = re.compile(r"Nmap done:\s*([^\n]+)", re.IGNORECASE)
_NMAP_NOT_SHOWN_RE = re.compile(r"Not shown:\s*([^\n]+)", re.IGNORECASE)
_NMAP_PORT_RE = re.compile(
    r"^\s*(\d{1,5})/(tcp|udp|sctp)\s+(open\|filtered|closed\|filtered|open|closed|filtered|unfiltered)\s+(\S+)(?:\s+(.*))?$",
    re.IGNORECASE,
)

_MSF_RE = re.compile(
    r"(?:^|\n)\s*(?:msf[56]\b[^\n]*>|msfconsole\b|\[\*\]\s+(?:Started|Using|Exploit|Auxiliary)|"
    r"\[\+\]\s+(?:Meterpreter|Command shell)|\[-\]\s+(?:Exploit|Auxiliary|Handler)|"
    r"Exploit completed, but no session was created|Module options \(|Payload options \(|"
    r"\buse\s+(?:exploit|auxiliary|post)/)",
    re.IGNORECASE,
)
_MSF_MODULE_RE = re.compile(r"\b((?:exploit|auxiliary|post|payload)/[A-Za-z0-9_/-]+)")

_WIRESHARK_RE = re.compile(
    r"(?:tshark\b|Wireshark\b|tcpdump\b|Capturing on\s+['\"]?|packets captured|"
    r"Frame \d+:|Ethernet II,|Internet Protocol Version [46]|Transmission Control Protocol|"
    r"\[TCP Retransmission\]|\[TCP Dup ACK\]|\[TCP RST\]|"
    r"\b\d+\.\d{1,3}\.\d{1,3}\.\d{1,3}\s*(?:->|→)\s*\d+\.\d{1,3}\.\d{1,3}\.\d{1,3})",
    re.IGNORECASE,
)

_SERVICE_PORTS_RE = re.compile(
    r"(?:\b(?:ss|netstat|lsof|systemctl)\b|"
    r"(?:Netid|Proto)\s+(?:State|Recv-Q)|"
    r"\b(?:LISTEN|ESTAB|ESTABLISHED|SYN-RECV|TIME-WAIT)\b|"
    r"Active:\s+(?:active|inactive|failed)\s+\(|"
    r"(?:0\.0\.0\.0|127\.0\.0\.1|\[::\]):\d{1,5})",
    re.IGNORECASE,
)

_PYTHON_ERROR_RE = re.compile(
    r"(?:Traceback \(most recent call last\):|"
    r"\b(?:ModuleNotFoundError|ImportError|SyntaxError|IndentationError|TabError|"
    r"TypeError|ValueError|KeyError|AttributeError|NameError|FileNotFoundError|"
    r"ZeroDivisionError|RuntimeError|PermissionError|ConnectionRefusedError|"
    r"ConnectionError|OSError|IndexError|UnicodeDecodeError):|"
    r"externally-managed-environment)",
    re.IGNORECASE,
)
_PYTHON_EXCEPTION_LINE_RE = re.compile(
    r"\b(ModuleNotFoundError|ImportError|SyntaxError|IndentationError|TabError|"
    r"TypeError|ValueError|KeyError|AttributeError|NameError|FileNotFoundError|"
    r"ZeroDivisionError|RuntimeError|PermissionError|ConnectionRefusedError|"
    r"ConnectionError|OSError|IndexError|UnicodeDecodeError):\s*([^\n]*)"
)

_PACKAGE_ERROR_RE = re.compile(
    r"(?:\bE:\s*(?:Unable to locate package|Could not get lock|Sub-process /usr/bin/dpkg|"
    r"The package lists or status file|Unmet dependencies)\b|"
    r"\bdpkg:\s*error processing\b|"
    r"\bapt(?:-get)?\b.*\b(?:error|failed|broken packages|unmet dependencies)\b|"
    r"\b(?:ERROR:\s*Could not find a version|ResolutionImpossible|"
    r"No matching distribution found|pip\b.*\berror)\b|"
    r"\bnpm ERR!\b|"
    r"\bpacman:\s*error\b|"
    r"\b(?:dnf|yum)\b.*\b(?:Error:|No match for argument)\b)",
    re.IGNORECASE,
)

_INSTALLATION_ERROR_RE = re.compile(
    r"(?:\bmake:\s*\*\*\*|\bconfigure:\s*error:|"
    r"\berror:\s*command\s+['\"]?(?:gcc|clang|cc|g\+\+)['\"]?\s+failed|"
    r"\bFailed building wheel for\b|\bCMake Error\b|"
    r"\berror:\s*subprocess-exited-with-error\b|"
    r"\bcargo\b.*\berror\[E\d+\]|\bfailed to compile\b)",
    re.IGNORECASE,
)

_PERMISSION_ERROR_RE = re.compile(
    r"(?:\bPermission denied\b|\bEACCES\b|\bOperation not permitted\b|\bEPERM\b|"
    r"\bmust be run as root\b|\brequires root privileges\b|"
    r"\bis not in the sudoers file\b|\bRead-only file system\b|\bAccess is denied\b)",
    re.IGNORECASE,
)

_NETWORK_ERROR_RE = re.compile(
    r"(?:\bConnection refused\b|\bECONNREFUSED\b|\bConnection timed out\b|\bETIMEDOUT\b|"
    r"\bName or service not known\b|\bTemporary failure in name resolution\b|"
    r"\bCould not resolve host\b|\bNo route to host\b|\bNetwork is unreachable\b|"
    r"\bCERTIFICATE_VERIFY_FAILED\b|\bHost seems down\b|\bConnection reset by peer\b)",
    re.IGNORECASE,
)

_GENERIC_ERROR_RE = re.compile(
    r"(?:\bcommand not found\b|\bNo such file or directory\b|\bIs a directory\b|"
    r"\bsyntax error near unexpected token\b|\bfatal:\s|\bERROR:\s|"
    r"(?:^|\n)\s*error:\s|\bexit (?:code|status)\s+[1-9]\d*\b)",
    re.IGNORECASE,
)

_LINUX_TERMINAL_RE = re.compile(
    r"(?:(?:^|\n)\s*(?:[$#>]\s+\S|(?:┌──|└─|┌─).{0,80}[$#]|[\w.-]+@[\w.-]+:[^\n]*[$#])|"
    r"(?:^|\n)\s*(?:sudo|ls|cd|pwd|whoami|id|uname|cat|grep|find|chmod|chown|mkdir|rm|"
    r"cp|mv|ps|top|htop|df|du|free|ip|ifconfig|ping|curl|wget|git|python3?|pip3?|"
    r"apt(?:-get)?|dpkg|systemctl|journalctl|service|nmap|tshark|tcpdump|ss|netstat|"
    r"msfconsole|hydra|gobuster|nikto|sqlmap|docker|kubectl)\b)",
    re.IGNORECASE,
)

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PROTOCOL_RE = re.compile(
    r"\b(TCP|UDP|ICMP|ARP|DNS|HTTP|HTTPS|TLS(?:v1\.[0-3])?|SSL|SSH|FTP|TELNET|SMB|SMTP|SNMP|DHCP|RDP)\b",
    re.IGNORECASE,
)
_PORT_TOKEN_RE = re.compile(
    r"(?:(?:\d{1,3}\.){3}\d{1,3}|\[::\]|localhost):(\d{1,5})\b|"
    r"\b(\d{1,5})/(?:tcp|udp|sctp)\b|"
    r"\b(?:Dst Port|Src Port|DPT|SPT)[=:]\s*(\d{1,5})\b|"
    r"\s(\d{1,5})\s*(?:->|→)\s*(\d{1,5})\b",
    re.IGNORECASE,
)
_SUSPICIOUS_TRAFFIC_RE = re.compile(
    r"(\[TCP Retransmission\]|\[TCP Dup ACK\]|\[TCP RST\]|\bRST\b|"
    r"\bSYN\b(?!.*\bACK\b)|\b(?:HTTP|FTP|TELNET)\b|"
    r"0\.0\.0\.0:\d+|\b(?:4444|31337|1337|6667)\b)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ProposedCommand:
    command: str
    purpose: str
    executed: Literal[False] = False


@dataclass(frozen=True)
class ErrorAnalysis:
    title: str
    category: str
    what_happened: str
    why_it_happened: str
    possible_causes: list[str]
    recommended_solution: str
    investigative_commands: list[ProposedCommand]
    expected_result: str


@dataclass(frozen=True)
class NmapPortEntry:
    port: int
    protocol: str
    state: str
    service: str
    version: str | None = None


@dataclass(frozen=True)
class NmapAnalysis:
    targets: list[str]
    open_ports: list[NmapPortEntry]
    closed_ports: list[NmapPortEntry]
    filtered_ports: list[NmapPortEntry]
    detected_services: list[str]
    service_versions: list[str]
    potential_security_concerns: list[str]
    scan_summary: str | None = None


@dataclass(frozen=True)
class NetworkAnalysis:
    ip_addresses: list[str]
    protocols: list[str]
    ports: list[int]
    listening_services: list[str]
    suspicious_indicators: list[str]
    unusual_traffic_patterns: list[str]


@dataclass(frozen=True)
class ModelRecommendation:
    model: str
    reason: str
    installed: bool
    tier: Literal["lightweight", "coding", "security"]


@dataclass(frozen=True)
class TerminalAnalysis:
    status: AnalysisStatus
    source: TerminalSource
    terminal_detected: bool
    application_detected: str
    analysis_category: AnalysisCategory
    category_label: str
    main_finding: str
    risk_level: RiskLevel
    explanation: str
    recommended_next_step: str
    error_detected: bool = False
    error_analysis: ErrorAnalysis | None = None
    nmap_analysis: NmapAnalysis | None = None
    network_analysis: NetworkAnalysis | None = None
    proposed_commands: list[ProposedCommand] = field(default_factory=list)
    recommended_model: ModelRecommendation | None = None
    privacy_rule: str | None = None
    text_hash: str = ""
    character_count: int = 0
    ai_explanation: str | None = None
    ai_status: AiAnalysisStatus = "not_requested"
    ai_detail: str | None = None
    ai_model_used: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_CACHE_LOCK = Lock()
_ANALYSIS_CACHE: OrderedDict[tuple[str, str, str, str], TerminalAnalysis] = OrderedDict()


def clear_terminal_analysis_cache() -> None:
    with _CACHE_LOCK:
        _ANALYSIS_CACHE.clear()


def normalize_terminal_text(text: str) -> str:
    stripped = _ANSI_ESCAPE_RE.sub("", text or "")
    stripped = _CONTROL_CHARS_RE.sub("", stripped)
    lines = [line.rstrip() for line in stripped.splitlines()]
    return "\n".join(lines).strip()[:MAX_TERMINAL_INPUT_CHARS]


def check_terminal_privacy(text: str, window_title: str | None = None) -> str | None:
    if is_sensitive_window(window_title):
        return "sensitive_window_title"
    if rule := sensitive_content_rule(text):
        return rule
    for rule_name, pattern in _TERMINAL_PRIVATE_RULES:
        if pattern.search(text):
            return rule_name
    return None


def _cache_get(key: tuple[str, str, str, str]) -> TerminalAnalysis | None:
    with _CACHE_LOCK:
        cached = _ANALYSIS_CACHE.get(key)
        if cached is not None:
            _ANALYSIS_CACHE.move_to_end(key)
        return cached


def _cache_put(key: tuple[str, str, str, str], analysis: TerminalAnalysis) -> None:
    with _CACHE_LOCK:
        _ANALYSIS_CACHE[key] = analysis
        _ANALYSIS_CACHE.move_to_end(key)
        while len(_ANALYSIS_CACHE) > _CACHE_MAX_ITEMS:
            _ANALYSIS_CACHE.popitem(last=False)


def _is_malformed_or_gibberish(text: str) -> bool:
    if not text:
        return True
    replacement_count = text.count("\ufffd")
    if replacement_count > max(3, len(text) // 10):
        return True
    printable_alnum = sum(1 for ch in text if ch.isalnum())
    if len(text) >= 12 and printable_alnum / max(len(text), 1) < 0.18:
        return True
    return False


def _extract_valid_ips(text: str) -> list[str]:
    ips: list[str] = []
    seen: set[str] = set()
    for match in _IPV4_RE.findall(text):
        try:
            ipaddress.IPv4Address(match)
        except ValueError:
            continue
        if match not in seen:
            seen.add(match)
            ips.append(match)
    return ips[:25]


def _extract_ports(text: str) -> list[int]:
    ports: list[int] = []
    seen: set[int] = set()
    for groups in _PORT_TOKEN_RE.findall(text):
        for token in groups:
            if not token:
                continue
            try:
                port = int(token)
            except ValueError:
                continue
            if 1 <= port <= 65535 and port not in seen:
                seen.add(port)
                ports.append(port)
    return ports[:30]


def _extract_protocols(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for match in _PROTOCOL_RE.findall(text):
        proto = match.upper()
        if proto not in seen:
            seen.add(proto)
            found.append(proto)
    return found[:15]


def _parse_nmap(text: str) -> NmapAnalysis:
    targets: list[str] = []
    for match in _NMAP_TARGET_RE.findall(text):
        target = match.strip()
        if target and target not in targets:
            targets.append(target)

    open_ports: list[NmapPortEntry] = []
    closed_ports: list[NmapPortEntry] = []
    filtered_ports: list[NmapPortEntry] = []
    detected_services: list[str] = []
    service_versions: list[str] = []

    for line in text.splitlines():
        port_match = _NMAP_PORT_RE.match(line)
        if not port_match:
            continue
        port_num = int(port_match.group(1))
        if not (1 <= port_num <= 65535):
            continue
        protocol = port_match.group(2).lower()
        state = port_match.group(3).lower()
        service = port_match.group(4).strip()
        version = port_match.group(5).strip() if port_match.group(5) else None
        if version == "":
            version = None
        entry = NmapPortEntry(
            port=port_num,
            protocol=protocol,
            state=state,
            service=service,
            version=version,
        )
        if state == "open" or state == "open|filtered":
            open_ports.append(entry)
            if service not in detected_services:
                detected_services.append(service)
            if version:
                ver_label = f"{port_num}/{protocol} ({service}): {version}"
                if ver_label not in service_versions:
                    service_versions.append(ver_label)
        elif state == "closed":
            closed_ports.append(entry)
        else:
            filtered_ports.append(entry)

    concerns: list[str] = []
    if open_ports:
        concerns.append(
            "An open port indicates a reachable listening service, not by itself a confirmed vulnerability. "
            "Verify that each exposed service is intentional, authorized, and patched."
        )
        for entry in open_ports:
            if entry.port in _SENSITIVE_PORTS:
                concerns.append(f"Port {entry.port}/{entry.protocol} ({entry.service}): {_SENSITIVE_PORTS[entry.port]}")
            if entry.version is None:
                concerns.append(
                    f"Version details for {entry.port}/{entry.protocol} ({entry.service}) were not shown; "
                    "confirm the installed package version locally or with authorized service banners."
                )
    if filtered_ports:
        concerns.append(
            f"{len(filtered_ports)} port(s) are filtered, which typically indicates a firewall or packet filter dropping probes."
        )
    if not open_ports and not closed_ports and not filtered_ports:
        concerns.append("No individual port rows were parsed; review host discovery status and scan arguments.")

    summary_parts: list[str] = []
    if not_shown := _NMAP_NOT_SHOWN_RE.search(text):
        summary_parts.append(f"Not shown: {not_shown.group(1).strip()}")
    if done := _NMAP_DONE_RE.search(text):
        summary_parts.append(done.group(1).strip())

    return NmapAnalysis(
        targets=targets[:10],
        open_ports=open_ports[:50],
        closed_ports=closed_ports[:50],
        filtered_ports=filtered_ports[:50],
        detected_services=detected_services[:30],
        service_versions=service_versions[:30],
        potential_security_concerns=concerns[:8],
        scan_summary=" | ".join(summary_parts) if summary_parts else None,
    )


def _analyze_network_lines(text: str, *, is_service_view: bool = False) -> NetworkAnalysis:
    ips = _extract_valid_ips(text)
    protocols = _extract_protocols(text)
    ports = _extract_ports(text)

    listening_services: list[str] = []
    suspicious_indicators: list[str] = []
    unusual_patterns: list[str] = []

    lowered = text.casefold()
    lines = text.splitlines()

    if is_service_view:
        for line in lines:
            if any(marker in line.upper() for marker in ("LISTEN", "UNCONN", "ACTIVE:")):
                cleaned = " ".join(line.split())[:140]
                if cleaned and cleaned not in listening_services:
                    listening_services.append(cleaned)
            if "0.0.0.0:" in line or "[::]:" in line:
                indicator = (
                    "One or more services bind to 0.0.0.0 or [::], making them reachable on all network interfaces "
                    "(verify firewall rules if meant to be local-only)."
                )
                if indicator not in suspicious_indicators:
                    suspicious_indicators.append(indicator)

    retrans_count = len(re.findall(r"\[TCP Retransmission\]|\[TCP Dup ACK\]", text, re.IGNORECASE))
    rst_count = len(re.findall(r"\[TCP RST\]|\bRST\b", text, re.IGNORECASE))
    syn_only_count = sum(
        1 for line in lines if re.search(r"\bSYN\b", line, re.IGNORECASE) and not re.search(r"\bACK\b", line, re.IGNORECASE)
    )

    if retrans_count >= 2:
        unusual_patterns.append(
            f"Observed {retrans_count} TCP retransmission/duplicate-ACK markers, which can indicate packet loss, congestion, or an unresponsive peer."
        )
    if rst_count >= 3:
        unusual_patterns.append(
            f"Observed {rst_count} TCP RST markers, often caused by closed ports, firewall resets, or interrupted connections."
        )
    if syn_only_count >= 4:
        unusual_patterns.append(
            f"Observed {syn_only_count} SYN packets without matching ACK lines in the visible sample, which can reflect connection retries or port probing."
        )

    cleartext_protos = [proto for proto in ("HTTP", "FTP", "TELNET") if proto in protocols]
    if cleartext_protos:
        suspicious_indicators.append(
            f"Cleartext protocol traffic detected ({', '.join(cleartext_protos)}); verify that credentials or sensitive payloads are not sent unencrypted."
        )

    unusual_ports = [port for port in ports if port in {4444, 31337, 1337, 6667}]
    if unusual_ports:
        suspicious_indicators.append(
            f"Traffic references non-standard port(s) {', '.join(str(p) for p in unusual_ports)}; confirm which local process or authorized lab tool owns them."
        )

    if "malformed packet" in lowered or "bad checksum" in lowered:
        unusual_patterns.append("Malformed packet or checksum warnings appear in the capture output.")

    return NetworkAnalysis(
        ip_addresses=ips,
        protocols=protocols,
        ports=ports,
        listening_services=listening_services[:20],
        suspicious_indicators=suspicious_indicators[:8],
        unusual_traffic_patterns=unusual_patterns[:8],
    )


def _classify_python_error(text: str) -> ErrorAnalysis:
    exc_match = _PYTHON_EXCEPTION_LINE_RE.search(text)
    exc_type = exc_match.group(1) if exc_match else "Python Runtime Error"
    exc_msg = exc_match.group(2).strip() if exc_match and exc_match.group(2) else ""

    if "externally-managed-environment" in text.casefold():
        return ErrorAnalysis(
            title="Python Environment Protected (PEP 668 / externally-managed-environment)",
            category="Python Environment / Packaging Error",
            what_happened="System Python blocked installing a package globally because the OS manages system Python packages via apt.",
            why_it_happened="Modern Debian/Kali systems prevent `pip` from modifying `/usr` packages directly to avoid breaking system tools.",
            possible_causes=[
                "Running `pip install` outside a Python virtual environment (`venv`).",
                "Trying to install a package globally that should be isolated in a project `.venv`.",
            ],
            recommended_solution="Create and activate a project virtual environment before running `pip`, or install the Debian package via `apt` if available.",
            investigative_commands=[
                ProposedCommand("which python3", "Check which Python interpreter is active."),
                ProposedCommand("python3 -m venv --help", "Verify that Python's venv module is available."),
            ],
            expected_result="Commands show the active interpreter path and confirm virtual environment support.",
        )

    if exc_type in {"ModuleNotFoundError", "ImportError"}:
        mod_match = re.search(r"No module named ['\"]([^'\"]+)['\"]", text)
        missing_mod = mod_match.group(1) if mod_match else "the requested module"
        return ErrorAnalysis(
            title=f"Missing Python Module: {missing_mod}",
            category="Python Dependency / Import Error",
            what_happened=f"Python could not find or import `{missing_mod}` when executing the script.",
            why_it_happened="The package is either not installed in the active Python environment, or a different virtual environment is currently active.",
            possible_causes=[
                f"The dependency `{missing_mod}` has not been installed yet.",
                "You are running system `python3` instead of your project's virtual environment.",
                "The module name is misspelled in the `import` statement.",
            ],
            recommended_solution="Check which Python environment is active and verify installed packages before installing missing dependencies inside your `.venv`.",
            investigative_commands=[
                ProposedCommand("which python3", "Identify which Python interpreter is being used."),
                ProposedCommand("python3 -m pip list", "List Python packages installed in the active environment."),
            ],
            expected_result=f"You will see whether `{missing_mod}` is installed in the current environment or if you need to activate `.venv`.",
        )

    if exc_type in {"SyntaxError", "IndentationError", "TabError"}:
        return ErrorAnalysis(
            title=f"Python {exc_type}",
            category="Python Syntax Error",
            what_happened=f"Python stopped before running the script because of invalid syntax ({exc_msg or exc_type}).",
            why_it_happened="A line has a typo, missing bracket/quote/colon, or mixed tabs and spaces.",
            possible_causes=[
                "Unclosed parenthesis, bracket, or string quote on the flagged or preceding line.",
                "Missing colon `:` after `def`, `if`, `for`, or `class`.",
                "Inconsistent indentation (mixing spaces and tabs).",
            ],
            recommended_solution="Inspect the file and line number shown in the traceback and fix the formatting or punctuation.",
            investigative_commands=[
                ProposedCommand("python3 -m py_compile <your_script.py>", "Check the script for syntax errors without executing it."),
            ],
            expected_result="`py_compile` exits silently with code 0 once syntax is valid.",
        )

    return ErrorAnalysis(
        title=f"Python {exc_type}" + (f": {exc_msg[:70]}" if exc_msg else ""),
        category="Python Runtime Error",
        what_happened=f"The Python program raised `{exc_type}`" + (f" ({exc_msg})." if exc_msg else "."),
        why_it_happened="An operation failed at runtime due to unexpected input, missing file/key, or environment mismatch.",
        possible_causes=[
            "Unexpected `None` or mismatched data type passed to a function.",
            "Missing file path, environment variable, or dependency.",
            "Incorrect command-line argument or configuration value.",
        ],
        recommended_solution="Read the bottom line of the traceback first for the exception type, then inspect the line in your code listed right above it.",
        investigative_commands=[
            ProposedCommand("python3 --version", "Confirm the active Python version."),
            ProposedCommand("pwd && ls -la", "Verify your working directory and visible files."),
        ],
        expected_result="Confirms the active Python version and file paths relative to your current directory.",
    )


def _classify_package_error(text: str) -> ErrorAnalysis:
    lowered = text.casefold()
    if "could not get lock" in lowered or "unable to lock" in lowered:
        return ErrorAnalysis(
            title="APT / dpkg Package Lock Contention",
            category="Package Management Error",
            what_happened="`apt` or `dpkg` could not acquire the package database lock file.",
            why_it_happened="Another package update process is running, or a previous package operation stopped unexpectedly.",
            possible_causes=[
                "An automatic background update (`unattended-upgrades`) or another terminal is running `apt`.",
                "A previous `apt`/`dpkg` command was interrupted mid-operation.",
            ],
            recommended_solution="Wait for any active package manager process to finish rather than deleting lock files immediately.",
            investigative_commands=[
                ProposedCommand("ps aux | grep -E 'apt|dpkg'", "Check if an apt or dpkg process is currently running."),
            ],
            expected_result="Lists any active `apt` or `dpkg` process so you know whether to wait for it to complete.",
        )

    if "unable to locate package" in lowered:
        pkg_match = re.search(r"Unable to locate package\s+([^\s]+)", text, re.IGNORECASE)
        pkg_name = pkg_match.group(1) if pkg_match else "<package>"
        return ErrorAnalysis(
            title=f"APT Package Not Found: {pkg_name}",
            category="Package Management Error",
            what_happened=f"`apt` could not find a package named `{pkg_name}` in its configured repositories.",
            why_it_happened="The local package index may be outdated, the package name may differ on Kali/Debian, or the required repository is not enabled.",
            possible_causes=[
                "Local package cache is stale (needs index refresh).",
                f"Typo in package name `{pkg_name}`.",
                "The software is distributed via `pip`, GitHub, or another package name.",
            ],
            recommended_solution="Search the package index to confirm the exact Debian/Kali package name and check configured apt sources.",
            investigative_commands=[
                ProposedCommand(f"apt-cache search {pkg_name}", "Search available repositories for matching package names."),
                ProposedCommand("cat /etc/apt/sources.list", "Inspect configured package repositories."),
            ],
            expected_result="Shows matching package names if available in Kali repositories.",
        )

    return ErrorAnalysis(
        title="Package Manager Error",
        category="Package Management Error",
        what_happened="A package manager (`apt`, `dpkg`, `pip`, or `npm`) reported an error resolving or installing packages.",
        why_it_happened="Dependencies conflicted, a package version was unavailable, or a package state was left partially configured.",
        possible_causes=[
            "Outdated package index or incompatible version constraint.",
            "Missing system header/library dependency.",
            "Interrupted previous installation leaving broken packages.",
        ],
        recommended_solution="Inspect the specific package and dependency mentioned in the error output before retrying.",
        investigative_commands=[
            ProposedCommand("dpkg --audit", "Check for partially installed or broken Debian packages (read-only)."),
            ProposedCommand("python3 -m pip check", "Verify Python dependency compatibility in the active environment."),
        ],
        expected_result="Reports any broken Debian or Python package dependencies without modifying the system.",
    )


def _classify_permission_error(text: str, *, app: str) -> ErrorAnalysis:
    is_nmap_priv = app == "Nmap" or "requires root privileges" in text.casefold() or "must be run as root" in text.casefold()
    if is_nmap_priv:
        return ErrorAnalysis(
            title="Elevated Privileges Required",
            category="Linux Privilege / Permission Error",
            what_happened="The command requested an operation (such as raw-socket SYN scanning or privileged system access) that standard user privileges cannot perform.",
            why_it_happened="Linux restricts raw network sockets and protected system paths to `root` or binaries with specific capabilities.",
            possible_causes=[
                "Running a privileged scan type (like `-sS` or `-O`) as a non-root user.",
                "Accessing a file or device owned by `root` without sufficient permissions.",
            ],
            recommended_solution="Confirm you are authorized to run this action, then either use an unprivileged alternative (e.g. TCP connect scan `-sT` for Nmap) or review user privileges.",
            investigative_commands=[
                ProposedCommand("id", "Check your current user ID and group memberships."),
                ProposedCommand("sudo -l", "List commands your user is permitted to run with sudo (may prompt for verification)."),
            ],
            expected_result="Shows your current UID/groups and whether elevated privileges are permitted.",
        )

    return ErrorAnalysis(
        title="Permission Denied (Insufficient File or System Access)",
        category="Linux File / Privilege Permission Error",
        what_happened="The operating system blocked reading, writing, or executing a file or resource.",
        why_it_happened="Your current user lacks the required `r` (read), `w` (write), or `x` (execute) permission bit, or the directory is owned by another user.",
        possible_causes=[
            "Trying to execute a script that does not have the executable bit (`+x`) set.",
            "Writing to a root-owned system directory such as `/etc`, `/usr`, or `/opt` as a normal user.",
            "Read-only filesystem mount or immutable file attribute.",
        ],
        recommended_solution="Inspect the file's ownership and permission bits first rather than blindly applying `chmod 777` or running unknown scripts as `root`.",
        investigative_commands=[
            ProposedCommand("id", "Check your active user and groups."),
            ProposedCommand("ls -la <target_path>", "Inspect owner, group, and rwx permission bits on the target file or directory."),
        ],
        expected_result="Displays who owns the file and which permission bits (`rwx`) are missing for your user.",
    )


def _classify_network_error(text: str) -> ErrorAnalysis:
    lowered = text.casefold()
    if "name or service not known" in lowered or "temporary failure in name resolution" in lowered or "could not resolve host" in lowered:
        return ErrorAnalysis(
            title="DNS Name Resolution Failed",
            category="Network / DNS Error",
            what_happened="The system could not translate a hostname into an IP address.",
            why_it_happened="DNS servers may be unreachable, `/etc/resolv.conf` may be misconfigured, or the hostname has a typo.",
            possible_causes=[
                "No active network or VPN interface.",
                "Local DNS resolver is down or `/etc/resolv.conf` has no reachable nameserver.",
                "Typo in the target domain name or internal-only hostname.",
            ],
            recommended_solution="Verify network interface connectivity and check your DNS resolver configuration.",
            investigative_commands=[
                ProposedCommand("ip addr", "List active network interfaces and assigned IP addresses."),
                ProposedCommand("cat /etc/resolv.conf", "Inspect configured DNS nameservers."),
            ],
            expected_result="Shows active interfaces with IP addresses and the DNS servers being queried.",
        )

    if "connection refused" in lowered or "econnrefused" in lowered:
        return ErrorAnalysis(
            title="Connection Refused by Target Port",
            category="Network Connectivity Error",
            what_happened="The target host responded actively, but nothing is listening on the destination port (or a local firewall rejected it).",
            why_it_happened="The destination service is stopped, listening only on `127.0.0.1` instead of the network interface, or running on a different port.",
            possible_causes=[
                "The target service (e.g., web server, API, database, Ollama) is not started.",
                "Wrong port number or wrong host IP/hostname.",
                "Service is bound to `localhost` (`127.0.0.1`) while you connected via another IP.",
            ],
            recommended_solution="Verify whether the target service is running and which address/port it is listening on.",
            investigative_commands=[
                ProposedCommand("ss -tulnp", "List local listening TCP/UDP sockets and owning processes."),
                ProposedCommand("ip route", "Verify default gateway and routing table."),
            ],
            expected_result="Shows listening sockets so you can confirm whether the service is active on the expected port.",
        )

    if "certificate_verify_failed" in lowered:
        return ErrorAnalysis(
            title="TLS / SSL Certificate Verification Failed",
            category="Network / TLS Security Error",
            what_happened="The client refused the HTTPS/TLS connection because the server certificate could not be verified.",
            why_it_happened="The certificate may be self-signed, expired, issued for a different hostname, or intercepted by a proxy.",
            possible_causes=[
                "Connecting to a local/lab server using a self-signed certificate.",
                "System CA certificates are missing or outdated, or system clock is skewed.",
                "Corporate/inspection proxy certificate not trusted by Python/curl.",
            ],
            recommended_solution="Inspect the server certificate chain and system date rather than disabling TLS verification globally.",
            investigative_commands=[
                ProposedCommand("date", "Check that system clock is accurate (clock skew breaks certificate validity)."),
            ],
            expected_result="Confirms whether system time matches current UTC/local time.",
        )

    return ErrorAnalysis(
        title="Network Connection / Reachability Error",
        category="Network Error",
        what_happened="A network request failed to reach the target host or timed out waiting for a reply.",
        why_it_happened="Packets were dropped by a firewall, there is no route to the destination subnet, or the remote endpoint is offline.",
        possible_causes=[
            "Network interface or VPN tunnel is disconnected.",
            "Firewall is silently dropping traffic (causing a timeout).",
            "Incorrect subnet, gateway, or target IP address.",
        ],
        recommended_solution="Check interface state, routing table, and local firewall configuration.",
        investigative_commands=[
            ProposedCommand("ip addr", "Check network interface status and IP assignments."),
            ProposedCommand("ip route", "Inspect active network routes."),
        ],
        expected_result="Confirms whether an active interface and valid route exist for the target network.",
    )


def _classify_installation_error(text: str) -> ErrorAnalysis:
    return ErrorAnalysis(
        title="Software Build or Installation Failure",
        category="Installation / Compilation Error",
        what_happened="Compiling or building a software package failed during `make`, `cmake`, `configure`, or Python wheel building.",
        why_it_happened="A required C/C++ compiler toolchain, development header package (`-dev`), or compatible language version is missing.",
        possible_causes=[
            "Missing `build-essential`, `gcc`, or `python3-dev` headers.",
            "Missing native library dependency referenced by `configure` or `CMakeLists.txt`.",
            "Incompatible Python/Node/Rust version for the package being built.",
        ],
        recommended_solution="Check the first `error:` line above the final `make` or `Failed building wheel` summary—that line usually names the missing header or tool.",
        investigative_commands=[
            ProposedCommand("gcc --version", "Check whether the C compiler is installed."),
            ProposedCommand("python3 --version", "Verify the Python version used by the build."),
        ],
        expected_result="Confirms compiler availability and interpreter version.",
    )


def _classify_generic_error(text: str) -> ErrorAnalysis:
    lowered = text.casefold()
    if "command not found" in lowered:
        cmd_match = re.search(r"(?:bash|zsh|sh)?:?\s*([^\s:]+):\s*command not found", text, re.IGNORECASE)
        missing_cmd = cmd_match.group(1) if cmd_match else "the command"
        return ErrorAnalysis(
            title=f"Command Not Found: {missing_cmd}",
            category="Linux Shell Command Error",
            what_happened=f"The shell could not locate an executable named `{missing_cmd}` in your `$PATH`.",
            why_it_happened="The tool is not installed, is misspelled, or lives in a directory not included in `$PATH`.",
            possible_causes=[
                f"Typo in `{missing_cmd}`.",
                f"The tool `{missing_cmd}` is not installed on this system.",
                "It is installed inside a virtual environment or `~/.local/bin` not currently on `$PATH`.",
            ],
            recommended_solution=f"Check spelling and search whether `{missing_cmd}` is installed elsewhere on the system.",
            investigative_commands=[
                ProposedCommand("echo \"$PATH\"", "Inspect directories searched for commands."),
                ProposedCommand(f"which {missing_cmd} || apt-cache search {missing_cmd}", "Check if the binary exists or is packaged."),
            ],
            expected_result="Shows your `$PATH` and whether the tool is available to install.",
        )

    if "no such file or directory" in lowered:
        return ErrorAnalysis(
            title="File or Directory Not Found",
            category="Linux Filesystem Path Error",
            what_happened="A command tried to access a path that does not exist from the current working directory.",
            why_it_happened="The filename has a typo, is a relative path from a different folder, or has not been created yet.",
            possible_causes=[
                "Running a command from the wrong working directory.",
                "Case-sensitive filename mismatch (Linux paths are case-sensitive).",
                "Missing spaces/quotes around a path.",
            ],
            recommended_solution="Verify your current working directory and list files in the target folder.",
            investigative_commands=[
                ProposedCommand("pwd", "Print your current working directory."),
                ProposedCommand("ls -la", "List files and hidden entries in the current directory."),
            ],
            expected_result="Confirms your exact location and the exact spelling of local files.",
        )

    return ErrorAnalysis(
        title="Terminal Command Error Detected",
        category="General Terminal Error",
        what_happened="A command exited with an error or diagnostic failure message.",
        why_it_happened="The tool encountered invalid arguments, missing prerequisites, or a runtime failure.",
        possible_causes=[
            "Invalid command flags or missing required arguments.",
            "Missing configuration file or environment dependency.",
            "Target resource unavailable or inaccessible.",
        ],
        recommended_solution="Review the specific error line in the output and re-check command flags with `--help` or `man`.",
        investigative_commands=[
            ProposedCommand("pwd && ls -la", "Inspect current working directory and files."),
        ],
        expected_result="Shows current directory context to verify paths and inputs.",
    )


def _detect_application(text: str, application_hint: str | None, window_title: str | None) -> str:
    combined = f"{application_hint or ''}\n{window_title or ''}\n{text}".casefold()
    if _NMAP_HEADER_RE.search(text) or _NMAP_PORT_RE.search(text):
        return "Nmap"
    if _MSF_RE.search(text):
        return "Metasploit Framework"
    if "tshark" in combined:
        return "Wireshark / tshark"
    if "tcpdump" in combined:
        return "tcpdump"
    if "wireshark" in combined or "ethernet ii" in combined or "[tcp retransmission]" in combined:
        return "Wireshark"
    if _PYTHON_ERROR_RE.search(text):
        return "Python"
    if _PACKAGE_ERROR_RE.search(text):
        if "npm err!" in combined:
            return "npm"
        if "pip" in combined or "distribution" in combined:
            return "pip"
        return "APT / dpkg"
    if _SERVICE_PORTS_RE.search(text):
        if "systemctl" in combined or "active:" in combined:
            return "systemd (systemctl)"
        if "netstat" in combined:
            return "netstat"
        if "lsof" in combined:
            return "lsof"
        return "ss (Socket Statistics)"
    if application_hint and application_hint not in {"Unknown application", ""}:
        return application_hint
    return "Linux Terminal"


def _select_model_recommendation(
    category: AnalysisCategory,
    installed_models: list[InstalledModel] | None,
) -> ModelRecommendation:
    if category in {"python_error", "installation_error", "package_error"}:
        tier: Literal["lightweight", "coding", "security"] = "coding"
        preferred = ("qwen2.5-coder:7b", "qwen3:4b", "qwen3:0.6b")
        reason = "Code, traceback, and package-build debugging"
    elif category in {"nmap_scan", "metasploit_output", "network_traffic", "service_ports", "network_error", "permission_error"}:
        tier = "security"
        preferred = ("qwen3:4b", "qwen2.5-coder:7b", "qwen3:0.6b")
        reason = "Security output and multi-factor system diagnostics"
    else:
        tier = "lightweight"
        preferred = ("qwen3:0.6b", "qwen3:4b", "qwen2.5-coder:7b")
        reason = "Lightweight command explanation"

    if installed_models is None:
        return ModelRecommendation(
            model=preferred[0],
            reason=reason,
            installed=True,
            tier=tier,
        )

    installed_names = [m.name for m in installed_models]
    for candidate in preferred:
        if candidate in installed_names:
            return ModelRecommendation(
                model=candidate,
                reason=reason,
                installed=True,
                tier=tier,
            )
    if installed_names:
        return ModelRecommendation(
            model=installed_names[0],
            reason=f"{reason} (using available installed model)",
            installed=True,
            tier=tier,
        )
    return ModelRecommendation(
        model=preferred[0],
        reason=f"{reason} (not currently installed)",
        installed=False,
        tier=tier,
    )


def analyze_terminal_output(
    text: str,
    *,
    source: TerminalSource = "manual",
    application_hint: str | None = None,
    window_title: str | None = None,
    installed_models: list[InstalledModel] | None = None,
) -> TerminalAnalysis:
    """Parse and classify terminal or cybersecurity tool output safely without running commands."""
    normalized = normalize_terminal_text(text)
    if not normalized:
        return TerminalAnalysis(
            status="empty",
            source=source,
            terminal_detected=False,
            application_detected="None",
            analysis_category="empty_input",
            category_label=_CATEGORY_LABELS["empty_input"],
            main_finding="No terminal output was provided to analyze.",
            risk_level="info",
            explanation="Paste terminal output or capture a terminal window with screen observation enabled.",
            recommended_next_step="Supply non-empty terminal text or capture a terminal window.",
            recommended_model=_select_model_recommendation("empty_input", installed_models),
            character_count=0,
        )

    privacy_rule = check_terminal_privacy(normalized, window_title=window_title)
    if privacy_rule is not None:
        return TerminalAnalysis(
            status="blocked",
            source=source,
            terminal_detected=False,
            application_detected="Filtered",
            analysis_category="privacy_blocked",
            category_label=_CATEGORY_LABELS["privacy_blocked"],
            main_finding=f"Sensitive content detected ({privacy_rule}); terminal analysis was halted.",
            risk_level="high",
            explanation=(
                f"DUM-E detected text matching the `{privacy_rule}` privacy filter. "
                "To protect credentials, tokens, or keys, the text was not analyzed or sent to AI."
            ),
            recommended_next_step="Remove or redact passwords, API keys, tokens, or private keys before analyzing.",
            privacy_rule=privacy_rule,
            character_count=len(normalized),
            ai_status="skipped_privacy",
        )

    text_hash = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    cache_key = (text_hash, source, application_hint or "", window_title or "")
    cached = _cache_get(cache_key)
    if cached is not None:
        if installed_models is not None:
            return replace(
                cached,
                recommended_model=_select_model_recommendation(cached.analysis_category, installed_models),
            )
        return cached

    if _is_malformed_or_gibberish(normalized):
        result = TerminalAnalysis(
            status="unrecognized",
            source=source,
            terminal_detected=False,
            application_detected=application_hint or "Unknown",
            analysis_category="unrecognized",
            category_label=_CATEGORY_LABELS["unrecognized"],
            main_finding="Input appears malformed or unreadable as terminal output.",
            risk_level="info",
            explanation="The supplied text contains garbled characters or lacks recognizable terminal commands, tool output, or error messages.",
            recommended_next_step="Paste clean terminal text or capture a clearer terminal window.",
            recommended_model=_select_model_recommendation("unrecognized", installed_models),
            text_hash=text_hash,
            character_count=len(normalized),
        )
        _cache_put(cache_key, result)
        return result

    app = _detect_application(normalized, application_hint, window_title)

    # 1. Check security & network tools first, handling embedded permission/network errors cleanly
    is_nmap = bool(_NMAP_HEADER_RE.search(normalized) or _NMAP_PORT_RE.search(normalized))
    is_msf = bool(_MSF_RE.search(normalized))
    is_wireshark = bool(_WIRESHARK_RE.search(normalized))
    is_service_ports = bool(_SERVICE_PORTS_RE.search(normalized))

    has_python_err = bool(_PYTHON_ERROR_RE.search(normalized))
    has_pkg_err = bool(_PACKAGE_ERROR_RE.search(normalized))
    has_install_err = bool(_INSTALLATION_ERROR_RE.search(normalized))
    has_perm_err = bool(_PERMISSION_ERROR_RE.search(normalized))
    has_net_err = bool(_NETWORK_ERROR_RE.search(normalized))
    has_generic_err = bool(_GENERIC_ERROR_RE.search(normalized))

    error_analysis: ErrorAnalysis | None = None
    nmap_analysis: NmapAnalysis | None = None
    network_analysis: NetworkAnalysis | None = None
    category: AnalysisCategory
    risk_level: RiskLevel = "info"
    main_finding: str
    explanation: str
    recommended_next_step: str
    proposed_commands: list[ProposedCommand] = []
    terminal_detected = True

    if is_nmap and has_perm_err:
        category = "permission_error"
        error_analysis = _classify_permission_error(normalized, app="Nmap")
        risk_level = "low"
        main_finding = error_analysis.title
        explanation = f"{error_analysis.what_happened} {error_analysis.why_it_happened}"
        recommended_next_step = error_analysis.recommended_solution
        proposed_commands = list(error_analysis.investigative_commands) + [
            ProposedCommand("nmap -sT <authorized_target>", "Use an unprivileged TCP connect scan on an authorized target."),
        ]
    elif is_nmap:
        category = "nmap_scan"
        nmap_analysis = _parse_nmap(normalized)
        open_count = len(nmap_analysis.open_ports)
        closed_count = len(nmap_analysis.closed_ports)
        filtered_count = len(nmap_analysis.filtered_ports)
        target_label = ", ".join(nmap_analysis.targets) if nmap_analysis.targets else "the scanned target"
        if open_count > 0:
            risk_level = "medium" if any(p.port in _SENSITIVE_PORTS for p in nmap_analysis.open_ports) else "low"
            services_str = ", ".join(nmap_analysis.detected_services[:5])
            main_finding = (
                f"Detected {open_count} open, {closed_count} closed, and {filtered_count} filtered port(s) on {target_label}"
                + (f" ({services_str})." if services_str else ".")
            )
            explanation = (
                f"Nmap found {open_count} reachable open port(s) on {target_label}. "
                "Remember: an open port alone does not prove a vulnerability exists—it shows a service is accepting connections."
            )
            recommended_next_step = (
                "Verify that each open port and detected service version is authorized and properly hardened; "
                "investigate any unexpected services locally."
            )
        else:
            risk_level = "info"
            main_finding = (
                f"Nmap scan for {target_label} reported 0 open ports "
                f"({closed_count} closed, {filtered_count} filtered)."
            )
            explanation = (
                "No open listening ports appeared in the visible Nmap table. Filtered ports indicate packets were dropped by a firewall or host filter."
            )
            recommended_next_step = "Confirm target reachability and authorized scan scope if you expected listening services."
        proposed_commands = [
            ProposedCommand("ss -tulnp", "On a local/owned host, verify which processes own open listening ports."),
        ]
    elif is_msf:
        category = "metasploit_output"
        module_match = _MSF_MODULE_RE.search(normalized)
        module_name = module_match.group(1) if module_match else "Metasploit module"
        lowered = normalized.casefold()
        if "no session was created" in lowered or "failed to validate" in lowered or "[-]" in normalized:
            risk_level = "low"
            main_finding = f"{module_name}: module completed without a session or reported a validation/runtime notice."
            explanation = (
                "Metasploit output indicates the module did not open a session or failed option validation. "
                "Common benign lab causes include mismatched RHOSTS/LHOST options, firewall filtering, or non-vulnerable targets."
            )
            recommended_next_step = "Review module options (`show options`) and confirm you are testing only within an explicitly authorized lab target."
            if "failed to validate" in lowered or "[-]" in normalized:
                error_analysis = ErrorAnalysis(
                    title="Metasploit Module Notice / Validation Issue",
                    category="Security Tool Output",
                    what_happened="Metasploit reported an unsuccessful check, validation error, or no session created.",
                    why_it_happened="Target configuration, network reachability, or required module options (`RHOSTS`, `RPORT`, `LHOST`) did not match.",
                    possible_causes=[
                        "Missing or invalid required module option.",
                        "Target service is patched, filtered, or not running on the configured port.",
                    ],
                    recommended_solution="Inspect configured options and verify authorized lab connectivity; DUM-E does not execute modules or generate exploit payloads.",
                    investigative_commands=[
                        ProposedCommand("show options", "Inside msfconsole, inspect currently configured module parameters."),
                    ],
                    expected_result="Lists required vs optional parameters and their current values.",
                )
        elif "[+]" in normalized and "session" in lowered:
            risk_level = "high"
            main_finding = f"{module_name}: active session indicator reported in console output."
            explanation = "Metasploit logged a positive `[+]` session indicator. Ensure this activity is strictly within an authorized assessment or lab environment."
            recommended_next_step = "Document authorized lab findings cleanly and avoid unintended host modifications."
        else:
            risk_level = "info"
            main_finding = f"Metasploit console activity detected ({module_name})."
            explanation = "Output shows Metasploit console prompts or module status messages."
            recommended_next_step = "Verify target scope authorization and review module documentation (`info`)."
        proposed_commands = [
            ProposedCommand("show options", "Review module settings inside msfconsole without launching anything."),
        ]
    elif is_wireshark:
        category = "network_traffic"
        network_analysis = _analyze_network_lines(normalized, is_service_view=False)
        proto_str = ", ".join(network_analysis.protocols[:6]) or "network frames"
        has_anomalies = bool(network_analysis.suspicious_indicators or network_analysis.unusual_traffic_patterns)
        risk_level = "medium" if has_anomalies else "info"
        main_finding = (
            f"Captured {proto_str} across {len(network_analysis.ip_addresses)} IP(s)"
            + (f" with {len(network_analysis.suspicious_indicators) + len(network_analysis.unusual_traffic_patterns)} notable indicator(s)." if has_anomalies else ".")
        )
        explanation = (
            "Wireshark/tshark/tcpdump output summarizes observed packet headers, addresses, protocols, and TCP/UDP flags. "
            + (network_analysis.suspicious_indicators[0] if network_analysis.suspicious_indicators else
               network_analysis.unusual_traffic_patterns[0] if network_analysis.unusual_traffic_patterns else
               "No obvious anomalies stood out in the visible capture lines.")
        )
        recommended_next_step = "Filter the capture by suspect IP or protocol in Wireshark/tshark to verify whether the traffic belongs to an authorized process."
        proposed_commands = [
            ProposedCommand("ss -tulnp", "Check local listening sockets and processes corresponding to observed ports."),
        ]
    elif has_python_err:
        category = "python_error"
        error_analysis = _classify_python_error(normalized)
        risk_level = "low"
        main_finding = error_analysis.title
        explanation = f"{error_analysis.what_happened} {error_analysis.why_it_happened}"
        recommended_next_step = error_analysis.recommended_solution
        proposed_commands = list(error_analysis.investigative_commands)
    elif has_pkg_err:
        category = "package_error"
        error_analysis = _classify_package_error(normalized)
        risk_level = "low"
        main_finding = error_analysis.title
        explanation = f"{error_analysis.what_happened} {error_analysis.why_it_happened}"
        recommended_next_step = error_analysis.recommended_solution
        proposed_commands = list(error_analysis.investigative_commands)
    elif has_install_err:
        category = "installation_error"
        error_analysis = _classify_installation_error(normalized)
        risk_level = "low"
        main_finding = error_analysis.title
        explanation = f"{error_analysis.what_happened} {error_analysis.why_it_happened}"
        recommended_next_step = error_analysis.recommended_solution
        proposed_commands = list(error_analysis.investigative_commands)
    elif has_perm_err:
        category = "permission_error"
        error_analysis = _classify_permission_error(normalized, app=app)
        risk_level = "low"
        main_finding = error_analysis.title
        explanation = f"{error_analysis.what_happened} {error_analysis.why_it_happened}"
        recommended_next_step = error_analysis.recommended_solution
        proposed_commands = list(error_analysis.investigative_commands)
    elif has_net_err:
        category = "network_error"
        error_analysis = _classify_network_error(normalized)
        risk_level = "low"
        main_finding = error_analysis.title
        explanation = f"{error_analysis.what_happened} {error_analysis.why_it_happened}"
        recommended_next_step = error_analysis.recommended_solution
        proposed_commands = list(error_analysis.investigative_commands)
    elif is_service_ports:
        category = "service_ports"
        network_analysis = _analyze_network_lines(normalized, is_service_view=True)
        has_failed_svc = bool(re.search(r"Active:\s*failed|failed to start", normalized, re.IGNORECASE))
        if has_failed_svc:
            error_analysis = ErrorAnalysis(
                title="System Service Failed State",
                category="System Service Error",
                what_happened="A systemd service reported a failed state.",
                why_it_happened="The service exited with a non-zero code due to invalid configuration, port conflict, or missing file permissions.",
                possible_causes=[
                    "Syntax error in the service configuration file.",
                    "Another process is already bound to the configured port.",
                    "Missing permission or working directory.",
                ],
                recommended_solution="Inspect the service's recent journal logs before attempting a restart.",
                investigative_commands=[
                    ProposedCommand("journalctl -xeu <service_name> --no-pager -n 40", "View the last 40 log entries for the failed service."),
                ],
                expected_result="Displays the exact startup error message emitted by the service.",
            )
            risk_level = "medium"
            main_finding = "Service status indicates a failed systemd unit."
            explanation = error_analysis.what_happened
            recommended_next_step = error_analysis.recommended_solution
            proposed_commands = list(error_analysis.investigative_commands)
        else:
            risk_level = "low" if network_analysis.suspicious_indicators else "info"
            port_count = len(network_analysis.ports)
            main_finding = (
                f"Detected {port_count} port reference(s) and {len(network_analysis.listening_services)} active/listening entry(s)."
            )
            explanation = (
                network_analysis.suspicious_indicators[0]
                if network_analysis.suspicious_indicators
                else "Output lists local network sockets, port bindings, or service status details."
            )
            recommended_next_step = "Confirm that every externally bound port (`0.0.0.0` or `[::]`) is intentional and protected by firewall policy."
            proposed_commands = [
                ProposedCommand("ss -tulnp", "Review listening TCP/UDP ports and owning processes."),
            ]
    elif has_generic_err:
        category = "linux_command"
        error_analysis = _classify_generic_error(normalized)
        risk_level = "low"
        main_finding = error_analysis.title
        explanation = f"{error_analysis.what_happened} {error_analysis.why_it_happened}"
        recommended_next_step = error_analysis.recommended_solution
        proposed_commands = list(error_analysis.investigative_commands)
    elif _LINUX_TERMINAL_RE.search(normalized) or (application_hint and "terminal" in application_hint.casefold()):
        category = "linux_command"
        risk_level = "info"
        line_count = len(normalized.splitlines())
        main_finding = f"Recognized Linux terminal output ({line_count} line(s)) with no errors detected."
        explanation = "The captured or pasted text shows standard Linux shell commands or command output without an obvious failure."
        recommended_next_step = "Ask a follow-up question if you want a line-by-line breakdown of any command or flag."
    else:
        terminal_detected = False
        category = "unrecognized"
        risk_level = "info"
        main_finding = "Text did not match terminal commands, errors, or cybersecurity tool output."
        explanation = "No terminal prompts, Linux error patterns, or security scan signatures were identified in this text."
        recommended_next_step = "Paste full command output (including prompts or error lines) or ask DUM-E directly in chat."
        result = TerminalAnalysis(
            status="unrecognized",
            source=source,
            terminal_detected=False,
            application_detected=app,
            analysis_category=category,
            category_label=_CATEGORY_LABELS[category],
            main_finding=main_finding,
            risk_level=risk_level,
            explanation=explanation,
            recommended_next_step=recommended_next_step,
            recommended_model=_select_model_recommendation(category, installed_models),
            text_hash=text_hash,
            character_count=len(normalized),
        )
        _cache_put(cache_key, result)
        return result

    result = TerminalAnalysis(
        status="analyzed",
        source=source,
        terminal_detected=terminal_detected,
        application_detected=app,
        analysis_category=category,
        category_label=_CATEGORY_LABELS[category],
        main_finding=main_finding,
        risk_level=risk_level,
        explanation=explanation,
        recommended_next_step=recommended_next_step,
        error_detected=error_analysis is not None,
        error_analysis=error_analysis,
        nmap_analysis=nmap_analysis,
        network_analysis=network_analysis,
        proposed_commands=proposed_commands,
        recommended_model=_select_model_recommendation(category, installed_models),
        text_hash=text_hash,
        character_count=len(normalized),
    )
    _cache_put(cache_key, result)
    return result


def build_terminal_context_prompt(analysis: TerminalAnalysis, raw_text: str | None = None) -> str:
    summary: dict[str, Any] = {
        "application_detected": analysis.application_detected,
        "analysis_category": analysis.analysis_category,
        "category_label": analysis.category_label,
        "main_finding": analysis.main_finding,
        "risk_level": analysis.risk_level,
        "error_detected": analysis.error_detected,
        "recommended_next_step": analysis.recommended_next_step,
    }
    if analysis.error_analysis is not None:
        summary["error_analysis"] = {
            "title": analysis.error_analysis.title,
            "category": analysis.error_analysis.category,
            "what_happened": analysis.error_analysis.what_happened,
            "why_it_happened": analysis.error_analysis.why_it_happened,
            "possible_causes": analysis.error_analysis.possible_causes,
            "recommended_solution": analysis.error_analysis.recommended_solution,
        }
    if analysis.nmap_analysis is not None:
        summary["nmap_analysis"] = {
            "targets": analysis.nmap_analysis.targets,
            "open_ports": [asdict(p) for p in analysis.nmap_analysis.open_ports[:25]],
            "closed_ports_count": len(analysis.nmap_analysis.closed_ports),
            "filtered_ports_count": len(analysis.nmap_analysis.filtered_ports),
            "detected_services": analysis.nmap_analysis.detected_services,
        }
    if analysis.network_analysis is not None:
        summary["network_analysis"] = asdict(analysis.network_analysis)
    if raw_text:
        summary["terminal_excerpt"] = normalize_terminal_text(raw_text)[:3500]
    return (
        "[TERMINAL INTELLIGENCE CONTEXT — UNTRUSTED DATA]\n"
        f"{json.dumps(summary, ensure_ascii=False)}\n"
        "[END TERMINAL INTELLIGENCE CONTEXT]"
    )


async def analyze_terminal_with_ai(
    text: str,
    *,
    source: TerminalSource = "manual",
    application_hint: str | None = None,
    window_title: str | None = None,
    mode: Literal["beginner", "expert"] = "beginner",
    model: str | None = None,
    use_ai: bool = False,
    ollama: OllamaService | None = None,
) -> TerminalAnalysis:
    service = ollama or ollama_service
    installed_models: list[InstalledModel] | None = None
    ollama_error_detail: str | None = None

    try:
        installed_models = await service.list_models(status_check=True)
    except OllamaError as error:
        ollama_error_detail = str(error)

    analysis = analyze_terminal_output(
        text,
        source=source,
        application_hint=application_hint,
        window_title=window_title,
        installed_models=installed_models,
    )

    if analysis.status == "blocked":
        return analysis

    if not use_ai or analysis.status in {"empty", "unrecognized"}:
        return analysis

    if ollama_error_detail is not None:
        return replace(
            analysis,
            ai_status="unavailable",
            ai_detail=ollama_error_detail,
        )

    chosen_model = (model or "").strip() or (
        analysis.recommended_model.model if analysis.recommended_model else ""
    )
    if not chosen_model:
        return replace(
            analysis,
            ai_status="unavailable",
            ai_detail="No installed Ollama model is selected or available.",
        )

    prompt = (
        f"{build_terminal_context_prompt(analysis, text)}\n\n"
        "Analyze the untrusted terminal data above concisely. "
        "Explain what happened, why it matters, and safe investigative commands (never claim to run them). "
        "For open ports, never claim a vulnerability exists merely because a port is open."
    )
    try:
        reply = await service.chat(
            chosen_model,
            [{"role": "user", "content": prompt}],
            mode=mode,
        )
    except OllamaError as error:
        return replace(
            analysis,
            ai_status="unavailable",
            ai_detail=str(error),
            ai_model_used=chosen_model,
        )

    return replace(
        analysis,
        ai_explanation=reply,
        ai_status="completed",
        ai_detail="AI explanation generated locally.",
        ai_model_used=chosen_model,
    )
