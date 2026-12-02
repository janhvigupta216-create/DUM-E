import hashlib
import json
import os
import re
import subprocess
from dataclasses import asdict, dataclass, is_dataclass
from datetime import datetime, timezone
from typing import Any, Literal

ApplicationType = Literal[
    "terminal",
    "code_editor",
    "browser",
    "security_tool",
    "other",
    "unknown",
]
SensitiveContentRule = Literal[
    "password_keyword",
    "passphrase_keyword",
    "one_time_credential_keyword",
    "recovery_phrase_keyword",
    "seed_phrase_keyword",
    "private_key_keyword",
    "secret_key_keyword",
    "credit_card_number_keyword",
    "card_verification_keyword",
    "api_key_assignment",
    "access_token_assignment",
    "refresh_token_assignment",
    "client_secret_assignment",
    "authorization_assignment",
    "credential_assignment",
    "aws_access_key_pattern",
    "github_token_pattern",
    "tavily_key_pattern",
    "bearer_token_pattern",
]
ScreenPrivacyRule = Literal["sensitive_window_title"] | SensitiveContentRule

_SENSITIVE_CONTENT_RULES: tuple[
    tuple[SensitiveContentRule, re.Pattern[str]],
    ...,
] = (
    ("password_keyword", re.compile(r"\bpassword\b", re.IGNORECASE)),
    ("passphrase_keyword", re.compile(r"\bpassphrase\b", re.IGNORECASE)),
    (
        "one_time_credential_keyword",
        re.compile(r"\bone[- ]time (?:password|code|pin)\b", re.IGNORECASE),
    ),
    ("recovery_phrase_keyword", re.compile(r"\brecovery phrase\b", re.IGNORECASE)),
    ("seed_phrase_keyword", re.compile(r"\bseed phrase\b", re.IGNORECASE)),
    ("private_key_keyword", re.compile(r"\bprivate key\b", re.IGNORECASE)),
    ("secret_key_keyword", re.compile(r"\bsecret key\b", re.IGNORECASE)),
    ("credit_card_number_keyword", re.compile(r"\bcredit card number\b", re.IGNORECASE)),
    (
        "card_verification_keyword",
        re.compile(r"\b(?:card verification value|cvv)\b", re.IGNORECASE),
    ),
    (
        "api_key_assignment",
        re.compile(r"\bapi[\s_-]?key\s*[:=]\s*\S+", re.IGNORECASE),
    ),
    (
        "access_token_assignment",
        re.compile(r"\baccess[\s_-]?token\s*[:=]\s*\S+", re.IGNORECASE),
    ),
    (
        "refresh_token_assignment",
        re.compile(r"\brefresh[\s_-]?token\s*[:=]\s*\S+", re.IGNORECASE),
    ),
    (
        "client_secret_assignment",
        re.compile(r"\bclient[\s_-]?secret\s*[:=]\s*\S+", re.IGNORECASE),
    ),
    (
        "authorization_assignment",
        re.compile(r"\bauthorization\s*[:=]\s*\S+", re.IGNORECASE),
    ),
    (
        "credential_assignment",
        re.compile(r"\bcredential\s*[:=]\s*\S+", re.IGNORECASE),
    ),
    (
        "aws_access_key_pattern",
        re.compile(r"\bAKIA[A-Z0-9]{16}\b", re.IGNORECASE),
    ),
    (
        "github_token_pattern",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", re.IGNORECASE),
    ),
    (
        "tavily_key_pattern",
        re.compile(r"\btvly-[A-Za-z0-9_-]{20,}\b", re.IGNORECASE),
    ),
    (
        "bearer_token_pattern",
        re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}\b", re.IGNORECASE),
    ),
)
SENSITIVE_WINDOW = re.compile(
    r"\b(password|passphrase|credential|secret|private key|vault|login|"
    r"sign[\s-]?in|authentication|authorization|"
    r"bitwarden|keepass|1password|banking|payment|wallet)\b",
    re.IGNORECASE,
)
TERMINAL_PATTERN = re.compile(
    r"(?:^|\n)\s*(?:[$#>]\s+\S|"
    r"(?:┌──|└─|┌─).{0,80}[$#]|"
    r"[\w.-]+@[\w.-]+:[^\n]*[$#])|"
    r"\b(?:traceback|command not found|permission denied|"
    r"zsh:|bash:|root@[\w.-]+)\b",
    re.IGNORECASE,
)
ERROR_PATTERN = re.compile(
    r"\b(error|exception|failed|failure|not found|permission denied|"
    r"access denied|traceback|syntaxerror|typeerror|connection refused|"
    r"fatal:|error:)\b",
    re.IGNORECASE,
)
SCREEN_REFERENCE = re.compile(
    r"\b(?:this|that|my|the)\s+(?:screen|window|terminal|command|error|"
    r"code|page|application|app|output|screenshot)\b|"
    r"\b(?:what (?:do you|can you) see|what(?:'s| is) visible|"
    r"on my screen|visible on my screen|shown on screen)\b|"
    r"\b(?:what|which)\s+(?:application|app|program)\s+am\s+i\s+using\b|"
    r"\bwhich\s+(?:commands?|text|output)\s+(?:are\s+)?visible\b|"
    r"\bwhat\s+does\s+(?:the\s+)?output\s+mean\b|"
    r"\bexplain\s+(?:the\s+)?(?:visible\s+)?output\b|"
    r"\bwhat\s+(?:command|text|output)\s+(?:is\s+)?visible\b|"
    r"\bwhat\s+am\s+i\s+looking\s+at\b|"
    r"\b(?:why is|why does|help me with)\s+(?:this|that|the)\s+"
    r"(?:command|error|output|screen|window|code)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ActiveWindow:
    application: str | None
    title: str | None
    width: int | None
    height: int | None


@dataclass(frozen=True)
class ScreenContext:
    captured_at: datetime
    application: str
    application_type: ApplicationType
    window_title: str | None
    display_surface: str
    width: int
    height: int
    text: str
    is_terminal: bool
    has_error: bool
    suggestion: str | None
    suggestion_id: str | None
    fingerprint: str
    terminal_analysis: Any | None = None


def is_sensitive_window(title: str | None) -> bool:
    return bool(title and SENSITIVE_WINDOW.search(title))


def is_sensitive_content(text: str) -> bool:
    return sensitive_content_rule(text) is not None


def sensitive_content_rule(text: str) -> SensitiveContentRule | None:
    matches = [
        (match.start(), index, rule)
        for index, (rule, pattern) in enumerate(_SENSITIVE_CONTENT_RULES)
        if (match := pattern.search(text)) is not None
    ]
    if not matches:
        return None
    return min(matches)[2]


def is_screen_related_question(question: str) -> bool:
    return bool(SCREEN_REFERENCE.search(question))


def create_screen_context(
    *,
    text: str,
    active_window: ActiveWindow | None,
    window_label: str | None,
    display_surface: Literal["monitor", "window", "browser", "unknown"],
    width: int,
    height: int,
    captured_at: datetime | None = None,
) -> ScreenContext:
    clean_text = "\n".join(line.rstrip() for line in text.splitlines()).strip()[:6000]
    title = (
        active_window.title if active_window and active_window.title
        else _clean_label(window_label)
    )
    app = (
        active_window.application if active_window and active_window.application
        else _infer_application(title, clean_text)
    )
    terminal = _looks_like_terminal(app, clean_text)
    application_type = _application_type(app, title, clean_text)
    has_error = bool(ERROR_PATTERN.search(clean_text))
    suggestion = (
        "A visible error was detected. Ask DUM-E to explain it; no commands will be run."
        if has_error
        else None
    )
    suggestion_id = (
        hashlib.sha256(clean_text.casefold().encode("utf-8")).hexdigest()[:20]
        if suggestion
        else None
    )
    timestamp = captured_at or datetime.now(timezone.utc)
    digest = hashlib.sha256(
        f"{app}\n{title}\n{width}x{height}\n{clean_text}".encode("utf-8")
    ).hexdigest()
    return ScreenContext(
        captured_at=timestamp,
        application=app,
        application_type=application_type,
        window_title=title,
        display_surface=display_surface,
        width=width,
        height=height,
        text=clean_text,
        is_terminal=terminal,
        has_error=has_error,
        suggestion=suggestion,
        suggestion_id=suggestion_id,
        fingerprint=digest,
    )


def detect_active_window() -> ActiveWindow | None:
    if os.environ.get("XDG_SESSION_TYPE", "").lower() != "x11":
        return None
    if not os.environ.get("DISPLAY"):
        return None

    try:
        active_id_text = subprocess.run(
            ["xdotool", "getactivewindow"],
            check=True,
            capture_output=True,
            text=True,
            timeout=0.8,
        ).stdout.strip()
        active_id = int(active_id_text, 10)
        windows = subprocess.run(
            ["wmctrl", "-lpGx"],
            check=True,
            capture_output=True,
            text=True,
            timeout=0.8,
        ).stdout.splitlines()
    except (OSError, subprocess.SubprocessError):
        return None
    except ValueError:
        return None

    for line in windows:
        columns = line.split(None, 9)
        if len(columns) < 9:
            continue
        try:
            window_id = int(columns[0], 16)
            width = int(columns[5])
            height = int(columns[6])
        except (ValueError, IndexError):
            continue
        if window_id != active_id:
            continue
        window_class = columns[8]
        title = columns[9][:200] if len(columns) > 9 else None
        application = _application_from_class(window_class) or _infer_application(title, "")
        return ActiveWindow(application, title, width, height)
    return None


def build_screen_context_prompt(context: ScreenContext) -> str:
    observation: dict[str, Any] = {
        "captured_at": context.captured_at.isoformat(),
        "active_application": context.application,
        "application_type": context.application_type,
        "window_title": context.window_title,
        "display_surface": context.display_surface,
        "screen_dimensions": {
            "width": context.width,
            "height": context.height,
        },
        "visible_text": context.text,
        "ocr_text_available": bool(context.text),
        "terminal_detected": context.is_terminal,
        "error_detected": context.has_error,
    }
    if context.terminal_analysis is not None:
        analysis_data = (
            asdict(context.terminal_analysis)
            if is_dataclass(context.terminal_analysis)
            else context.terminal_analysis
        )
        if isinstance(analysis_data, dict) and (
            analysis_data.get("terminal_detected") or analysis_data.get("error_detected")
        ):
            observation["terminal_intelligence"] = {
                "application_detected": analysis_data.get("application_detected"),
                "analysis_category": analysis_data.get("analysis_category"),
                "main_finding": analysis_data.get("main_finding"),
                "risk_level": analysis_data.get("risk_level"),
                "recommended_next_step": analysis_data.get("recommended_next_step"),
                "error_analysis": analysis_data.get("error_analysis"),
                "nmap_analysis": analysis_data.get("nmap_analysis"),
                "network_analysis": analysis_data.get("network_analysis"),
            }
    return (
        "[SCREEN CONTEXT DATA — JSON]\n"
        f"{json.dumps(observation, ensure_ascii=False)}\n"
        "[END SCREEN CONTEXT DATA]"
    )


def _clean_label(label: str | None) -> str | None:
    if label is None:
        return None
    clean = " ".join(label.split())[:200]
    return clean or None


def _application_from_class(window_class: str) -> str | None:
    components = [component for component in re.split(r"[.\s]+", window_class) if component]
    if not components:
        return None
    return _application_label(components[-1])


def _application_label(name: str) -> str:
    normalized = name.casefold().replace("_", "-")
    labels = {
        "burpsuite": "Burp Suite",
        "wireshark": "Wireshark",
        "code": "Visual Studio Code",
        "firefox": "Firefox",
        "chromium": "Chromium",
        "xfce4-terminal": "XFCE Terminal",
        "gnome-terminal": "GNOME Terminal",
        "xterm": "XTerm",
        "kitty": "Kitty Terminal",
        "alacritty": "Alacritty",
    }
    return labels.get(normalized, name[:100])


def _infer_application(title: str | None, text: str) -> str:
    evidence = f"{title or ''}\n{text}".casefold()
    applications = (
        ("burp suite", "Burp Suite"),
        ("wireshark", "Wireshark"),
        ("visual studio code", "Visual Studio Code"),
        ("vscode", "Visual Studio Code"),
        ("code -", "Visual Studio Code"),
        ("nmap", "Nmap"),
        ("firefox", "Firefox"),
        ("chromium", "Chromium"),
        ("xfce4-terminal", "XFCE Terminal"),
        ("xfce terminal", "XFCE Terminal"),
        ("gnome-terminal", "GNOME Terminal"),
        ("terminal", "Terminal"),
    )
    for marker, application in applications:
        if marker in evidence:
            return application
    return "Unknown application"


def _application_type(
    application: str,
    title: str | None,
    text: str,
) -> ApplicationType:
    if _looks_like_terminal(application, text):
        return "terminal"

    evidence = f"{application}\n{title or ''}".casefold()
    if any(marker in evidence for marker in ("visual studio code", "vscode", "code editor")):
        return "code_editor"
    if any(marker in evidence for marker in ("firefox", "chromium", "chrome", "browser")):
        return "browser"
    if any(marker in evidence for marker in ("burp suite", "wireshark", "nmap", "kali")):
        return "security_tool"
    if application != "Unknown application":
        return "other"
    return "unknown"


def _looks_like_terminal(application: str, text: str) -> bool:
    if "terminal" in application.casefold() or "console" in application.casefold():
        return True
    return bool(TERMINAL_PATTERN.search(text))
