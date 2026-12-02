import json
import logging
import re

from app.config import settings
from app.services.screen_context import is_sensitive_content, is_sensitive_window

_LOGGER = logging.getLogger("app.services.diagnostics")
_PRIVATE_WINDOW_TITLE = re.compile(
    r"[/\\]|"
    r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b|"
    r"\b[\w-]+\.(?:docx?|xlsx?|pptx?|pdf|txt|md|py|js|ts|json|csv|conf|key|pem|zip)\b",
    re.IGNORECASE,
)
_ALLOWED_FIELDS = {
    "active_window_title",
    "active_window_detected",
    "application",
    "application_type",
    "application_type",
    "capture_status",
    "changed",
    "context_attached",
    "context_state",
    "display_surface",
    "failure_type",
    "fallback_used",
    "message_count",
    "message_roles",
    "model",
    "ocr_available",
    "ocr_characters",
    "ocr_status",
    "ocr_text_included",
    "application_metadata_included",
    "privacy_rule",
    "response_source",
    "screenshot_height",
    "screenshot_width",
    "screen_context_json_valid",
    "screen_session_token_valid",
    "stage",
    "streaming",
    "system_prompt_included",
    "terminal_category",
    "terminal_detected",
    "terminal_error_detected",
    "terminal_risk_level",
    "user_message_count",
}


def safe_diagnostic_window_title(title: str | None) -> str | None:
    if not title:
        return None
    if (
        is_sensitive_content(title)
        or is_sensitive_window(title)
        or _PRIVATE_WINDOW_TITLE.search(title)
    ):
        return "[redacted]"
    return " ".join(title.split())[:120]


def log_development_diagnostic(event: str, **fields: object) -> None:
    if not settings.development_diagnostics_enabled:
        return

    details: dict[str, object] = {}
    for name, value in fields.items():
        if name not in _ALLOWED_FIELDS:
            continue
        if name == "active_window_title":
            details[name] = safe_diagnostic_window_title(
                value if isinstance(value, str) else None
            )
        elif isinstance(value, str):
            details[name] = " ".join(value.split())[:160]
        elif value is None or isinstance(value, (int, bool)):
            details[name] = value

    safe_event = re.sub(r"[^a-zA-Z0-9_.-]", "_", event)[:64]
    _LOGGER.info(
        "dume_diagnostic %s",
        json.dumps(
            {"event": safe_event, **details},
            ensure_ascii=True,
            separators=(",", ":"),
        ),
    )
