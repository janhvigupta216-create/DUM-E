import asyncio
import base64
import binascii
import secrets
import threading
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Literal
from urllib.parse import urlsplit

from app.config import settings
from app.services.ocr_engine import (
    MAX_SCREENSHOT_BYTES,
    LocalOcrEngine,
    OcrAvailabilityState,
    OcrProcessingError,
    OcrUnavailableError,
    PreparedScreenshot,
    ScreenImageError,
    fingerprint_distance,
    local_ocr_engine,
    prepare_screenshot,
)
from app.services.screen_context import (
    ScreenContext,
    ScreenPrivacyRule,
    create_screen_context,
    detect_active_window,
    is_sensitive_window,
    sensitive_content_rule,
)
from app.services.diagnostics import log_development_diagnostic
from app.services.terminal_intelligence import analyze_terminal_output

DisplaySurface = Literal["monitor", "window", "browser", "unknown"]
ContextState = Literal["off", "waiting", "fresh", "stale"]


class ScreenObserverError(Exception):
    """Base error for a safe screen observation failure."""


class ScreenConsentRequiredError(ScreenObserverError):
    """Screen capture requires explicit user consent."""


class ScreenObservationConflictError(ScreenObserverError):
    """An observation session is already running or processing a frame."""


class ScreenObservationUnauthorizedError(ScreenObserverError):
    """A capture request did not present the active local session token."""


class ScreenObservationUnavailableError(ScreenObserverError):
    """Screen observation cannot run in the current environment."""


@dataclass(frozen=True)
class ScreenObservationSnapshot:
    state: ContextState
    context: ScreenContext | None


@dataclass(frozen=True)
class ScreenCaptureOutcome:
    changed: bool
    suspended: bool
    context: ScreenContext | None
    detail: str
    ocr_status: Literal["success", "skipped"] = "skipped"
    ocr_characters: int | None = None
    privacy_rule: ScreenPrivacyRule | None = None
    active_application: str | None = None


@dataclass(frozen=True)
class ScreenObserverStatus:
    observation: Literal["off", "on", "analyzing"]
    ocr_available: bool
    ocr_status: OcrAvailabilityState
    ocr_detail: str
    context_state: ContextState
    capture_interval_seconds: int
    context_max_age_seconds: int


class ScreenObserver:
    def __init__(
        self,
        *,
        ocr_engine: LocalOcrEngine | None = None,
        active_window_detector=detect_active_window,
    ) -> None:
        self._ocr = ocr_engine or local_ocr_engine
        self._active_window_detector = active_window_detector
        self._state_lock = threading.RLock()
        self._capture_lock = threading.Lock()
        self._active = False
        self._phase: Literal["on", "analyzing"] = "on"
        self._session_token: str | None = None
        self._last_activity = 0.0
        self._fingerprint: int | None = None
        self._context: ScreenContext | None = None
        self._seen_suggestions: set[str] = set()
        self._context_generation = 0

    def start(self, *, consent: bool) -> str:
        if consent is not True:
            raise ScreenConsentRequiredError(
                "Explicit screen-sharing permission is required before observation can start."
            )
        ocr_availability = self._ocr.availability
        log_development_diagnostic(
            "screen_observation_start",
            capture_status=(
                "ready" if ocr_availability.status == "available" else "failed"
            ),
            ocr_status=ocr_availability.status,
            ocr_available=ocr_availability.status == "available",
        )
        if ocr_availability.status != "available":
            raise ScreenObservationUnavailableError(
                ocr_availability.detail
            )
        try:
            ollama_host = urlsplit(settings.ollama_base_url).hostname
        except ValueError:
            ollama_host = None
        if ollama_host not in {"127.0.0.1", "localhost", "::1"}:
            raise ScreenObservationUnavailableError(
                "Screen context requires an Ollama service on this device."
            )
        with self._state_lock:
            self._expire_if_idle_locked()
            if self._active:
                raise ScreenObservationConflictError(
                    "Screen observation is already active. Stop it before starting another session."
                )
            self._active = True
            self._phase = "on"
            self._session_token = secrets.token_urlsafe(32)
            self._last_activity = time.monotonic()
            self._fingerprint = None
            self._context = None
            self._seen_suggestions.clear()
            self._context_generation += 1
            return self._session_token

    def initialize_ocr(self) -> None:
        self._ocr.check_availability(refresh=True)

    def stop(self) -> None:
        with self._state_lock:
            self._stop_locked()
        self._ocr.cancel()

    def clear_context(self) -> None:
        with self._state_lock:
            self._context = None
            self._fingerprint = None
            self._seen_suggestions.clear()
            self._context_generation += 1

    def status(self) -> ScreenObserverStatus:
        ocr_availability = self._ocr.availability
        with self._state_lock:
            self._expire_if_idle_locked()
            if not self._active:
                state: Literal["off", "on", "analyzing"] = "off"
                context_state: ContextState = "off"
            else:
                state = self._phase
                context_state = self._context_state_locked()
            return ScreenObserverStatus(
                observation=state,
                ocr_available=ocr_availability.status == "available",
                ocr_status=ocr_availability.status,
                ocr_detail=ocr_availability.detail,
                context_state=context_state,
                capture_interval_seconds=settings.screen_observation_interval_seconds,
                context_max_age_seconds=settings.screen_context_max_age_seconds,
            )

    def read_context(self, session_token: str | None) -> ScreenObservationSnapshot:
        with self._state_lock:
            self._expire_if_idle_locked()
            if not self._is_authorized_locked(session_token):
                return ScreenObservationSnapshot("off", None)
            state = self._context_state_locked()
            context = self._context if state in {"fresh", "stale"} else None
            return ScreenObservationSnapshot(state, context)

    def is_session_token_valid(self, session_token: str | None) -> bool:
        with self._state_lock:
            self._expire_if_idle_locked()
            return self._is_authorized_locked(session_token)

    async def capture(
        self,
        *,
        session_token: str,
        image_base64: str,
        display_surface: DisplaySurface,
        window_label: str | None,
    ) -> ScreenCaptureOutcome:
        if not self._capture_lock.acquire(blocking=False):
            raise ScreenObservationConflictError(
                "A screen frame is already being analyzed. Try again in a moment."
            )
        try:
            if not self._is_authorized(session_token):
                raise ScreenObservationUnauthorizedError(
                    "Screen observation is off or this session has expired."
                )
            try:
                image_bytes = _decode_screenshot(image_base64)
            except ScreenImageError as error:
                log_development_diagnostic(
                    "screenshot_capture",
                    capture_status="failed",
                    display_surface=display_surface,
                    failure_type=type(error).__name__,
                )
                raise
            log_development_diagnostic(
                "screenshot_capture",
                capture_status="received",
                display_surface=display_surface,
            )
            return await asyncio.to_thread(
                self._capture_sync,
                session_token,
                image_bytes,
                display_surface,
                window_label,
            )
        finally:
            self._capture_lock.release()

    def _capture_sync(
        self,
        session_token: str,
        image_bytes: bytes,
        display_surface: DisplaySurface,
        window_label: str | None,
    ) -> ScreenCaptureOutcome:
        with self._state_lock:
            if not self._is_authorized_locked(session_token):
                raise ScreenObservationUnauthorizedError(
                    "Screen observation is off or this session has expired."
                )
            self._last_activity = time.monotonic()

        active_window = self._active_window_detector()
        title = (
            active_window.title if active_window is not None and active_window.title
            else window_label
        )
        if is_sensitive_window(title):
            log_development_diagnostic(
                "screen_analysis",
                capture_status="suspended",
                ocr_status="skipped_sensitive_window",
                privacy_rule="sensitive_window_title",
                active_window_detected=active_window is not None,
                active_window_title=title,
                application=active_window.application if active_window else None,
                display_surface=display_surface,
            )
            self._suspend_for_sensitive_content()
            return ScreenCaptureOutcome(
                changed=False,
                suspended=True,
                context=None,
                detail=(
                    "Capture blocked because the active window title matched the "
                    "sensitive-window protection rule (sensitive_window_title). "
                    "Switch to a non-sensitive window before enabling observation."
                ),
                ocr_status="skipped",
                privacy_rule="sensitive_window_title",
                active_application=(
                    active_window.application if active_window is not None else None
                ),
            )

        prepared: PreparedScreenshot | None = None
        try:
            prepared = prepare_screenshot(image_bytes)
            log_development_diagnostic(
                "screenshot_capture",
                capture_status="success",
                display_surface=display_surface,
                screenshot_width=prepared.width,
                screenshot_height=prepared.height,
            )
            duplicate_context: ScreenContext | None = None
            with self._state_lock:
                if not self._is_authorized_locked(session_token):
                    raise ScreenObservationUnauthorizedError(
                        "Screen observation stopped before this frame could be analyzed."
                    )
                previous_fingerprint = self._fingerprint
                self._last_activity = time.monotonic()
                same_frame = (
                    previous_fingerprint is not None
                    and fingerprint_distance(previous_fingerprint, prepared.fingerprint) <= 3
                )
                if same_frame:
                    self._phase = "on"
                    duplicate_context = self._context
                else:
                    self._phase = "analyzing"
                generation = self._context_generation

            if same_frame:
                log_development_diagnostic(
                    "screen_analysis",
                    capture_status="success",
                    ocr_status="skipped_duplicate_frame",
                    ocr_characters=len(duplicate_context.text) if duplicate_context else 0,
                    active_window_detected=active_window is not None,
                    active_window_title=title,
                    application=duplicate_context.application if duplicate_context else None,
                    application_type=(
                        duplicate_context.application_type if duplicate_context else None
                    ),
                    display_surface=display_surface,
                    changed=False,
                )
                return ScreenCaptureOutcome(
                    changed=False,
                    suspended=False,
                    context=duplicate_context,
                    detail="The screen has not changed; OCR was skipped.",
                    ocr_status="skipped",
                    ocr_characters=(
                        len(duplicate_context.text) if duplicate_context else 0
                    ),
                )

            try:
                text = self._ocr.extract_text(prepared.image)
            except (OcrProcessingError, OcrUnavailableError) as error:
                log_development_diagnostic(
                    "screen_ocr",
                    capture_status="success",
                    ocr_status="failed",
                    active_window_detected=active_window is not None,
                    active_window_title=title,
                    display_surface=display_surface,
                    failure_type=type(error).__name__,
                )
                raise
            log_development_diagnostic(
                "screen_ocr",
                capture_status="success",
                ocr_status="success",
                ocr_characters=len(text),
                active_window_detected=active_window is not None,
                active_window_title=title,
                display_surface=display_surface,
            )
            privacy_rule = sensitive_content_rule(text)
            if privacy_rule is not None:
                log_development_diagnostic(
                    "screen_analysis",
                    capture_status="success",
                    ocr_status="suspended_sensitive_content",
                    privacy_rule=privacy_rule,
                    ocr_characters=len(text),
                    active_window_detected=active_window is not None,
                    active_window_title=title,
                    application=active_window.application if active_window else None,
                    display_surface=display_surface,
                )
                self._suspend_for_sensitive_content()
                return ScreenCaptureOutcome(
                    changed=True,
                    suspended=True,
                    context=None,
                    detail=(
                        "Observation paused because OCR matched the "
                        f"{privacy_rule} sensitive-content rule. Screen text was "
                        "not retained. Review the visible screen before enabling "
                        "observation again."
                    ),
                    ocr_status="success",
                    ocr_characters=len(text),
                    privacy_rule=privacy_rule,
                    active_application=(
                        active_window.application if active_window is not None else None
                    ),
                )

            context = create_screen_context(
                text=text,
                active_window=active_window,
                window_label=window_label,
                display_surface=display_surface,
                width=prepared.width,
                height=prepared.height,
            )
            terminal_analysis = None
            if context.text:
                candidate = analyze_terminal_output(
                    context.text,
                    source="screen_observation",
                    application_hint=context.application,
                    window_title=context.window_title,
                )
                if candidate.terminal_detected or candidate.error_detected:
                    terminal_analysis = candidate
                    context = replace(context, terminal_analysis=terminal_analysis)
            with self._state_lock:
                if not self._is_authorized_locked(session_token):
                    raise ScreenObservationUnauthorizedError(
                        "Screen observation stopped before this frame could be saved."
                    )
                if generation != self._context_generation:
                    self._phase = "on"
                    self._last_activity = time.monotonic()
                    return ScreenCaptureOutcome(
                        changed=False,
                        suspended=False,
                        context=None,
                        detail="Screen context was cleared while this frame was being analyzed.",
                        ocr_status="success",
                        ocr_characters=len(text),
                    )
                suggestion_id = context.suggestion_id
                if suggestion_id and suggestion_id in self._seen_suggestions:
                    context = replace(context, suggestion=None, suggestion_id=None)
                elif suggestion_id:
                    self._seen_suggestions.add(suggestion_id)
                self._fingerprint = prepared.fingerprint
                self._context = context
                self._phase = "on"
                self._last_activity = time.monotonic()
            log_development_diagnostic(
                "screen_analysis",
                capture_status="success",
                ocr_status="success",
                ocr_characters=len(context.text),
                active_window_detected=active_window is not None,
                active_window_title=context.window_title,
                application=context.application,
                application_type=context.application_type,
                display_surface=display_surface,
                changed=True,
                screenshot_width=context.width,
                screenshot_height=context.height,
                terminal_detected=bool(
                    context.terminal_analysis and context.terminal_analysis.terminal_detected
                ),
                terminal_category=(
                    context.terminal_analysis.analysis_category
                    if context.terminal_analysis is not None
                    else None
                ),
                terminal_risk_level=(
                    context.terminal_analysis.risk_level
                    if context.terminal_analysis is not None
                    else None
                ),
                terminal_error_detected=bool(
                    context.terminal_analysis and context.terminal_analysis.error_detected
                ),
            )
            return ScreenCaptureOutcome(
                changed=True,
                suspended=False,
                context=context,
                detail="Screen text was processed locally.",
                ocr_status="success",
                ocr_characters=len(context.text),
            )
        except ScreenImageError:
            log_development_diagnostic(
                "screenshot_capture",
                capture_status="failed",
                display_surface=display_surface,
                failure_type="ScreenImageError",
            )
            with self._state_lock:
                if self._active:
                    self._phase = "on"
            raise
        except OcrProcessingError:
            with self._state_lock:
                if self._active:
                    self._phase = "on"
            raise
        except OcrUnavailableError:
            with self._state_lock:
                if self._active:
                    self._phase = "on"
            raise
        finally:
            if prepared is not None:
                prepared.close()

    def _suspend_for_sensitive_content(self) -> None:
        with self._state_lock:
            self._stop_locked()
        self._ocr.cancel()

    def _is_authorized(self, session_token: str) -> bool:
        with self._state_lock:
            self._expire_if_idle_locked()
            return self._is_authorized_locked(session_token)

    def _is_authorized_locked(self, session_token: str | None) -> bool:
        return bool(
            self._active
            and session_token
            and self._session_token
            and secrets.compare_digest(session_token, self._session_token)
        )

    def _context_state_locked(self) -> ContextState:
        if not self._active:
            return "off"
        if self._context is None:
            return "waiting"
        age_seconds = (
            datetime.now(timezone.utc) - self._context.captured_at
        ).total_seconds()
        return (
            "fresh"
            if age_seconds <= settings.screen_context_max_age_seconds
            else "stale"
        )

    def _expire_if_idle_locked(self) -> None:
        idle_limit = max(settings.screen_observation_interval_seconds * 3, 15)
        if self._active and time.monotonic() - self._last_activity > idle_limit:
            self._stop_locked()
            self._ocr.cancel()

    def _stop_locked(self) -> None:
        self._active = False
        self._phase = "on"
        self._session_token = None
        self._last_activity = 0.0
        self._fingerprint = None
        self._context = None
        self._seen_suggestions.clear()
        self._context_generation += 1


def _decode_screenshot(image_base64: str) -> bytes:
    try:
        image_bytes = base64.b64decode(image_base64, validate=True)
    except (binascii.Error, ValueError) as error:
        raise ScreenImageError("Screenshot data must be valid base64.") from error
    if not image_bytes or len(image_bytes) > MAX_SCREENSHOT_BYTES:
        raise ScreenImageError("Screenshot is empty or exceeds the size limit.")
    return image_bytes


screen_observer = ScreenObserver()
