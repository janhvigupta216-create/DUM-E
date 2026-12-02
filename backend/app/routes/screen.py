from datetime import datetime
from typing import Literal, NoReturn

from fastapi import APIRouter, Header, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from app.config import settings
from app.services.ocr_engine import (
    OcrAvailabilityState,
    OcrProcessingError,
    ScreenImageError,
)
from app.services.screen_context import ScreenContext, ScreenPrivacyRule
from app.routes.terminal import TerminalAnalysisRead, analysis_to_read
from app.services.screen_observer import (
    ScreenConsentRequiredError,
    ScreenObservationConflictError,
    ScreenObservationUnauthorizedError,
    ScreenObservationUnavailableError,
    ScreenObserverError,
    ScreenObserverStatus,
    screen_observer,
)
router = APIRouter(prefix="/screen", tags=["screen observation"])
_LOCAL_CLIENTS = {"127.0.0.1", "::1", "localhost", "testclient"}


class ScreenStartRequest(BaseModel):
    consent: Literal[True]


class ScreenStartResponse(BaseModel):
    observation: Literal["on"]
    session_token: str
    capture_interval_seconds: int


class ScreenCaptureRequest(BaseModel):
    session_token: str = Field(min_length=32, max_length=128)
    image_base64: str = Field(min_length=1, max_length=7_000_000)
    display_surface: Literal["monitor", "window", "browser", "unknown"] = "unknown"
    window_label: str | None = Field(default=None, max_length=200)


class ScreenContextRead(BaseModel):
    status: Literal["off", "waiting", "fresh", "stale"]
    captured_at: datetime | None = None
    application: str | None = None
    application_type: Literal[
        "terminal", "code_editor", "browser", "security_tool", "other", "unknown"
    ] | None = None
    window_title: str | None = None
    display_surface: str | None = None
    width: int | None = None
    height: int | None = None
    text: str | None = None
    is_terminal: bool = False
    has_error: bool = False
    suggestion: str | None = None
    suggestion_id: str | None = None
    terminal_analysis: TerminalAnalysisRead | None = None


class ScreenStatusResponse(BaseModel):
    observation: Literal["off", "on", "analyzing"]
    ocr_available: bool
    ocr_status: OcrAvailabilityState
    ocr_detail: str
    context: ScreenContextRead
    capture_interval_seconds: int
    context_max_age_seconds: int


class ScreenCaptureDiagnostics(BaseModel):
    screenshot_status: Literal["success"] = "success"
    ocr_status: Literal["success", "skipped"]
    ocr_characters: int | None


class ScreenCaptureResponse(BaseModel):
    observation: Literal["on", "suspended"]
    changed: bool
    detail: str
    context: ScreenContextRead
    diagnostics: ScreenCaptureDiagnostics | None = None
    privacy_rule: ScreenPrivacyRule | None = None
    active_application: str | None = None


def _require_local_client(request: Request) -> None:
    client_host = request.client.host if request.client is not None else ""
    if client_host not in _LOCAL_CLIENTS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Screen observation is available only to local clients.",
        )


def _context_read(
    context: ScreenContext | None,
    state: Literal["off", "waiting", "fresh", "stale"],
) -> ScreenContextRead:
    if context is None:
        return ScreenContextRead(status=state)
    return ScreenContextRead(
        status=state,
        captured_at=context.captured_at,
        application=context.application,
        application_type=context.application_type,
        window_title=context.window_title,
        display_surface=context.display_surface,
        width=context.width,
        height=context.height,
        text=context.text if state == "fresh" else None,
        is_terminal=context.is_terminal if state == "fresh" else False,
        has_error=context.has_error if state == "fresh" else False,
        suggestion=context.suggestion if state == "fresh" else None,
        suggestion_id=context.suggestion_id if state == "fresh" else None,
        terminal_analysis=(
            analysis_to_read(context.terminal_analysis)
            if state == "fresh" and context.terminal_analysis is not None
            else None
        ),
    )


def _status_read(observation: ScreenObserverStatus) -> ScreenStatusResponse:
    return ScreenStatusResponse(
        observation=observation.observation,
        ocr_available=observation.ocr_available,
        ocr_status=observation.ocr_status,
        ocr_detail=observation.ocr_detail,
        context=ScreenContextRead(status=observation.context_state),
        capture_interval_seconds=observation.capture_interval_seconds,
        context_max_age_seconds=observation.context_max_age_seconds,
    )


def _raise_screen_http_error(error: ScreenObserverError) -> NoReturn:
    if isinstance(error, ScreenConsentRequiredError):
        code = status.HTTP_403_FORBIDDEN
    elif isinstance(error, ScreenObservationUnauthorizedError):
        code = status.HTTP_403_FORBIDDEN
    elif isinstance(error, ScreenObservationConflictError):
        code = status.HTTP_409_CONFLICT
    elif isinstance(error, ScreenObservationUnavailableError):
        code = status.HTTP_503_SERVICE_UNAVAILABLE
    else:
        code = status.HTTP_503_SERVICE_UNAVAILABLE
    raise HTTPException(status_code=code, detail=str(error)) from error


@router.get("/status", response_model=ScreenStatusResponse)
async def get_screen_status(request: Request) -> ScreenStatusResponse:
    _require_local_client(request)
    return _status_read(screen_observer.status())


@router.post("/start", response_model=ScreenStartResponse)
async def start_screen_observation(
    payload: ScreenStartRequest,
    request: Request,
) -> ScreenStartResponse:
    _require_local_client(request)
    try:
        session_token = screen_observer.start(consent=payload.consent)
    except ScreenObserverError as error:
        _raise_screen_http_error(error)
    return ScreenStartResponse(
        observation="on",
        session_token=session_token,
        capture_interval_seconds=screen_observer.status().capture_interval_seconds,
    )


@router.post("/stop", status_code=status.HTTP_204_NO_CONTENT)
async def stop_screen_observation(request: Request) -> Response:
    _require_local_client(request)
    screen_observer.stop()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/capture", response_model=ScreenCaptureResponse)
async def capture_screen(
    payload: ScreenCaptureRequest,
    request: Request,
) -> ScreenCaptureResponse:
    _require_local_client(request)
    try:
        outcome = await screen_observer.capture(
            session_token=payload.session_token,
            image_base64=payload.image_base64,
            display_surface=payload.display_surface,
            window_label=payload.window_label,
        )
    except ScreenImageError as error:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(error),
        ) from error
    except OcrProcessingError as error:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(error),
        ) from error
    except ScreenObserverError as error:
        _raise_screen_http_error(error)

    snapshot = screen_observer.read_context(payload.session_token)
    return ScreenCaptureResponse(
        observation="suspended" if outcome.suspended else "on",
        changed=outcome.changed,
        detail=outcome.detail,
        context=_context_read(snapshot.context, snapshot.state),
        privacy_rule=outcome.privacy_rule,
        active_application=outcome.active_application,
        diagnostics=(
            ScreenCaptureDiagnostics(
                ocr_status=outcome.ocr_status,
                ocr_characters=outcome.ocr_characters,
            )
            if settings.development_diagnostics_enabled
            else None
        ),
    )


@router.get("/context", response_model=ScreenContextRead)
async def get_screen_context(
    request: Request,
    session_token: str | None = Header(default=None, alias="X-Screen-Session"),
) -> ScreenContextRead:
    _require_local_client(request)
    snapshot = screen_observer.read_context(session_token)
    return _context_read(snapshot.context, snapshot.state)


@router.delete("/context", status_code=status.HTTP_204_NO_CONTENT)
async def delete_screen_context(request: Request) -> Response:
    _require_local_client(request)
    screen_observer.clear_context()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
