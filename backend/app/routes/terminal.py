from dataclasses import asdict
from typing import Literal

from fastapi import APIRouter, Header, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field

from app.services.conversation_service import ChatMode
from app.services.diagnostics import log_development_diagnostic
from app.services.screen_observer import screen_observer
from app.services.terminal_intelligence import (
    AiAnalysisStatus,
    AnalysisCategory,
    AnalysisStatus,
    RiskLevel,
    TerminalAnalysis,
    TerminalSource,
    analyze_terminal_with_ai,
)

router = APIRouter(prefix="/terminal", tags=["terminal intelligence"])
_LOCAL_CLIENTS = {"127.0.0.1", "::1", "localhost", "testclient"}


class ProposedCommandRead(BaseModel):
    command: str
    purpose: str
    executed: Literal[False] = False

    model_config = ConfigDict(from_attributes=True)


class ErrorAnalysisRead(BaseModel):
    title: str
    category: str
    what_happened: str
    why_it_happened: str
    possible_causes: list[str]
    recommended_solution: str
    investigative_commands: list[ProposedCommandRead]
    expected_result: str

    model_config = ConfigDict(from_attributes=True)


class NmapPortEntryRead(BaseModel):
    port: int
    protocol: str
    state: str
    service: str
    version: str | None = None

    model_config = ConfigDict(from_attributes=True)


class NmapAnalysisRead(BaseModel):
    targets: list[str]
    open_ports: list[NmapPortEntryRead]
    closed_ports: list[NmapPortEntryRead]
    filtered_ports: list[NmapPortEntryRead]
    detected_services: list[str]
    service_versions: list[str]
    potential_security_concerns: list[str]
    scan_summary: str | None = None

    model_config = ConfigDict(from_attributes=True)


class NetworkAnalysisRead(BaseModel):
    ip_addresses: list[str]
    protocols: list[str]
    ports: list[int]
    listening_services: list[str]
    suspicious_indicators: list[str]
    unusual_traffic_patterns: list[str]

    model_config = ConfigDict(from_attributes=True)


class ModelRecommendationRead(BaseModel):
    model: str
    reason: str
    installed: bool
    tier: Literal["lightweight", "coding", "security"]

    model_config = ConfigDict(from_attributes=True)


class TerminalAnalysisRead(BaseModel):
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
    error_analysis: ErrorAnalysisRead | None = None
    nmap_analysis: NmapAnalysisRead | None = None
    network_analysis: NetworkAnalysisRead | None = None
    proposed_commands: list[ProposedCommandRead] = Field(default_factory=list)
    recommended_model: ModelRecommendationRead | None = None
    privacy_rule: str | None = None
    text_hash: str = ""
    character_count: int = 0
    ai_explanation: str | None = None
    ai_status: AiAnalysisStatus = "not_requested"
    ai_detail: str | None = None
    ai_model_used: str | None = None

    model_config = ConfigDict(from_attributes=True)


class TerminalAnalyzeRequest(BaseModel):
    text: str = Field(default="", max_length=12000)
    source: TerminalSource = "manual"
    application_hint: str | None = Field(default=None, max_length=200)
    window_title: str | None = Field(default=None, max_length=200)
    mode: ChatMode = "beginner"
    model: str | None = Field(default=None, max_length=200)
    use_ai: bool = False


class TerminalCurrentResponse(BaseModel):
    available: bool
    context_status: Literal["off", "waiting", "fresh", "stale"]
    analysis: TerminalAnalysisRead | None = None


def analysis_to_read(analysis: TerminalAnalysis) -> TerminalAnalysisRead:
    return TerminalAnalysisRead.model_validate(asdict(analysis))


def _require_local_client(request: Request) -> None:
    client_host = request.client.host if request.client is not None else ""
    if client_host not in _LOCAL_CLIENTS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Terminal observation context is available only to local clients.",
        )


@router.post("/analyze", response_model=TerminalAnalysisRead)
async def analyze_terminal(payload: TerminalAnalyzeRequest) -> TerminalAnalysisRead:
    analysis = await analyze_terminal_with_ai(
        payload.text,
        source=payload.source,
        application_hint=payload.application_hint,
        window_title=payload.window_title,
        mode=payload.mode,
        model=payload.model,
        use_ai=payload.use_ai,
    )
    log_development_diagnostic(
        "terminal_analysis",
        terminal_detected=analysis.terminal_detected,
        terminal_category=analysis.analysis_category,
        terminal_risk_level=analysis.risk_level,
        terminal_error_detected=analysis.error_detected,
        privacy_rule=analysis.privacy_rule,
        application=analysis.application_detected,
    )
    return analysis_to_read(analysis)


@router.get("/current", response_model=TerminalCurrentResponse)
async def get_current_terminal_analysis(
    request: Request,
    session_token: str | None = Header(default=None, alias="X-Screen-Session"),
) -> TerminalCurrentResponse:
    _require_local_client(request)
    snapshot = screen_observer.read_context(session_token)
    if (
        snapshot.state != "fresh"
        or snapshot.context is None
        or snapshot.context.terminal_analysis is None
    ):
        return TerminalCurrentResponse(
            available=False,
            context_status=snapshot.state,
            analysis=None,
        )
    return TerminalCurrentResponse(
        available=True,
        context_status=snapshot.state,
        analysis=analysis_to_read(snapshot.context.terminal_analysis),
    )
