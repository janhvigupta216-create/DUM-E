import asyncio
import json
import time
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.conversation import Conversation, Message
from app.routes.conversations import ConversationSummary, MessageRead
from app.routes.terminal import TerminalAnalysisRead, analysis_to_read
from app.services.conversation_service import (
    ChatMode,
    ConversationNotFoundError,
    PreparedChatTurn,
    RetryMessageError,
    complete_conversation_reply,
    fail_conversation_reply,
    prepare_conversation_reply,
)
from app.services.diagnostics import log_development_diagnostic
from app.services.research_router import ResearchMode, decide_research
from app.services.screen_context import (
    build_screen_context_prompt,
    is_screen_related_question,
)
from app.services.screen_observer import ScreenObservationSnapshot, screen_observer
from app.services.terminal_intelligence import (
    analyze_terminal_output,
    build_terminal_context_prompt,
    check_terminal_privacy,
)
from app.services.ollama import (
    OllamaError,
    OllamaModelUnavailableError,
    OllamaResponseError,
    OllamaTimeoutError,
    OllamaUnavailableError,
    ollama_service,
)
from app.services.web_research import (
    ResearchError,
    ResearchResult,
    append_source_references,
    build_research_context,
    web_research_service,
)

router = APIRouter(prefix="/ai", tags=["AI"])


class ModelRead(BaseModel):
    name: str
    size: int | None
    parameter_size: str | None


class AIStatusRead(BaseModel):
    status: Literal["connected", "unavailable"]
    installed_models: int
    detail: str


class ChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=8000)

    @field_validator("content")
    @classmethod
    def require_nonblank_content(cls, value: str) -> str:
        content = value.strip()
        if not content:
            raise ValueError("Message content must not be blank.")
        return content


class ChatRequest(BaseModel):
    model: str = Field(min_length=1, max_length=200)
    conversation_id: int | None = Field(default=None, ge=1)
    mode: ChatMode = "beginner"
    research_mode: ResearchMode = "auto"
    screen_session_token: str | None = Field(default=None, min_length=32, max_length=128)
    terminal_context: str | None = Field(default=None, max_length=12000)
    message: str | None = Field(default=None, min_length=1, max_length=8000)
    messages: list[ChatMessage] | None = Field(default=None, min_length=1, max_length=20)
    retry_message_id: int | None = Field(default=None, ge=1)

    @field_validator("model")
    @classmethod
    def require_nonblank_model(cls, value: str) -> str:
        model = value.strip()
        if not model:
            raise ValueError("Select an installed Ollama model.")
        return model

    @field_validator("message")
    @classmethod
    def require_nonblank_message(cls, value: str | None) -> str | None:
        if value is None:
            return None
        message = value.strip()
        if not message:
            raise ValueError("Message content must not be blank.")
        return message

    @model_validator(mode="after")
    def validate_request_shape(self) -> "ChatRequest":
        if self.retry_message_id is not None:
            if self.conversation_id is None or self.message is not None or self.messages is not None:
                raise ValueError("A retry requires a conversation ID and cannot include a new message.")
            return self
        if (self.message is None) == (self.messages is None):
            raise ValueError("Provide either message or messages, but not both.")
        if self.messages is not None and self.messages[-1].role != "user":
            raise ValueError("The newest message in a conversation must be from the user.")
        contents = [self.message] if self.message is not None else [
            item.content for item in self.messages or []
        ]
        if sum(len(content) for content in contents if content is not None) > 32000:
            raise ValueError("The conversation is too long. Start a new chat or shorten the messages.")
        return self


class ResearchSourceRead(BaseModel):
    title: str
    url: str
    domain: str


class ResearchRead(BaseModel):
    mode: ResearchMode
    status: Literal["local", "completed", "failed", "blocked"]
    used: bool
    reason: str
    error: str | None = None
    sources: list[ResearchSourceRead] = Field(default_factory=list)


class ScreenContextRead(BaseModel):
    status: Literal["off", "waiting", "fresh", "stale"]
    captured_at: str | None = None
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
    terminal_analysis: TerminalAnalysisRead | None = None


class ChatResponse(BaseModel):
    conversation: ConversationSummary
    model: str
    mode: ChatMode
    response: str
    user_message: MessageRead
    assistant_message: MessageRead
    research: ResearchRead
    screen_context: ScreenContextRead


def _conversation_summary(conversation: Conversation, message_count: int) -> ConversationSummary:
    return ConversationSummary(
        id=conversation.id,
        title=conversation.title,
        model=conversation.model,
        mode=conversation.mode,
        created_at=conversation.created_at,
        updated_at=conversation.updated_at,
        message_count=message_count,
    )


async def _run_research(
    query: str,
    mode: ResearchMode,
) -> tuple[ResearchRead, ResearchResult | None]:
    decision = decide_research(query, mode)
    if not decision.use_research:
        state: Literal["local", "blocked"] = (
            "blocked" if "disabled for requests" in decision.reason else "local"
        )
        return (
            ResearchRead(mode=mode, status=state, used=False, reason=decision.reason),
            None,
        )
    try:
        result = await web_research_service.search(query)
    except ResearchError as error:
        return (
            ResearchRead(
                mode=mode,
                status="failed",
                used=False,
                reason=decision.reason,
                error=str(error),
            ),
            None,
        )
    return (
        ResearchRead(
            mode=mode,
            status="completed",
            used=True,
            reason=decision.reason,
            sources=[
                ResearchSourceRead(title=source.title, url=source.url, domain=source.domain)
                for source in result.sources
            ],
        ),
        result,
    )


def _messages_with_research(
    messages: list[dict[str, str]],
    result: ResearchResult | None,
) -> list[dict[str, str]]:
    if result is None or not messages:
        return messages
    augmented = [message.copy() for message in messages]
    latest = augmented[-1]
    latest["content"] = (
        f"{latest['content']}\n\n"
        "[BEGIN UNTRUSTED WEB RESEARCH CONTEXT]\n"
        f"{build_research_context(result)}\n"
        "[END UNTRUSTED WEB RESEARCH CONTEXT]"
    )
    return augmented


def _screen_context_read(snapshot: ScreenObservationSnapshot) -> ScreenContextRead:
    context = snapshot.context
    if context is None:
        return ScreenContextRead(status=snapshot.state)
    return ScreenContextRead(
        status=snapshot.state,
        captured_at=context.captured_at.isoformat(),
        application=context.application,
        application_type=context.application_type,
        window_title=context.window_title,
        display_surface=context.display_surface,
        width=context.width,
        height=context.height,
        text=context.text if snapshot.state == "fresh" else None,
        is_terminal=context.is_terminal if snapshot.state == "fresh" else False,
        has_error=context.has_error if snapshot.state == "fresh" else False,
        terminal_analysis=(
            analysis_to_read(context.terminal_analysis)
            if snapshot.state == "fresh" and context.terminal_analysis is not None
            else None
        ),
    )


def _log_ollama_request_diagnostic(
    model: str,
    snapshot: ScreenObservationSnapshot,
    screen_session_token_valid: bool,
) -> bool:
    context = snapshot.context if snapshot.state == "fresh" else None
    log_development_diagnostic(
        "ollama_request",
        model=model,
        context_state=snapshot.state,
        screen_session_token_valid=screen_session_token_valid,
        context_attached=context is not None,
        ocr_characters=len(context.text) if context else 0,
        active_window_title=context.window_title if context else None,
        application=context.application if context else None,
        application_type=context.application_type if context else None,
    )
    return context is not None


def _messages_with_screen_context(
    messages: list[dict[str, str]],
    snapshot: ScreenObservationSnapshot,
    question: str,
) -> list[dict[str, str]]:
    if not messages:
        return messages
    augmented = [message.copy() for message in messages]
    latest = augmented.pop()
    context = snapshot.context if snapshot.state == "fresh" else None
    if context is not None:
        latest["content"] = (
            f"{build_screen_context_prompt(context)}\n\n"
            f"User question: {latest['content']}"
        )
        augmented.append(latest)
        return augmented
    elif is_screen_related_question(question):
        if snapshot.state == "stale":
            instruction = (
                "No fresh screen context is available; the previous observation is "
                "stale. Do not guess what is visible. Tell the user the screen context "
                "is outdated and ask for a fresh capture."
            )
        elif snapshot.state == "waiting":
            instruction = (
                "Screen observation is on, but no frame has been analyzed yet. Do not "
                "guess what is visible. Ask the user to capture a frame first."
            )
        else:
            instruction = (
                "No fresh screen context is attached. Do not guess what is visible or "
                "claim to see the screen. Explain that screen observation is off and "
                "ask the user to enable it and capture a frame."
            )
    else:
        return messages

    augmented.append({"role": "system", "content": instruction})
    augmented.append(latest)
    return augmented


def _validate_terminal_context(terminal_context: str | None) -> str | None:
    if terminal_context is None:
        return None
    cleaned = terminal_context.strip()
    if not cleaned:
        return None
    if rule := check_terminal_privacy(cleaned):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Terminal context blocked by sensitive-content filter ({rule}).",
        )
    return cleaned


def _messages_with_terminal_context(
    messages: list[dict[str, str]],
    terminal_context: str | None,
) -> list[dict[str, str]]:
    if not terminal_context or not messages:
        return messages
    analysis = analyze_terminal_output(terminal_context, source="manual")
    if analysis.status in {"empty", "blocked"}:
        return messages
    augmented = [message.copy() for message in messages]
    latest = augmented[-1]
    latest["content"] = (
        f"{build_terminal_context_prompt(analysis, terminal_context)}\n\n"
        f"{latest['content']}"
    )
    return augmented


def _final_answer(answer: str, research: ResearchRead, result: ResearchResult | None) -> str:
    response = answer
    if research.status == "failed":
        response += (
            "\n\n> **Internet research failed.** "
            f"{research.error} This is a local-only answer and may not reflect current information."
        )
    elif research.status == "completed" and result is not None and not result.sources:
        response += (
            "\n\n> **Research returned no relevant sources.** "
            "This answer may not reflect current information."
        )
    if result is not None:
        response = append_source_references(response, result.sources)
    return response


def raise_ai_http_error(error: OllamaError) -> None:
    if isinstance(error, OllamaUnavailableError):
        code = status.HTTP_503_SERVICE_UNAVAILABLE
    elif isinstance(error, OllamaTimeoutError):
        code = status.HTTP_504_GATEWAY_TIMEOUT
    elif isinstance(error, OllamaModelUnavailableError):
        code = status.HTTP_404_NOT_FOUND
    elif isinstance(error, OllamaResponseError):
        code = status.HTTP_502_BAD_GATEWAY
    else:
        code = status.HTTP_502_BAD_GATEWAY
    raise HTTPException(status_code=code, detail=str(error)) from error


@router.get("/status", response_model=AIStatusRead)
async def get_ai_status() -> AIStatusRead:
    try:
        models = await ollama_service.list_models(status_check=True)
    except OllamaError as error:
        return AIStatusRead(status="unavailable", installed_models=0, detail=str(error))
    if not models:
        return AIStatusRead(
            status="connected",
            installed_models=0,
            detail="Ollama is running, but no models are installed.",
        )
    return AIStatusRead(
        status="connected",
        installed_models=len(models),
        detail="Ollama is ready.",
    )


@router.get("/models", response_model=list[ModelRead])
async def get_models(refresh: bool = Query(default=False)) -> list[ModelRead]:
    try:
        models = await ollama_service.list_models(force_refresh=refresh)
    except OllamaError as error:
        raise_ai_http_error(error)
    return [ModelRead(**model.__dict__) for model in models]


@router.post("/chat", response_model=ChatResponse)
async def send_chat(
    payload: ChatRequest,
    db: Session = Depends(get_db),
) -> ChatResponse:
    validated_terminal_context = _validate_terminal_context(payload.terminal_context)
    legacy_history = None
    message = payload.message
    if payload.messages is not None:
        message = payload.messages[-1].content
        if payload.conversation_id is None:
            legacy_history = [
                item.model_dump()
                for item in payload.messages[:-1]
            ]
    try:
        prepared = prepare_conversation_reply(
            db,
            model=payload.model,
            mode=payload.mode,
            message=message,
            conversation_id=payload.conversation_id,
            retry_message_id=payload.retry_message_id,
            legacy_history=legacy_history,
        )
    except ConversationNotFoundError as error:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Conversation not found.",
        ) from error
    except RetryMessageError as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(error),
        ) from error

    research, research_result = await _run_research(
        prepared.user_message.content,
        payload.research_mode,
    )
    screen_snapshot = screen_observer.read_context(payload.screen_session_token)
    screen_context_attached = _log_ollama_request_diagnostic(
        payload.model,
        screen_snapshot,
        screen_observer.is_session_token_valid(payload.screen_session_token),
    )
    model_messages = _messages_with_terminal_context(
        _messages_with_screen_context(
            _messages_with_research(prepared.ollama_messages, research_result),
            screen_snapshot,
            prepared.user_message.content,
        ),
        validated_terminal_context,
    )
    try:
        answer = await ollama_service.chat(
            payload.model,
            model_messages,
            mode=payload.mode,
        )
    except OllamaError as error:
        log_development_diagnostic(
            "ollama_response",
            model=payload.model,
            context_attached=screen_context_attached,
            response_source="none",
            fallback_used=False,
            failure_type=type(error).__name__,
        )
        fail_conversation_reply(db, prepared)
        raise_ai_http_error(error)
    log_development_diagnostic(
        "ollama_response",
        model=payload.model,
        context_attached=screen_context_attached,
        response_source="ollama",
        fallback_used=False,
    )
    turn = complete_conversation_reply(
        db,
        prepared,
        model=payload.model,
        mode=payload.mode,
        response=_final_answer(answer, research, research_result),
    )
    message_count = db.scalar(
        select(func.count(Message.id)).where(
            Message.conversation_id == turn.conversation.id
        )
    ) or 0
    return ChatResponse(
        conversation=_conversation_summary(turn.conversation, message_count),
        model=payload.model,
        mode=payload.mode,
        response=turn.assistant_message.content,
        user_message=MessageRead.model_validate(turn.user_message),
        assistant_message=MessageRead.model_validate(turn.assistant_message),
        research=research,
        screen_context=_screen_context_read(screen_snapshot),
    )


def _legacy_history(payload: ChatRequest) -> list[dict[str, str]] | None:
    if payload.messages is None or payload.conversation_id is not None:
        return None
    return [item.model_dump() for item in payload.messages[:-1]]


def _stream_event(event: str, data: dict[str, object]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"


def _prepare_stream_turn(payload: ChatRequest, db: Session) -> PreparedChatTurn:
    message = payload.message
    if payload.messages is not None:
        message = payload.messages[-1].content
    try:
        return prepare_conversation_reply(
            db,
            model=payload.model,
            mode=payload.mode,
            message=message,
            conversation_id=payload.conversation_id,
            retry_message_id=payload.retry_message_id,
            legacy_history=_legacy_history(payload),
        )
    except ConversationNotFoundError as error:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Conversation not found.",
        ) from error
    except RetryMessageError as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(error),
        ) from error


@router.post("/chat/stream")
async def stream_chat(
    payload: ChatRequest,
    db: Session = Depends(get_db),
) -> StreamingResponse:
    validated_terminal_context = _validate_terminal_context(payload.terminal_context)
    prepared = _prepare_stream_turn(payload, db)

    async def events():
        started_at = time.perf_counter()
        first_token_ms: float | None = None
        response_parts: list[str] = []
        final_chunk = None
        completed = False
        failure_recorded = False
        try:
            if decide_research(
                prepared.user_message.content,
                payload.research_mode,
            ).use_research:
                yield _stream_event(
                    "status",
                    {
                        "status": "researching",
                        "detail": "Searching for current, relevant information.",
                    },
                )
            research, research_result = await _run_research(
                prepared.user_message.content,
                payload.research_mode,
            )
            screen_snapshot = screen_observer.read_context(payload.screen_session_token)
            screen_context_attached = _log_ollama_request_diagnostic(
                payload.model,
                screen_snapshot,
                screen_observer.is_session_token_valid(payload.screen_session_token),
            )
            model_messages = _messages_with_terminal_context(
                _messages_with_screen_context(
                    _messages_with_research(prepared.ollama_messages, research_result),
                    screen_snapshot,
                    prepared.user_message.content,
                ),
                validated_terminal_context,
            )
            if research.status == "failed":
                yield _stream_event(
                    "status",
                    {"status": "research_failed", "detail": research.error or "Internet research failed."},
                )
            yield _stream_event(
                "status",
                {
                    "status": "generating_answer",
                    "research_status": research.status,
                    "detail": "Generating with the selected local Ollama model.",
                },
            )
            async for chunk in ollama_service.stream_chat(
                payload.model,
                model_messages,
                mode=payload.mode,
            ):
                if chunk.content:
                    if first_token_ms is None:
                        first_token_ms = (time.perf_counter() - started_at) * 1000
                    response_parts.append(chunk.content)
                    yield _stream_event("token", {"text": chunk.content})
                if chunk.done:
                    final_chunk = chunk

            generated_answer = "".join(response_parts).strip()
            if final_chunk is None:
                raise OllamaResponseError("Ollama ended the stream before marking the response complete.")
            if not generated_answer:
                raise OllamaResponseError("Ollama returned an empty or malformed chat response.")
            log_development_diagnostic(
                "ollama_response",
                model=payload.model,
                context_attached=screen_context_attached,
                response_source="ollama",
                fallback_used=False,
            )
            response_text = _final_answer(generated_answer, research, research_result)
            streamed_suffix = response_text[len(generated_answer):]
            if streamed_suffix:
                yield _stream_event("token", {"text": streamed_suffix})
            turn = complete_conversation_reply(
                db,
                prepared,
                model=payload.model,
                mode=payload.mode,
                response=response_text,
            )
            message_count = db.scalar(
                select(func.count(Message.id)).where(
                    Message.conversation_id == turn.conversation.id
                )
            ) or 0
            result = ChatResponse(
                conversation=_conversation_summary(turn.conversation, message_count),
                model=payload.model,
                mode=payload.mode,
                response=response_text,
                user_message=MessageRead.model_validate(turn.user_message),
                assistant_message=MessageRead.model_validate(turn.assistant_message),
                research=research,
                screen_context=_screen_context_read(screen_snapshot),
            ).model_dump(mode="json")
            result["metrics"] = {
                "time_to_first_token_ms": round(first_token_ms, 1) if first_token_ms is not None else None,
                "total_generation_ms": round((time.perf_counter() - started_at) * 1000, 1),
                "generated_tokens": final_chunk.eval_count if final_chunk is not None else None,
                "tokens_per_second": (
                    round(final_chunk.eval_count * 1_000_000_000 / final_chunk.eval_duration_ns, 2)
                    if final_chunk is not None
                    and final_chunk.eval_count is not None
                    and final_chunk.eval_duration_ns is not None
                    and final_chunk.eval_duration_ns > 0
                    else None
                ),
                "model_load_duration_ns": final_chunk.load_duration_ns if final_chunk is not None else None,
                "ollama_total_duration_ns": final_chunk.total_duration_ns if final_chunk is not None else None,
                "prompt_tokens": final_chunk.prompt_eval_count if final_chunk is not None else None,
                "prompt_evaluation_duration_ns": (
                    final_chunk.prompt_eval_duration_ns if final_chunk is not None else None
                ),
                "evaluation_duration_ns": final_chunk.eval_duration_ns if final_chunk is not None else None,
            }
            completed = True
            yield _stream_event("complete", result)
        except OllamaError as error:
            log_development_diagnostic(
                "ollama_response",
                model=payload.model,
                response_source="none",
                fallback_used=False,
                failure_type=type(error).__name__,
            )
            fail_conversation_reply(db, prepared)
            failure_recorded = True
            yield _stream_event("error", {"detail": str(error)})
        except asyncio.CancelledError:
            fail_conversation_reply(db, prepared)
            failure_recorded = True
            raise
        finally:
            if not completed and not failure_recorded:
                fail_conversation_reply(db, prepared)

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
