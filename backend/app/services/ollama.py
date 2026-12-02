import asyncio
import json
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

import httpx

from app.config import settings
from app.services.ai_personality import build_system_prompt
from app.services.diagnostics import log_development_diagnostic


class OllamaError(Exception):
    """Base error for a failed Ollama request."""


class OllamaUnavailableError(OllamaError):
    """Ollama could not be reached."""


class OllamaTimeoutError(OllamaError):
    """Ollama did not respond before the configured timeout."""


class OllamaModelUnavailableError(OllamaError):
    """The selected model is not installed in Ollama."""


class OllamaResponseError(OllamaError):
    """Ollama returned an unexpected or unsuccessful response."""


@dataclass(frozen=True)
class InstalledModel:
    name: str
    size: int | None
    parameter_size: str | None


@dataclass(frozen=True)
class OllamaStreamChunk:
    content: str
    done: bool
    eval_count: int | None = None
    total_duration_ns: int | None = None
    prompt_eval_count: int | None = None
    prompt_eval_duration_ns: int | None = None
    eval_duration_ns: int | None = None
    load_duration_ns: int | None = None


class OllamaService:
    def __init__(
        self,
        base_url: str = settings.ollama_base_url,
        timeout_seconds: float = settings.ollama_timeout_seconds,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.transport = transport
        self._http_client: httpx.AsyncClient | None = None
        self._models: list[InstalledModel] | None = None
        self._models_expire_at = 0.0
        self._models_lock = asyncio.Lock()

    def _client(self) -> httpx.AsyncClient:
        if self._http_client is None or self._http_client.is_closed:
            timeout = httpx.Timeout(
                self.timeout_seconds,
                connect=min(self.timeout_seconds, 5.0),
            )
            self._http_client = httpx.AsyncClient(
                base_url=self.base_url,
                timeout=timeout,
                transport=self.transport,
            )
        return self._http_client

    async def aclose(self) -> None:
        if self._http_client is not None and not self._http_client.is_closed:
            await self._http_client.aclose()
        self._http_client = None

    def _request_timeout(self, timeout_seconds: float | None = None) -> httpx.Timeout:
        total_timeout = timeout_seconds or self.timeout_seconds
        return httpx.Timeout(total_timeout, connect=min(total_timeout, 5.0))

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        try:
            response = await self._client().request(
                method,
                path,
                json=payload,
                timeout=self._request_timeout(timeout_seconds),
            )
        except httpx.TimeoutException as error:
            raise OllamaTimeoutError(
                "Ollama took too long to respond. Try again or increase "
                "DUME_OLLAMA_TIMEOUT_SECONDS."
            ) from error
        except httpx.ConnectError as error:
            raise OllamaUnavailableError(
                f"Cannot connect to Ollama at {self.base_url}. Start Ollama and try again."
            ) from error
        except httpx.RequestError as error:
            raise OllamaUnavailableError(
                f"Could not reach Ollama at {self.base_url}. Check its address and try again."
            ) from error

        if response.is_error:
            self._raise_response_error(response.status_code, self._error_detail(response))

        try:
            data = response.json()
        except ValueError as error:
            raise OllamaResponseError("Ollama returned an invalid JSON response.") from error
        if not isinstance(data, dict):
            raise OllamaResponseError("Ollama returned an unexpected response.")
        return data

    @staticmethod
    def _error_detail(response: httpx.Response) -> str:
        try:
            data = response.json()
        except ValueError:
            return "The local Ollama API could not process the request."
        detail = data.get("error")
        return detail[:300] if isinstance(detail, str) and detail else "The request could not be processed."

    @staticmethod
    def _raise_response_error(status_code: int, detail: str) -> None:
        if status_code == 404 and "model" in detail.lower():
            raise OllamaModelUnavailableError(
                "The selected model is no longer available. Refresh the installed models."
            )
        raise OllamaResponseError(f"Ollama returned HTTP {status_code}: {detail}")

    async def list_models(
        self,
        *,
        status_check: bool = False,
        force_refresh: bool = False,
    ) -> list[InstalledModel]:
        use_cache = not force_refresh
        if use_cache and self._models is not None and time.monotonic() < self._models_expire_at:
            return list(self._models)

        async with self._models_lock:
            if use_cache and self._models is not None and time.monotonic() < self._models_expire_at:
                return list(self._models)
            data = await self._request_json(
                "GET",
                "/api/tags",
                timeout_seconds=5 if status_check else None,
            )
            raw_models = data.get("models")
            if not isinstance(raw_models, list):
                raise OllamaResponseError("Ollama returned a model list in an unexpected format.")

            models: list[InstalledModel] = []
            for item in raw_models:
                if not isinstance(item, dict):
                    continue
                name = item.get("model") or item.get("name")
                if not isinstance(name, str) or not name:
                    continue
                details = item.get("details")
                parameter_size = details.get("parameter_size") if isinstance(details, dict) else None
                models.append(
                    InstalledModel(
                        name=name,
                        size=item.get("size") if isinstance(item.get("size"), int) else None,
                        parameter_size=parameter_size if isinstance(parameter_size, str) else None,
                    )
                )
            self._models = models
            self._models_expire_at = time.monotonic() + settings.ollama_model_cache_seconds
            return list(models)

    async def _require_installed_model(self, model: str) -> None:
        installed_models = await self.list_models()
        if model not in {installed.name for installed in installed_models}:
            installed_models = await self.list_models(force_refresh=True)
        if model not in {installed.name for installed in installed_models}:
            raise OllamaModelUnavailableError(
                f"Model '{model}' is not installed in Ollama. Refresh the model list and select an installed model."
            )

    @staticmethod
    def _chat_payload(
        model: str,
        messages: list[dict[str, str]],
        mode: str,
        *,
        stream: bool,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": model,
            "messages": [
                {"role": "system", "content": build_system_prompt(mode)},
                *messages,
            ],
            "stream": stream,
            "options": {
                "num_predict": settings.ollama_num_predict,
                "num_ctx": settings.ollama_num_ctx,
                "temperature": settings.ollama_temperature,
            },
            "keep_alive": settings.ollama_keep_alive,
        }
        if settings.ollama_disable_qwen3_thinking and model.lower().startswith("qwen3:"):
            payload["think"] = False
        return payload

    @staticmethod
    def _log_chat_payload_diagnostic(payload: dict[str, Any]) -> None:
        raw_messages = payload.get("messages")
        messages = (
            [message for message in raw_messages if isinstance(message, dict)]
            if isinstance(raw_messages, list)
            else []
        )
        roles = [
            message["role"]
            for message in messages
            if isinstance(message.get("role"), str)
        ]
        user_messages = [message for message in messages if message.get("role") == "user"]
        latest_user_content = (
            user_messages[-1].get("content")
            if user_messages and isinstance(user_messages[-1].get("content"), str)
            else ""
        )
        context_marker = "[SCREEN CONTEXT DATA — JSON]\n"
        context_end_marker = "\n[END SCREEN CONTEXT DATA]"
        context_attached = context_marker in latest_user_content
        screen_context: dict[str, Any] | None = None
        if context_attached:
            context_start = latest_user_content.find(context_marker) + len(context_marker)
            context_end = latest_user_content.find(context_end_marker, context_start)
            if context_end >= 0:
                try:
                    parsed_context = json.loads(latest_user_content[context_start:context_end])
                except (json.JSONDecodeError, TypeError):
                    pass
                else:
                    if isinstance(parsed_context, dict):
                        screen_context = parsed_context

        visible_text = screen_context.get("visible_text") if screen_context else None
        application = screen_context.get("active_application") if screen_context else None
        application_type = screen_context.get("application_type") if screen_context else None
        dimensions = screen_context.get("screen_dimensions") if screen_context else None
        log_development_diagnostic(
            "ollama_payload",
            model=payload.get("model"),
            message_count=len(messages),
            message_roles=",".join(roles),
            user_message_count=len(user_messages),
            system_prompt_included=bool(
                messages
                and messages[0].get("role") == "system"
                and isinstance(messages[0].get("content"), str)
            ),
            context_attached=context_attached,
            screen_context_json_valid=screen_context is not None,
            ocr_text_included=isinstance(visible_text, str),
            ocr_characters=len(visible_text) if isinstance(visible_text, str) else 0,
            application_metadata_included=(
                isinstance(application, str) and isinstance(application_type, str)
            ),
            application=application if isinstance(application, str) else None,
            application_type=(
                application_type if isinstance(application_type, str) else None
            ),
            screenshot_width=(
                dimensions.get("width") if isinstance(dimensions, dict) else None
            ),
            screenshot_height=(
                dimensions.get("height") if isinstance(dimensions, dict) else None
            ),
            streaming=payload.get("stream"),
        )

    async def chat(
        self,
        model: str,
        messages: list[dict[str, str]],
        mode: str = "beginner",
    ) -> str:
        await self._require_installed_model(model)
        payload = self._chat_payload(model, messages, mode, stream=False)
        self._log_chat_payload_diagnostic(payload)
        response = await self._request_json(
            "POST",
            "/api/chat",
            payload=payload,
        )
        message = response.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise OllamaResponseError("Ollama returned an empty or malformed chat response.")
        return content.strip()

    async def stream_chat(
        self,
        model: str,
        messages: list[dict[str, str]],
        mode: str = "beginner",
    ) -> AsyncIterator[OllamaStreamChunk]:
        await self._require_installed_model(model)
        payload = self._chat_payload(model, messages, mode, stream=True)
        self._log_chat_payload_diagnostic(payload)
        try:
            async with self._client().stream(
                "POST",
                "/api/chat",
                json=payload,
                timeout=self._request_timeout(),
            ) as response:
                if response.is_error:
                    await response.aread()
                    self._raise_response_error(response.status_code, self._error_detail(response))

                async for line in response.aiter_lines():
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                    except json.JSONDecodeError as error:
                        raise OllamaResponseError("Ollama returned malformed streaming data.") from error
                    if not isinstance(data, dict):
                        raise OllamaResponseError("Ollama returned an unexpected streaming response.")
                    error_detail = data.get("error")
                    if isinstance(error_detail, str) and error_detail:
                        raise OllamaResponseError(error_detail[:300])
                    message = data.get("message")
                    content = message.get("content", "") if isinstance(message, dict) else ""
                    if not isinstance(content, str):
                        raise OllamaResponseError("Ollama returned malformed message content.")
                    yield OllamaStreamChunk(
                        content=content,
                        done=data.get("done") is True,
                        eval_count=data.get("eval_count") if isinstance(data.get("eval_count"), int) else None,
                        total_duration_ns=data.get("total_duration") if isinstance(data.get("total_duration"), int) else None,
                        prompt_eval_count=data.get("prompt_eval_count") if isinstance(data.get("prompt_eval_count"), int) else None,
                        prompt_eval_duration_ns=data.get("prompt_eval_duration") if isinstance(data.get("prompt_eval_duration"), int) else None,
                        eval_duration_ns=data.get("eval_duration") if isinstance(data.get("eval_duration"), int) else None,
                        load_duration_ns=data.get("load_duration") if isinstance(data.get("load_duration"), int) else None,
                    )
        except httpx.TimeoutException as error:
            raise OllamaTimeoutError(
                "Ollama took too long to respond. Try again or increase "
                "DUME_OLLAMA_TIMEOUT_SECONDS."
            ) from error
        except httpx.ConnectError as error:
            raise OllamaUnavailableError(
                f"Cannot connect to Ollama at {self.base_url}. Start Ollama and try again."
            ) from error
        except httpx.RequestError as error:
            raise OllamaUnavailableError(
                f"The Ollama stream was interrupted. Check the local service and retry."
            ) from error


ollama_service = OllamaService()
