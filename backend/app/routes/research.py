from typing import Literal

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field, field_validator

from app.config import settings
from app.services.research_router import research_block_reason
from app.services.web_research import (
    ResearchConfigurationError,
    ResearchError,
    ResearchProviderError,
    ResearchSource,
    web_research_service,
)

router = APIRouter(prefix="/research", tags=["research"])


class ResearchSourceRead(BaseModel):
    title: str
    url: str
    content: str
    domain: str
    score: float | None


class ResearchSearchRequest(BaseModel):
    query: str = Field(min_length=1, max_length=8000)
    max_results: int | None = Field(default=None, ge=1, le=10)
    topic: Literal["general", "news"] = "general"

    @field_validator("query")
    @classmethod
    def require_nonblank_query(cls, value: str) -> str:
        query = value.strip()
        if not query:
            raise ValueError("Search query must not be blank.")
        return query


class ResearchSearchResponse(BaseModel):
    status: Literal["completed", "empty"]
    query: str
    sources: list[ResearchSourceRead]


class ResearchStatusResponse(BaseModel):
    status: Literal["ready", "unavailable"]
    provider: str
    detail: str


def _source_read(source: ResearchSource) -> ResearchSourceRead:
    return ResearchSourceRead(
        title=source.title,
        url=source.url,
        content=source.content,
        domain=source.domain,
        score=source.score,
    )


@router.get("/status", response_model=ResearchStatusResponse)
async def get_research_status() -> ResearchStatusResponse:
    configured = web_research_service.configured
    return ResearchStatusResponse(
        status="ready" if configured else "unavailable",
        provider="Tavily",
        detail=(
            "Internet research is configured."
            if configured
            else "Add TAVILY_API_KEY to backend/.env to enable Internet Research."
        ),
    )


@router.post("/search", response_model=ResearchSearchResponse)
async def search_research(payload: ResearchSearchRequest) -> ResearchSearchResponse:
    if reason := research_block_reason(payload.query):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=reason)
    try:
        result = await web_research_service.search(
            payload.query,
            max_results=payload.max_results,
            topic=payload.topic,
        )
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(error)) from error
    except ResearchConfigurationError as error:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(error)) from error
    except ResearchProviderError as error:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(error)) from error
    except ResearchError as error:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(error)) from error

    return ResearchSearchResponse(
        status="completed" if result.sources else "empty",
        query=result.query,
        sources=[_source_read(source) for source in result.sources],
    )
