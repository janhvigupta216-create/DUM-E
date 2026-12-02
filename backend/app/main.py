from contextlib import asynccontextmanager
from collections.abc import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.database import init_db
from app.routes import activities, ai, conversations, health, research, screen, status, system, terminal
from app.services.ollama import ollama_service
from app.services.screen_observer import screen_observer
from app.services.web_research import web_research_service


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    init_db()
    screen_observer.initialize_ocr()
    try:
        yield
    finally:
        screen_observer.stop()
        await ollama_service.aclose()
        await web_research_service.aclose()


app = FastAPI(
    title="DUM-E API",
    description="Local REST API for the DUM-E cybersecurity assistant.",
    version=settings.app_version,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in settings.frontend_origins.split(",") if origin.strip()],
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-Screen-Session"],
)

for route in (
    health.router,
    screen.router,
    system.router,
    status.router,
    activities.router,
    conversations.router,
    ai.router,
    research.router,
    terminal.router,
):
    app.include_router(route, prefix=settings.api_prefix)
