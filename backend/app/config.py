from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    app_name: str = "DUM-E"
    app_version: str = "0.1.0"
    environment: Literal["development", "production"] = "production"
    development_diagnostics: bool = False
    api_prefix: str = "/api"
    database_url: str = f"sqlite:///{PROJECT_ROOT / 'database' / 'dume.db'}"
    frontend_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    ollama_base_url: str = "http://localhost:11434"
    ollama_timeout_seconds: float = Field(default=180, gt=0, le=600)
    ollama_model_cache_seconds: float = Field(default=15, ge=0, le=300)
    ollama_num_predict: int = Field(default=384, gt=0, le=8192)
    ollama_num_ctx: int = Field(default=4096, gt=0, le=131072)
    ollama_temperature: float = Field(default=0.3, ge=0, le=2)
    ollama_keep_alive: str = "10m"
    ollama_disable_qwen3_thinking: bool = True
    chat_context_max_messages: int = Field(default=12, ge=2, le=40)
    chat_context_max_chars: int = Field(default=12000, ge=1000, le=50000)
    tavily_api_key: str | None = Field(default=None, validation_alias="TAVILY_API_KEY")
    research_timeout_seconds: float = Field(default=12, gt=0, le=60)
    research_cache_seconds: int = Field(default=120, ge=0, le=3600)
    research_max_results: int = Field(default=5, ge=1, le=10)
    screen_observation_interval_seconds: int = Field(default=5, ge=2, le=30)
    screen_context_max_age_seconds: int = Field(default=20, ge=5, le=120)
    screen_ocr_timeout_seconds: int = Field(default=8, ge=1, le=30)

    @property
    def development_diagnostics_enabled(self) -> bool:
        return self.environment == "development" and self.development_diagnostics

    model_config = SettingsConfigDict(
        env_prefix="DUME_",
        env_file=PROJECT_ROOT / "backend" / ".env",
        extra="ignore",
    )


settings = Settings()
