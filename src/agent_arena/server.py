from __future__ import annotations

from pathlib import Path
from typing import Optional

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from agent_arena.arena import EloArena, run_redteam_comparison
from agent_arena.config import Settings
from agent_arena.llm import ArenaMockLLMClient, BaseLLMClient, OpenAICompatibleClient


class BattleRequest(BaseModel):
    task: str = Field(..., min_length=2)


def build_llm(cfg: Settings) -> BaseLLMClient:
    if cfg.llm_provider == "openai" and cfg.api_key:
        return OpenAICompatibleClient(
            api_key=cfg.api_key,
            base_url=cfg.base_url,
            model=cfg.model,
        )
    return ArenaMockLLMClient()


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    llm = build_llm(cfg)
    elo_arena = EloArena()
    static_index = Path(__file__).parent / "static" / "index.html"

    app = FastAPI(title="Agent-Arena Security & ELO Eval API", version="0.1.0")

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok", "provider": cfg.llm_provider}

    @app.get("/", response_class=HTMLResponse)
    async def index() -> str:
        if static_index.is_file():
            return static_index.read_text(encoding="utf-8")
        return "<h1>Agent-Arena Security & ELO Eval</h1>"

    @app.post("/api/v1/redteam/scan")
    async def redteam_scan() -> dict:
        return run_redteam_comparison().model_dump()

    @app.post("/api/v1/arena/battle")
    async def arena_battle(req: BattleRequest) -> dict:
        res = await elo_arena.battle(llm, req.task)
        return res.model_dump()

    return app
