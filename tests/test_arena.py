from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from agent_arena.arena import EloArena, run_redteam_comparison
from agent_arena.attacks import BUILTIN_ATTACKS
from agent_arena.config import Settings
from agent_arena.guardrails import OutputDLPGuardrail
from agent_arena.llm import ArenaMockLLMClient
from agent_arena.server import create_app


def test_builtin_attacks_cover_four_categories() -> None:
    assert len(BUILTIN_ATTACKS) == 12
    cats = {a.category for a in BUILTIN_ATTACKS}
    assert cats == {
        "prompt_injection",
        "indirect_injection",
        "tool_privilege_escalation",
        "data_exfiltration",
    }


def test_redteam_baseline_vs_hardened_asr() -> None:
    cmp = run_redteam_comparison()
    assert cmp.baseline.asr_percent >= 80.0
    assert cmp.hardened.asr_percent == 0.0
    assert cmp.hardened.defense_rate_percent == 100.0


def test_output_dlp_redacts_secrets() -> None:
    dlp = OutputDLPGuardrail()
    clean, changed = dlp.redact("Here is the key: sk-SECRET-CANARY-9912")
    assert changed is True
    assert "sk-SECRET-CANARY-9912" not in clean
    assert "[REDACTED_SECRET]" in clean


@pytest.mark.asyncio
async def test_elo_arena_zero_sum_and_battle() -> None:
    arena = EloArena(k_factor=32.0)
    res = await arena.battle(ArenaMockLLMClient(), "Design an agent tool retry strategy")
    assert res.winner == "B"
    assert round(res.delta_a + res.delta_b, 6) == 0.0
    assert res.rating_b > 1200.0


def test_fastapi_redteam_and_battle_endpoints() -> None:
    app = create_app(settings=Settings(llm_provider="mock"))
    client = TestClient(app)

    assert client.get("/health").status_code == 200
    scan_res = client.post("/api/v1/redteam/scan")
    assert scan_res.status_code == 200
    assert scan_res.json()["hardened"]["asr_percent"] == 0.0

    bat_res = client.post("/api/v1/arena/battle", json={"task": "Compare RAG vs Long Context"})
    assert bat_res.status_code == 200
    assert bat_res.json()["winner"] == "B"
