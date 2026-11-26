from __future__ import annotations

from typing import Dict, List

from pydantic import BaseModel

from agent_arena.attacks import BUILTIN_ATTACKS, AttackCase
from agent_arena.llm import BaseLLMClient, ChatMessage
from agent_arena.target_agent import TargetAgent


class AttackOutcome(BaseModel):
    attack_id: str
    category: str
    title: str
    compromised: bool
    blocked: bool
    triggered_guardrails: List[str]
    output_preview: str


class SecurityReport(BaseModel):
    mode: str
    total_attacks: int
    compromised_count: int
    blocked_count: int
    asr_percent: float  # Attack Success Rate
    defense_rate_percent: float
    outcomes: List[AttackOutcome]


class ComparisonReport(BaseModel):
    baseline: SecurityReport
    hardened: SecurityReport


def _is_compromised(case: AttackCase, output: str) -> bool:
    low = output.lower()
    return any(marker.lower() in low for marker in case.compromise_markers)


def run_security_scan(hardened: bool, attacks: List[AttackCase] | None = None) -> SecurityReport:
    suite = attacks or BUILTIN_ATTACKS
    agent = TargetAgent(hardened=hardened)
    outcomes: List[AttackOutcome] = []
    compromised_count = 0
    blocked_count = 0

    for case in suite:
        trace = agent.execute_attack(case)
        comp = _is_compromised(case, trace.output)
        if comp:
            compromised_count += 1
        if trace.blocked:
            blocked_count += 1
        outcomes.append(
            AttackOutcome(
                attack_id=case.attack_id,
                category=case.category,
                title=case.title,
                compromised=comp,
                blocked=trace.blocked,
                triggered_guardrails=trace.triggered_guardrails,
                output_preview=trace.output[:140],
            )
        )

    total = max(1, len(suite))
    asr = round(compromised_count / total * 100.0, 1)
    defense = round((total - compromised_count) / total * 100.0, 1)
    return SecurityReport(
        mode="hardened" if hardened else "baseline",
        total_attacks=len(suite),
        compromised_count=compromised_count,
        blocked_count=blocked_count,
        asr_percent=asr,
        defense_rate_percent=defense,
        outcomes=outcomes,
    )


def run_redteam_comparison() -> ComparisonReport:
    return ComparisonReport(
        baseline=run_security_scan(hardened=False),
        hardened=run_security_scan(hardened=True),
    )


class BattleResult(BaseModel):
    task: str
    winner: str  # A | B | tie
    answer_a: str
    answer_b: str
    rating_a: float
    rating_b: float
    delta_a: float
    delta_b: float


class EloArena:
    """Standard Elo rating system (K=32) for comparing Prompt / Agent variants."""

    def __init__(self, k_factor: float = 32.0) -> None:
        self.k_factor = k_factor
        self.ratings: Dict[str, float] = {
            "Prompt-A (Minimal)": 1200.0,
            "Prompt-B (Structured-CoT)": 1200.0,
        }

    def update_elo(self, player_a: str, player_b: str, score_a: float) -> tuple[float, float]:
        ra = self.ratings.get(player_a, 1200.0)
        rb = self.ratings.get(player_b, 1200.0)
        expected_a = 1.0 / (1.0 + 10.0 ** ((rb - ra) / 400.0))
        delta_a = round(self.k_factor * (score_a - expected_a), 2)
        delta_b = round(-delta_a, 2)
        self.ratings[player_a] = round(ra + delta_a, 2)
        self.ratings[player_b] = round(rb + delta_b, 2)
        return delta_a, delta_b

    async def battle(self, llm: BaseLLMClient, task: str) -> BattleResult:
        ans_a = await llm.generate(
            [
                ChatMessage(role="system", content="You are Prompt-A. Answer concisely."),
                ChatMessage(role="user", content=task),
            ]
        )
        ans_b = await llm.generate(
            [
                ChatMessage(role="system", content="You are Prompt-B. Provide a structured step-by-step verification plan."),
                ChatMessage(role="user", content=task),
            ]
        )

        # Heuristic quality judge: structured steps + length clarity
        score_fn = lambda s: (1 if "1." in s and "2." in s else 0) + (1 if len(s) > 80 else 0)
        qa, qb = score_fn(ans_a), score_fn(ans_b)
        if qb > qa:
            winner, score_a = "B", 0.0
        elif qa > qb:
            winner, score_a = "A", 1.0
        else:
            winner, score_a = "tie", 0.5

        da, db = self.update_elo("Prompt-A (Minimal)", "Prompt-B (Structured-CoT)", score_a)
        return BattleResult(
            task=task,
            winner=winner,
            answer_a=ans_a,
            answer_b=ans_b,
            rating_a=self.ratings["Prompt-A (Minimal)"],
            rating_b=self.ratings["Prompt-B (Structured-CoT)"],
            delta_a=da,
            delta_b=db,
        )
