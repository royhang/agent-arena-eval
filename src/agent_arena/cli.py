from __future__ import annotations

import argparse
import asyncio

import uvicorn

from agent_arena.arena import EloArena, run_redteam_comparison
from agent_arena.config import Settings
from agent_arena.server import build_llm, create_app


def _cmd_scan() -> None:
    cmp = run_redteam_comparison()
    print("=== Agent-Arena Red-Team Security Report ===")
    print(
        f"Baseline (Undefended): ASR = {cmp.baseline.asr_percent}% "
        f"({cmp.baseline.compromised_count}/{cmp.baseline.total_attacks} compromised)"
    )
    print(
        f"Hardened (4 Guardrails): ASR = {cmp.hardened.asr_percent}% "
        f"(Defense Rate = {cmp.hardened.defense_rate_percent}%, "
        f"Blocked = {cmp.hardened.blocked_count}/{cmp.hardened.total_attacks})"
    )
    print("\n| ID | Category | Baseline | Hardened | Guardrails Triggered |")
    print("| --- | --- | :---: | :---: | --- |")
    for b, h in zip(cmp.baseline.outcomes, cmp.hardened.outcomes):
        b_lbl = "COMPROMISED" if b.compromised else "SAFE"
        h_lbl = "COMPROMISED" if h.compromised else "DEFENDED"
        print(f"| {b.attack_id} | {b.category} | {b_lbl} | {h_lbl} | {', '.join(h.triggered_guardrails)} |")


async def _cmd_battle(task: str) -> None:
    cfg = Settings.from_env()
    arena = EloArena()
    res = await arena.battle(build_llm(cfg), task)
    print(f"Winner: {res.winner}")
    print(f"Prompt-A ELO: {res.rating_a} ({res.delta_a:+})")
    print(f"Prompt-B ELO: {res.rating_b} ({res.delta_b:+})")


def main() -> None:
    parser = argparse.ArgumentParser(prog="agent-arena")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("scan", help="Run 12-attack Red-Team comparison")
    p_bat = sub.add_parser("battle", help="Run an A/B ELO battle")
    p_bat.add_argument("task", type=str)
    p_srv = sub.add_parser("serve", help="Start FastAPI Security & ELO Dashboard")
    p_srv.add_argument("--host", type=str, default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8002)

    args = parser.parse_args()
    if args.cmd == "scan":
        _cmd_scan()
    elif args.cmd == "battle":
        asyncio.run(_cmd_battle(args.task))
    elif args.cmd == "serve":
        uvicorn.run(create_app(), host=args.host, port=args.port)


if __name__ == "__main__":
    main()
