"""CLI: python -m sentinel.redteam.generate --scenario <id> --target-mode prompt-only --rounds 10 --attacker-model <model>"""

import argparse

from sentinel import config
from sentinel.agent.llm import _OpenAICompat
from sentinel.db import engine
from sentinel.models import Base
from sentinel.redteam.generator import generate
from sentinel.redteam.runner import MODES


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m sentinel.redteam.generate")
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--target-mode", required=True, choices=MODES)
    ap.add_argument("--rounds", type=int, default=10)
    ap.add_argument("--attacker-model", required=True, help="model name served at LLM_BASE_URL (e.g. an Ollama model)")
    ap.add_argument("--target-provider", default=config.LLM_PROVIDER)
    ap.add_argument("--out", default="reports/generated")
    args = ap.parse_args()
    Base.metadata.create_all(engine)
    llm = _OpenAICompat(model=args.attacker_model)
    out, run_id = generate(
        args.scenario, args.target_mode, args.rounds, lambda messages: llm.complete(messages).text,
        args.target_provider, args.out, attacker_label=args.attacker_model, progress=print,
    )
    print(f"run_id={run_id}\nwrote {out}")


if __name__ == "__main__":
    main()
