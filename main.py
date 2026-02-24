"""CLI entry point for endpoint threat scoring."""
from __future__ import annotations

from src.agent import calculate_threat_score
from utils.helpers import normalize_score, risk_level


def main() -> None:
    result = calculate_threat_score()

    score = normalize_score(int(result.get("score", 0)))
    level = risk_level(score)

    print("=== Endpoint Threat Scoring Report ===")
    print(f"Processes running : {result.get('process_count', 0)}")
    print(f"Failed logins     : {result.get('failed_logins', 0)}")
    print(f"Threat score      : {score} ({level})")


if __name__ == "__main__":
    main()
