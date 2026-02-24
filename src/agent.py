"""Core orchestration logic for endpoint threat scoring."""
from __future__ import annotations

from typing import Any, Dict

try:
    from . import collector, rules
except ImportError:  # Allows running as a direct script/module.
    import collector  # type: ignore
    import rules  # type: ignore


def calculate_threat_score() -> Dict[str, Any]:
    """Collect telemetry and calculate a total endpoint threat score."""
    processes = collector.collect_processes()
    ports = collector.collect_ports()
    failed_logins = collector.collect_failed_logins_windows()

    process_names = [process.get("name", "") for process in processes]

    total_score = 0
    total_score += rules.score_failed_logins(failed_logins)
    total_score += rules.score_outdated_software(process_names)
    total_score += rules.score_suspicious_ports(ports)

    return {
        "process_count": len(processes),
        "failed_logins": failed_logins,
        "score": total_score,
    }
