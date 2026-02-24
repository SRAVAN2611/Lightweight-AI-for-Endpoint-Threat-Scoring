"""Scoring rules for endpoint threat scoring."""
from __future__ import annotations

from typing import Any, Dict, Iterable

KNOWN_VULNERABLE_SOFTWARE = {
    "openssl 1.0.2",
    "apache 2.2",
    "java 7",
    "python 2.7",
}

SUSPICIOUS_PORTS = {22, 23, 445}


def score_failed_logins(count: int) -> int:
    """Assign points based on failed login volume."""
    if count <= 0:
        return 0
    if count <= 5:
        return 10
    return 20


def score_outdated_software(software_list: Iterable[str]) -> int:
    """Add points when software appears outdated or known vulnerable."""
    score = 0
    for software in software_list:
        if not software:
            continue

        normalized = software.strip().lower()
        if "old" in normalized or any(
            vulnerable in normalized for vulnerable in KNOWN_VULNERABLE_SOFTWARE
        ):
            score += 10
    return score


def score_suspicious_ports(port_data: Iterable[Dict[str, Any]]) -> int:
    """Add points when active connections use suspicious ports."""
    score = 0
    for connection in port_data:
        local_port = connection.get("local_port")
        remote_port = connection.get("remote_port")

        if local_port in SUSPICIOUS_PORTS or remote_port in SUSPICIOUS_PORTS:
            score += 5
    return score
