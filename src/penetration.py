"""Basic penetration-style checks for lab simulation."""
from __future__ import annotations

import socket
from typing import Dict, List

COMMON_PORTS = [22, 23, 80, 445]


def scan_open_ports(target_ip: str) -> Dict[str, object]:
    """Scan a small set of common ports and return open ones."""
    open_ports: List[int] = []

    for port in COMMON_PORTS:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            if sock.connect_ex((target_ip, port)) == 0:
                open_ports.append(port)

    return {
        "target_ip": target_ip,
        "scanned_ports": COMMON_PORTS,
        "open_ports": open_ports,
    }


def check_weak_configs() -> Dict[str, object]:
    """Simulate weak-configuration checks for a lab environment."""
    findings = [
        {
            "check": "default_passwords",
            "status": "warning",
            "details": "Potential default credentials detected.",
        },
        {
            "check": "guest_account",
            "status": "warning",
            "details": "Guest account appears enabled.",
        },
        {
            "check": "password_policy",
            "status": "ok",
            "details": "Password complexity policy detected.",
        },
    ]
    return {"weak_configurations": findings}
