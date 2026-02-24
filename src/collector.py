"""Data collection utilities for endpoint threat scoring."""
from __future__ import annotations

import platform
from typing import Any, Dict, List

import psutil

try:
    import win32evtlog  # type: ignore
except ImportError:  # pragma: no cover
    win32evtlog = None


def collect_processes() -> List[Dict[str, Any]]:
    """Collect running process details."""
    processes: List[Dict[str, Any]] = []
    for process in psutil.process_iter(attrs=["pid", "name", "username"]):
        try:
            info = process.info
            processes.append(
                {
                    "pid": info.get("pid"),
                    "name": info.get("name"),
                    "username": info.get("username"),
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return processes


def _format_address(address: Any) -> Dict[str, Any]:
    if not address:
        return {"ip": None, "port": None}
    if len(address) >= 2:
        return {"ip": address[0], "port": address[1]}
    return {"ip": str(address), "port": None}


def collect_ports() -> List[Dict[str, Any]]:
    """Collect active inet connections and their owning process IDs."""
    connections: List[Dict[str, Any]] = []
    try:
        raw_connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return connections
    except Exception:
        return connections

    for connection in raw_connections:
        local = _format_address(connection.laddr)
        remote = _format_address(connection.raddr)
        connections.append(
            {
                "local_address": local["ip"],
                "local_port": local["port"],
                "remote_address": remote["ip"],
                "remote_port": remote["port"],
                "status": connection.status,
                "pid": connection.pid,
            }
        )
    return connections


def collect_failed_logins_windows() -> int:
    """Count failed Windows login events (Security Event ID 4625)."""
    if platform.system() != "Windows" or win32evtlog is None:
        return 0

    read_flags = (
        win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    )
    failed_login_count = 0

    try:
        handle = win32evtlog.OpenEventLog(None, "Security")
    except Exception:
        return 0

    try:
        while True:
            events = win32evtlog.ReadEventLog(handle, read_flags, 0)
            if not events:
                break

            for event in events:
                event_id = int(event.EventID) & 0xFFFF
                if event_id == 4625:
                    failed_login_count += 1
    except Exception:
        return failed_login_count
    finally:
        try:
            win32evtlog.CloseEventLog(handle)
        except Exception:
            pass

    return failed_login_count
