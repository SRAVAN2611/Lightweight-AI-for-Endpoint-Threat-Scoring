"""Reusable helper functions for score handling."""
from __future__ import annotations


def normalize_score(score: int) -> int:
    """Cap scores at 100 and keep values non-negative."""
    if score < 0:
        return 0
    return min(score, 100)


def risk_level(score: int) -> str:
    """Convert a numeric score into a risk label."""
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"
