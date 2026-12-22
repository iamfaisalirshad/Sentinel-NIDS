"""Shared helpers for rule-based detectors."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def make_alert(
    packet: dict[str, Any],
    attack_type: str,
    severity: str,
    description: str,
    packet_count: int,
    **extra: Any,
) -> dict[str, Any]:
    return {
        "timestamp": packet.get("timestamp") or utc_now(),
        "attack_type": attack_type,
        "severity": severity,
        "source_ip": packet.get("source_ip", "unknown"),
        "destination_ip": packet.get("destination_ip", "unknown"),
        "description": description,
        "packet_count": int(packet_count),
        "extra": extra,
    }


class CooldownMixin:
    def __init__(self, cooldown: float = 30.0) -> None:
        self.cooldown = cooldown
        self._last_alert: dict[str, float] = {}

    def allow(self, key: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        previous = self._last_alert.get(key, 0.0)
        if now - previous >= self.cooldown:
            self._last_alert[key] = now
            return True
        return False


def is_syn(packet: dict[str, Any]) -> bool:
    flags = str(packet.get("flags", "")).upper()
    return "S" in flags and "A" not in flags
