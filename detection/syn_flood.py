"""Detect high-volume TCP SYN activity toward one destination."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Any

from config import SYN_FLOOD_THRESHOLD, SYN_FLOOD_WINDOW
from .common import CooldownMixin, is_syn, make_alert


class SynFloodDetector(CooldownMixin):
    name = "SYN Flood"
    severity = "HIGH"

    def __init__(self) -> None:
        super().__init__(cooldown=30)
        self.window = SYN_FLOOD_WINDOW
        self.threshold = SYN_FLOOD_THRESHOLD
        self._events: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def process(self, packet: dict[str, Any]) -> dict[str, Any] | None:
        if packet.get("proto") != "TCP" or not is_syn(packet):
            return None
        source = packet.get("source_ip", "")
        destination = packet.get("destination_ip", "")
        if not source or not destination:
            return None

        now = time.monotonic()
        key = (source, destination)
        events = self._events[key]
        while events and now - events[0] > self.window:
            events.popleft()
        events.append(now)

        if len(events) >= self.threshold and self.allow(f"{source}->{destination}", now):
            return make_alert(
                packet,
                self.name,
                self.severity,
                f"Sent {len(events)} TCP SYN packets to {destination} "
                f"within {self.window}s.",
                len(events),
                window_seconds=self.window,
            )
        return None
