"""Detect ICMP host discovery/ping sweeps."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Any

from config import PING_SWEEP_THRESHOLD, PING_SWEEP_WINDOW
from .common import CooldownMixin, make_alert


class PingSweepDetector(CooldownMixin):
    name = "Ping Sweep"
    severity = "LOW"

    def __init__(self) -> None:
        super().__init__(cooldown=45)
        self.window = PING_SWEEP_WINDOW
        self.threshold = PING_SWEEP_THRESHOLD
        self._events: dict[str, deque[tuple[float, str]]] = defaultdict(deque)

    def process(self, packet: dict[str, Any]) -> dict[str, Any] | None:
        if packet.get("proto") != "ICMP":
            return None
        source = packet.get("source_ip", "")
        destination = packet.get("destination_ip", "")
        if not source or not destination:
            return None

        now = time.monotonic()
        events = self._events[source]
        while events and now - events[0][0] > self.window:
            events.popleft()
        events.append((now, destination))

        unique_hosts = {host for _, host in events}
        if len(unique_hosts) >= self.threshold and self.allow(source, now):
            return make_alert(
                packet,
                self.name,
                self.severity,
                f"Probed {len(unique_hosts)} hosts with ICMP echo requests "
                f"within {self.window}s.",
                len(events),
                unique_hosts=sorted(unique_hosts),
                window_seconds=self.window,
            )
        return None
