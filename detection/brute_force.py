"""Detect repeated SSH connection attempts."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Any

from config import SSH_BRUTE_FORCE_THRESHOLD, SSH_BRUTE_FORCE_WINDOW, SSH_PORT
from .common import CooldownMixin, is_syn, make_alert


class BruteForceDetector(CooldownMixin):
    name = "SSH Brute Force"
    severity = "HIGH"

    def __init__(self) -> None:
        super().__init__(cooldown=45)
        self.window = SSH_BRUTE_FORCE_WINDOW
        self.threshold = SSH_BRUTE_FORCE_THRESHOLD
        self.ssh_port = SSH_PORT
        self._events: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def process(self, packet: dict[str, Any]) -> dict[str, Any] | None:
        if packet.get("proto") != "TCP" or not is_syn(packet):
            return None
        if int(packet.get("destination_port", 0)) != self.ssh_port:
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
                f"Repeated SSH authentication attempts against {destination}:"
                f"{self.ssh_port} ({len(events)} attempts in {self.window}s).",
                len(events),
                window_seconds=self.window,
            )
        return None
