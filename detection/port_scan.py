"""Detect TCP port scanning by counting unique destination ports."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Any

from config import PORT_SCAN_THRESHOLD, PORT_SCAN_WINDOW
from .common import CooldownMixin, make_alert


class PortScanDetector(CooldownMixin):
    name = "Port Scan"
    severity = "MEDIUM"

    def __init__(self) -> None:
        super().__init__(cooldown=45)
        self.window = PORT_SCAN_WINDOW
        self.threshold = PORT_SCAN_THRESHOLD
        self._events: dict[str, deque[tuple[float, int]]] = defaultdict(deque)

    def process(self, packet: dict[str, Any]) -> dict[str, Any] | None:
        if packet.get("proto") != "TCP":
            return None
        source = packet.get("source_ip", "")
        destination = packet.get("destination_ip", "")
        port = int(packet.get("destination_port", 0))
        if not source or not destination or not port:
            return None

        now = time.monotonic()
        events = self._events[source]
        while events and now - events[0][0] > self.window:
            events.popleft()
        events.append((now, port))

        unique_ports = {p for _, p in events}
        if len(unique_ports) >= self.threshold and self.allow(source, now):
            return make_alert(
                packet,
                self.name,
                self.severity,
                f"Scanned {len(unique_ports)} unique ports on {destination} "
                f"within {self.window}s.",
                len(events),
                unique_ports=sorted(unique_ports),
                window_seconds=self.window,
            )
        return None
