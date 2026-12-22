"""Detect ARP spoofing using baseline IP-to-MAC learning."""

from __future__ import annotations

import time
from typing import Any

from config import ARP_BASELINE_OBSERVATIONS
from .common import CooldownMixin, make_alert


class ArpSpoofDetector(CooldownMixin):
    name = "ARP Spoof"
    severity = "HIGH"

    def __init__(self) -> None:
        super().__init__(cooldown=60)
        self.required_observations = ARP_BASELINE_OBSERVATIONS
        self._baseline: dict[str, dict[str, Any]] = {}

    def process(self, packet: dict[str, Any]) -> dict[str, Any] | None:
        if packet.get("proto") != "ARP":
            return None
        ip = packet.get("source_ip", "")
        mac = packet.get("arp_src_mac", "")
        if not ip or not mac:
            return None

        record = self._baseline.get(ip)
        if record is None:
            self._baseline[ip] = {
                "mac": mac,
                "observations": 1,
                "trusted": False,
                "seen_at": time.monotonic(),
            }
            return None

        if record["mac"] == mac:
            record["observations"] += 1
            if record["observations"] >= self.required_observations:
                record["trusted"] = True
            return None

        if not record["trusted"]:
            record.update({"mac": mac, "observations": 1, "seen_at": time.monotonic()})
            return None

        if not self.allow(ip):
            return None

        return make_alert(
            packet,
            self.name,
            self.severity,
            f"ARP mapping for {ip} changed from {record['mac']} to {mac} "
            "after baseline learning.",
            1,
            learned_mac=record["mac"],
            observed_mac=mac,
            baseline_observations=record["observations"],
        )
