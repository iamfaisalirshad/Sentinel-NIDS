"""Independent rule-based detection modules and processing pipeline."""

from __future__ import annotations

from typing import Any

from .arp_spoof import ArpSpoofDetector
from .brute_force import BruteForceDetector
from .ping_sweep import PingSweepDetector
from .port_scan import PortScanDetector
from .syn_flood import SynFloodDetector

__all__ = [
    "DetectorPipeline",
    "ArpSpoofDetector",
    "BruteForceDetector",
    "PingSweepDetector",
    "PortScanDetector",
    "SynFloodDetector",
]


class DetectorPipeline:
    def __init__(self) -> None:
        self.detectors: list[Any] = [
            PortScanDetector(),
            PingSweepDetector(),
            SynFloodDetector(),
            BruteForceDetector(),
            ArpSpoofDetector(),
        ]

    def process(self, packet: dict[str, Any]) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        for detector in self.detectors:
            alert = detector.process(packet)
            if alert:
                alerts.append(alert)
        return alerts
