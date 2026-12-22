"""Sentinel NIDS entry point.

Modes:
  demo  - generate local synthetic traffic (no root/admin or network access)
  live  - capture packets with Scapy from a real interface
"""

from __future__ import annotations

import argparse
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from alerts import process_alert, setup_logging
from config import APP_NAME, APP_VERSION, NETWORK_INTERFACE
from database import DatabaseManager
from detection import DetectorPipeline
from sniffer.capture import capture_live

SCENARIOS = ("all", "portscan", "pingsweep", "synflood", "bruteforce", "arpspoof")


def timestamp(index: int = 0) -> str:
    moment = datetime.now(timezone.utc) + timedelta(milliseconds=index)
    return moment.isoformat(timespec="milliseconds")


def build_demo_packets(scenario: str = "all") -> list[dict[str, Any]]:
    scenario = scenario.lower()
    if scenario not in SCENARIOS:
        raise ValueError(f"Unknown scenario: {scenario}")

    counter = 0
    packets: list[dict[str, Any]] = []

    def packet(**fields: Any) -> None:
        nonlocal counter
        counter += 1
        data = {"timestamp": timestamp(counter)}
        data.update(fields)
        packets.append(data)

    if scenario in ("all", "pingsweep"):
        for octet in range(1, 7):
            packet(
                proto="ICMP",
                source_ip="192.0.2.10",
                destination_ip=f"198.51.100.{octet}",
            )

    if scenario in ("all", "portscan"):
        for port in range(20, 32):
            packet(
                proto="TCP",
                source_ip="192.0.2.20",
                destination_ip="198.51.100.50",
                source_port=50000 + port,
                destination_port=port,
                flags="S",
            )

    if scenario in ("all", "synflood"):
        for _ in range(25):
            packet(
                proto="TCP",
                source_ip="192.0.2.30",
                destination_ip="198.51.100.60",
                source_port=51000,
                destination_port=80,
                flags="S",
            )

    if scenario in ("all", "bruteforce"):
        for _ in range(8):
            packet(
                proto="TCP",
                source_ip="192.0.2.40",
                destination_ip="198.51.100.70",
                source_port=52000,
                destination_port=22,
                flags="S",
            )

    if scenario in ("all", "arpspoof"):
        for _ in range(4):
            packet(
                proto="ARP",
                source_ip="192.0.2.50",
                destination_ip="192.0.2.1",
                arp_src_mac="aa:bb:cc:dd:ee:01",
                arp_dst_mac="ff:ff:ff:ff:ff:ff",
                arp_op=2,
            )
        packet(
            proto="ARP",
            source_ip="192.0.2.50",
            destination_ip="192.0.2.1",
            arp_src_mac="de:ad:be:ef:00:01",
            arp_dst_mac="ff:ff:ff:ff:ff:ff",
            arp_op=2,
        )

    return packets


def handle_packet(
    packet: dict[str, Any], pipeline: DetectorPipeline, db: DatabaseManager
) -> list[int]:
    return [process_alert(db, alert) for alert in pipeline.process(packet)]


def run_demo(db: DatabaseManager, scenario: str, duration: int, interval: float) -> None:
    pipeline = DetectorPipeline()
    rounds = 0
    started = time.monotonic()

    while True:
        rounds += 1
        print(f"[demo] cycle {rounds} - scenario={scenario}")
        for packet in build_demo_packets(scenario):
            handle_packet(packet, pipeline, db)

        if duration <= 0:
            break
        if time.monotonic() - started >= duration:
            break
        time.sleep(max(0.1, interval))


def run_live(db: DatabaseManager, interface: str, duration: int) -> None:
    pipeline = DetectorPipeline()
    target = interface or NETWORK_INTERFACE
    print(f"[live] starting capture on interface={target or 'auto'}")
    try:
        capture_live(
            lambda packet: handle_packet(packet, pipeline, db),
            interface=target,
            timeout=duration or None,
        )
    except RuntimeError as exc:
        print(f"[error] {exc}")
        raise SystemExit(2) from exc


def print_summary(db: DatabaseManager) -> None:
    stats = db.get_stats()
    print("\n--- Sentinel NIDS summary ---")
    for key, value in stats.items():
        print(f"{key.replace('_', ' ').title()}: {value}")
    print("Recent alerts:")
    for alert in db.get_recent_alerts(5):
        print(
            f"  #{alert['id']} {alert['severity']:<6} "
            f"{alert['attack_type']:<16} {alert['source_ip']} -> "
            f"{alert['destination_ip']}"
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="sentinel-nids", description=f"{APP_NAME} v{APP_VERSION}"
    )
    parser.add_argument("--mode", choices=("demo", "live"), default="demo")
    parser.add_argument("--scenario", choices=SCENARIOS, default="all")
    parser.add_argument("--duration", type=int, default=0)
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--interface", default="")
    parser.add_argument("--stats", action="store_true")
    parser.add_argument("--clear", action="store_true")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    setup_logging()
    db = DatabaseManager()

    if args.clear:
        removed = db.clear_alerts()
        print(f"Cleared {removed} alert(s).")
        return
    if args.stats:
        print_summary(db)
        return

    print(f"{APP_NAME} v{APP_VERSION} starting in {args.mode} mode")
    if args.mode == "demo":
        run_demo(db, args.scenario, args.duration, args.interval)
    else:
        run_live(db, args.interface, args.duration)
    print_summary(db)


if __name__ == "__main__":
    main()
