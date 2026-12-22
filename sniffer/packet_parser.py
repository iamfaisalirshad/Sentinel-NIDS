"""Convert raw Scapy packets into simple dictionaries used by detectors."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def parse_packet(packet: Any) -> dict[str, Any]:
    if isinstance(packet, dict):
        info = dict(packet)
        info.setdefault("timestamp", _timestamp())
        return info

    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.l2 import ARP

    info: dict[str, Any] = {"timestamp": _timestamp(), "raw": str(packet.summary())}

    if IP in packet:
        ip = packet[IP]
        info["proto"] = "IP"
        info["source_ip"] = ip.src
        info["destination_ip"] = ip.dst
    elif ARP in packet:
        arp = packet[ARP]
        info["proto"] = "ARP"
        info["source_ip"] = arp.psrc
        info["destination_ip"] = arp.pdst
        info["arp_src_mac"] = arp.hwsrc
        info["arp_dst_mac"] = arp.hwdst
        info["arp_op"] = arp.op
        return info
    else:
        info["proto"] = "OTHER"
        info["source_ip"] = ""
        info["destination_ip"] = ""
        return info

    if TCP in packet:
        tcp = packet[TCP]
        info["proto"] = "TCP"
        info["source_port"] = int(tcp.sport)
        info["destination_port"] = int(tcp.dport)
        info["flags"] = str(tcp.flags)
    elif UDP in packet:
        udp = packet[UDP]
        info["proto"] = "UDP"
        info["source_port"] = int(udp.sport)
        info["destination_port"] = int(udp.dport)
    elif ICMP in packet:
        info["proto"] = "ICMP"

    return info


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
