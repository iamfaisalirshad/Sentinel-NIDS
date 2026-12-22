"""Live packet capture wrapper around Scapy."""

from __future__ import annotations

from typing import Any, Callable

from .packet_parser import parse_packet


def capture_live(
    on_packet: Callable[[dict[str, Any]], None],
    interface: str = "",
    packet_count: int = 0,
    timeout: int | None = None,
) -> None:
    try:
        from scapy.all import sniff
    except ImportError as exc:
        raise RuntimeError(
            "Scapy is not installed. Run: pip install -r requirements.txt"
        ) from exc

    kwargs: dict[str, Any] = {
        "prn": lambda pkt: on_packet(parse_packet(pkt)),
        "store": False,
    }
    if interface:
        kwargs["iface"] = interface
    if packet_count:
        kwargs["count"] = packet_count
    if timeout:
        kwargs["timeout"] = timeout

    sniff(**kwargs)
