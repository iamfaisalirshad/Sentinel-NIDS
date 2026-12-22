"""Optional Telegram notifications using the standard library only."""

from __future__ import annotations

import json
import urllib.request
from typing import Any

from config import TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID


def _configured() -> bool:
    return bool(
        TELEGRAM_BOT_TOKEN
        and TELEGRAM_CHAT_ID
        and not TELEGRAM_BOT_TOKEN.startswith("YOUR_")
        and not TELEGRAM_CHAT_ID.startswith("YOUR_")
    )


def send_telegram_alert(alert: dict[str, Any]) -> bool:
    if not _configured():
        return False

    message = (
        f"Sentinel NIDS Alert\n"
        f"Type: {alert.get('attack_type')}\n"
        f"Severity: {alert.get('severity')}\n"
        f"Source: {alert.get('source_ip')} -> {alert.get('destination_ip')}\n"
        f"Time: {alert.get('timestamp')}\n"
        f"{alert.get('description', '')}"
    )
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    payload = json.dumps(
        {"chat_id": TELEGRAM_CHAT_ID, "text": message}, encoding="utf-8"
    ).decode("utf-8")
    request = urllib.request.Request(
        url,
        data=payload.encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=8) as response:
            return 200 <= response.status < 300
    except Exception:
        return False
