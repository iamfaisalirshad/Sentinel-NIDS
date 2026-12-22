"""Alert logging, persistence and notification pipeline."""

from __future__ import annotations

from typing import Any

from .email_alert import send_email_alert
from .logger import log_alert, setup_logging
from .telegram_alert import send_telegram_alert


def process_alert(db: Any, alert: dict[str, Any]) -> int:
    log_alert(alert)
    alert_id = db.insert_alert(alert)
    if str(alert.get("severity", "")).upper() == "HIGH":
        send_telegram_alert(alert)
        send_email_alert(alert)
    return alert_id
