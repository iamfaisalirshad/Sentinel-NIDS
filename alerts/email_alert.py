"""Optional SMTP email notifications."""

from __future__ import annotations

import smtplib
from email.message import EmailMessage
from typing import Any

from config import APP_NAME, EMAIL_ADDRESS, EMAIL_PASSWORD, SMTP_PORT, SMTP_SERVER


def _configured() -> bool:
    return bool(
        EMAIL_ADDRESS
        and EMAIL_PASSWORD
        and not EMAIL_PASSWORD.startswith("YOUR_")
        and "@" in EMAIL_ADDRESS
    )


def send_email_alert(alert: dict[str, Any]) -> bool:
    if not _configured():
        return False

    message = EmailMessage()
    message["Subject"] = f"{APP_NAME}: {alert.get('severity')} {alert.get('attack_type')}"
    message["From"] = EMAIL_ADDRESS
    message["To"] = EMAIL_ADDRESS
    message.set_content(
        f"Type: {alert.get('attack_type')}\n"
        f"Severity: {alert.get('severity')}\n"
        f"Source: {alert.get('source_ip')} -> {alert.get('destination_ip')}\n"
        f"Time: {alert.get('timestamp')}\n\n"
        f"{alert.get('description', '')}"
    )

    try:
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=8) as smtp:
            smtp.starttls()
            smtp.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
            smtp.send_message(message)
        return True
    except Exception:
        return False
