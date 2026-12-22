"""Central configuration for Sentinel NIDS."""

from __future__ import annotations

import os
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

ROOT = Path(__file__).resolve().parent

if load_dotenv is not None:
    load_dotenv(ROOT / ".env")

APP_NAME = "Sentinel NIDS"
APP_VERSION = "1.0.0"

DATABASE_PATH = Path(
    os.getenv("DATABASE_PATH", str(ROOT / "data" / "sentinel.db"))
).expanduser().resolve()
LOG_DIR = ROOT / "logs"
LOG_FILE = LOG_DIR / "sentinel.log"

NETWORK_INTERFACE = os.getenv("NETWORK_INTERFACE", "")

PORT_SCAN_WINDOW = int(os.getenv("PORT_SCAN_WINDOW", "10"))
PORT_SCAN_THRESHOLD = int(os.getenv("PORT_SCAN_THRESHOLD", "10"))
PING_SWEEP_WINDOW = int(os.getenv("PING_SWEEP_WINDOW", "10"))
PING_SWEEP_THRESHOLD = int(os.getenv("PING_SWEEP_THRESHOLD", "5"))
SYN_FLOOD_WINDOW = int(os.getenv("SYN_FLOOD_WINDOW", "5"))
SYN_FLOOD_THRESHOLD = int(os.getenv("SYN_FLOOD_THRESHOLD", "20"))
SSH_BRUTE_FORCE_WINDOW = int(os.getenv("SSH_BRUTE_FORCE_WINDOW", "30"))
SSH_BRUTE_FORCE_THRESHOLD = int(os.getenv("SSH_BRUTE_FORCE_THRESHOLD", "5"))
SSH_PORT = int(os.getenv("SSH_PORT", "22"))
ARP_BASELINE_OBSERVATIONS = int(os.getenv("ARP_BASELINE_OBSERVATIONS", "3"))

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")
EMAIL_ADDRESS = os.getenv("EMAIL_ADDRESS", "")
EMAIL_PASSWORD = os.getenv("EMAIL_PASSWORD", "")
SMTP_SERVER = os.getenv("SMTP_SERVER", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))


def ensure_dirs() -> None:
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
