"""Application and alert logging."""

from __future__ import annotations

import logging
from typing import Any

from config import LOG_FILE, ensure_dirs

_LOGGER: logging.Logger | None = None


def setup_logging() -> logging.Logger:
    global _LOGGER
    if _LOGGER is not None:
        return _LOGGER

    ensure_dirs()
    logger = logging.getLogger("sentinel_nids")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
    )
    file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    file_handler.setFormatter(formatter)
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    _LOGGER = logger
    return logger


def log_alert(alert: dict[str, Any]) -> None:
    logger = setup_logging()
    logger.warning(
        "[%s] %s | %s -> %s | %s",
        alert.get("severity", "UNKNOWN"),
        alert.get("attack_type", "Unknown"),
        alert.get("source_ip", "?"),
        alert.get("destination_ip", "?"),
        alert.get("description", ""),
    )
