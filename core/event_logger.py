"""Writes every security event to the log file, console and database."""

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Optional

from core.device_model import USBDevice
from storage.database import Database

_LEVELS = {
    "info": logging.INFO,
    "warning": logging.WARNING,
    "alert": logging.WARNING,
    "error": logging.ERROR,
}


class EventLogger:
    def __init__(self, database: Database, log_file,
                 console: bool = True, name: str = "usb_framework"):
        self.db = database
        self._log = logging.getLogger(name)
        self._log.setLevel(logging.INFO)
        self._log.propagate = False
        # Avoid duplicate handlers if constructed twice (tests, reloads).
        for handler in list(self._log.handlers):
            self._log.removeHandler(handler)
            handler.close()

        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(message)s"
        )
        log_file = Path(log_file)
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            log_file, maxBytes=5 * 1024 * 1024, backupCount=5,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        self._log.addHandler(file_handler)

        if console:
            stream = logging.StreamHandler()
            stream.setFormatter(formatter)
            self._log.addHandler(stream)

    def record(self, event_type: str, message: str, severity: str = "info",
               device: Optional[USBDevice] = None, **details) -> int:
        """Log a line and persist a structured event. Returns the event id."""
        self._log.log(_LEVELS.get(severity, logging.INFO),
                      "%s | %s", event_type, message)
        return self.db.add_event(
            event_type=event_type,
            severity=severity,
            device=device.to_dict() if device else None,
            details={"message": message, **details},
        )