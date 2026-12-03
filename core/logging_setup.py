"""Application (non-security) logging for the launcher, the UI and the tools.

Security events never go through this module; they use
:mod:`audit.audit_logger`.
"""

from __future__ import annotations

import logging
import logging.handlers
import sys
from pathlib import Path

DEFAULT_FORMAT = "%(asctime)s %(levelname)-8s %(name)s [pid %(process)d]: %(message)s"
DEFAULT_MAX_BYTES = 1_000_000
DEFAULT_BACKUP_COUNT = 3


def configure_file_logging(
    name: str,
    path: str | Path,
    *,
    level: int | str = logging.INFO,
    also_stderr: bool = False,
) -> logging.Logger:
    """Return a logger writing to a rotating file, falling back to stderr."""

    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    formatter = logging.Formatter(DEFAULT_FORMAT)
    try:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        handler: logging.Handler = logging.handlers.RotatingFileHandler(
            target,
            maxBytes=DEFAULT_MAX_BYTES,
            backupCount=DEFAULT_BACKUP_COUNT,
            encoding="utf-8",
        )
    except OSError as exc:
        print(f"cannot open the log file {path}: {exc}", file=sys.stderr)
        handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    if also_stderr and not isinstance(handler, logging.StreamHandler):
        stream = logging.StreamHandler(sys.stderr)
        stream.setFormatter(formatter)
        logger.addHandler(stream)
    return logger


def parse_level(value: str | int | None, default: int = logging.INFO) -> int:
    if isinstance(value, int):
        return value
    if not value:
        return default
    level = logging.getLevelName(str(value).strip().upper())
    return level if isinstance(level, int) else default
