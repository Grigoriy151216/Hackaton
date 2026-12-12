import logging
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = Path(os.environ.get("SECURITY_QUEST_LOG_DIR", BASE_DIR / "logs"))
FORMATTER = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s", "%Y-%m-%d %H:%M:%S")


def setup_console():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def get_logger(name):
    logger = logging.getLogger(name)
    if not logger.handlers:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        for handler in (logging.FileHandler(LOG_DIR / f"{name}.log", encoding="utf-8"),
                        logging.StreamHandler(sys.stdout)):
            handler.setFormatter(FORMATTER)
            logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger


def log_to_file(logger, level, message):
    record = logger.makeRecord(logger.name, level, __file__, 0, message, None, None)
    for handler in logger.handlers:
        if isinstance(handler, logging.FileHandler):
            handler.handle(record)


def log_change(logger, obj_id, name, before, after, status):
    def show(value):
        return "<отсутствует>" if value is None else repr(value)

    logger.info("[CHANGE] id=%s name=%r Encryption_Status: %s -> %s (%s)",
                obj_id, name, show(before), show(after), status)
