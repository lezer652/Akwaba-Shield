"""Application logging with a rotating local audit trail."""
import logging
from logging.handlers import RotatingFileHandler

from config.settings import BASE_DIR, LOG_LEVEL


def configure_logging() -> logging.Logger:
    logger = logging.getLogger("rssi")
    if logger.handlers:
        return logger
    (BASE_DIR / "logs").mkdir(exist_ok=True)
    logger.setLevel(getattr(logging, LOG_LEVEL, logging.INFO))
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    handler = RotatingFileHandler(BASE_DIR / "logs" / "rssi.log", maxBytes=2_000_000, backupCount=5, encoding="utf-8")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    stream = logging.StreamHandler()
    stream.setFormatter(formatter)
    logger.addHandler(stream)
    return logger


logger = configure_logging()
