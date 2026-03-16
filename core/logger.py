import logging
import logging.handlers
import os
import queue
from typing import Optional

log_queue: "queue.Queue[logging.LogRecord]" = queue.Queue()

_logger: Optional[logging.Logger] = None


def setup_logger(log_path: str, level: int = logging.INFO) -> logging.Logger:
    global _logger
    if _logger:
        return _logger

    os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)

    logger = logging.getLogger("ultirecon")
    logger.setLevel(level)
    logger.propagate = False

    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = logging.FileHandler(log_path)
    file_handler.setFormatter(formatter)
    file_handler.setLevel(level)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    console_handler.setLevel(level)

    queue_handler = logging.handlers.QueueHandler(log_queue)
    queue_handler.setLevel(level)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    logger.addHandler(queue_handler)

    _logger = logger
    return logger


def get_logger() -> logging.Logger:
    if _logger is None:
        return setup_logger("logs/ultimate.log")
    return _logger


def log(level: int, message: str) -> None:
    logger = get_logger()
    logger.log(level, message)
