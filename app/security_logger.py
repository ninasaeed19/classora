
import logging
import os
from logging.handlers import RotatingFileHandler

project_folder = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
logs_folder = os.path.join(project_folder, "logs")

os.makedirs(logs_folder, exist_ok=True)

log_file = os.path.join(logs_folder, "security.log")

security_logger = logging.getLogger("classora_security")
security_logger.setLevel(logging.INFO)

if not security_logger.handlers:
    handler = RotatingFileHandler(
        log_file,
        maxBytes=1000000,
        backupCount=3
    )

    formatter = logging.Formatter(
        "%(asctime)s - %(levelname)s - %(message)s"
    )

    handler.setFormatter(formatter)
    security_logger.addHandler(handler)
