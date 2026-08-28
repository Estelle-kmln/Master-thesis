"""
Centralized logging module for Netquartz.

Provides structured logging with:
- Timestamp
- Filename and line number
- Log level
- UTF-8 encoding support

Usage:
    from logger_module import logger, log_info, log_error, log_exception
    
    log_info("Processing domain example.com")
    log_error("Failed to load page")
    
    try:
        # some operation
    except Exception as e:
        log_exception("Error during operation")  # Includes full traceback

Log Levels Used

- **DEBUG** (`log_debug()`): Detailed diagnostic info, verbose domain data logging, file operations
- **INFO** (`log_info()`): High-level progress, initialization, important milestones
- **WARNING** (`log_warning()`): Probe failures, network disconnection
- **ERROR** (`log_error()`): Serious issues like timeouts, JSON errors, cleanup failures  
- **EXCEPTION** (`log_exception()`): Full stack traces for unexpected errors
"""

import logging
import os
import pwd
from datetime import datetime

# Configuration
LOG_DIR = os.path.join(os.path.dirname(
    os.path.abspath(__file__)), "..", "logs")
LOG_DIR = os.path.normpath(LOG_DIR)
LOG_LEVEL = logging.DEBUG

# Ensure log directory exists
os.makedirs(LOG_DIR, exist_ok=True)

# Get the real user even under sudo
real_user = os.environ.get("SUDO_USER") or os.environ.get("USER")
print(
    f"Logger initialized with real user: {real_user}, log directory: {LOG_DIR}")
if real_user:
    try:
        pw = pwd.getpwnam(real_user)
        os.chown(LOG_DIR, pw.pw_uid, pw.pw_gid)
    except (KeyError, PermissionError):
        pass

# Build log filename with date
log_filename = os.path.join(
    LOG_DIR, f"netquartz_{datetime.now().strftime('%Y-%m-%d')}.log")

# Create global logger
logger = logging.getLogger("NETQUARTZ")
logger.setLevel(LOG_LEVEL)

# Prevent duplicate handlers if module is reloaded
if not logger.handlers:
    # Formatter used by every handler
    formatter = logging.Formatter(
        '%(asctime)s - %(filename)s:%(lineno)d - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )

    # File handler with UTF-8 encoding
    file_handler = logging.FileHandler(log_filename, encoding='utf-8')
    file_handler.setLevel(LOG_LEVEL)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    if real_user:
        try:
            pw = pwd.getpwnam(real_user)
            os.chown(log_filename, pw.pw_uid, pw.pw_gid)
        except (KeyError, PermissionError, FileNotFoundError):
            pass


def log_debug(msg: str) -> None:
    """Log debug message."""
    logger.debug(msg)


def log_info(msg: str) -> None:
    """Log info message."""
    logger.info(msg)


def log_warning(msg: str) -> None:
    """Log warning message."""
    logger.warning(msg)


def log_error(msg: str) -> None:
    """Log error message."""
    logger.error(msg)


def log_exception(msg: str) -> None:
    """
    Logs an error message with full exception traceback.

    MUST be used inside an 'except' block.

    Args:
        msg: Description of the error context
    """
    logger.exception(msg)


def configure_logger(suffix: str) -> None:
    """
    Reconfigure the global logger to write to a condition-specific log file.

    Call this once at process startup, after the network/protocol mode is
    known, so that each (nm, pm) process writes to its own file instead of
    all 12 processes interleaving output into the same log.

    The resulting filename has the form:
        netquartz_<YYYY-MM-DD>_<suffix>.log

    For per_condition mode, pass ``f"{network_mode}_{protocol_mode}"`` as
    the suffix.  For url_centric mode, pass the stem of the input CSV (e.g.
    ``"top1000crux_chunk0"``) so that each chunk worker gets its own file.

    Args:
        suffix: Identifier appended to the log filename (no path separators).
    """
    # Build new filename next to the existing log directory.
    new_filename = os.path.join(
        LOG_DIR,
        f"netquartz_{datetime.now().strftime('%Y-%m-%d')}_{suffix}.log",
    )

    formatter = logging.Formatter(
        '%(asctime)s - %(filename)s:%(lineno)d - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S',
    )

    # Replace all existing file handlers with one pointing at the new path.
    for handler in list(logger.handlers):
        if isinstance(handler, logging.FileHandler):
            handler.close()
            logger.removeHandler(handler)

    new_handler = logging.FileHandler(new_filename, encoding='utf-8')
    new_handler.setLevel(LOG_LEVEL)
    new_handler.setFormatter(formatter)
    logger.addHandler(new_handler)