# scamper_cache.py
"""
Shared, atomic scamper cache for cross-subprocess deduplication.

Usage
-----
  # In the orchestrator (run_rotated_campaign.py):
  manager = make_scamper_manager()
  manager.start()
  cache = manager.ScamperCache()     # proxy object

  # Pass cache through start_collect.py → Netquartz via a CLI arg (the
  # manager's address + authkey) or via the AuthKey trick shown below.

  # In Netquartz.process_domain():
  cache.get(subnet_key)              # None if not present
  cache.set(subnet_key, hops)        # atomic write
  cache.set_if_absent(subnet_key)    # reserves a slot before launching task

  manager.shutdown()
"""
from __future__ import annotations
import multiprocessing
import multiprocessing.managers
from typing import Any


class _ScamperCache:
    """Thread-safe dict wrapper exposed through a SyncManager."""

    def __init__(self) -> None:
        import threading
        self._data: dict[str, list | None] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> list | None | _MISSING:
        with self._lock:
            return self._data.get(key, _MISSING)  # _MISSING = "not in cache"

    def set(self, key: str, value: list | None) -> None:
        with self._lock:
            self._data[key] = value

    def set_if_absent(self, key: str) -> bool:
        """Atomically insert key → None.  Returns True if the slot was vacant."""
        with self._lock:
            if key in self._data:
                return False
            self._data[key] = None
            return True

    def contains(self, key: str) -> bool:
        with self._lock:
            return key in self._data

    def as_dict(self) -> dict:
        with self._lock:
            return dict(self._data)


# Sentinel — distinct from None (which is "traceroute ran, no hops")
class _MissingSentinel:
    def __repr__(self) -> str:
        return "MISSING"


_MISSING = _MissingSentinel()


class ScamperCacheManager(multiprocessing.managers.BaseManager):
    pass


ScamperCacheManager.register("ScamperCache", _ScamperCache)


def make_scamper_manager() -> ScamperCacheManager:
    return ScamperCacheManager()
