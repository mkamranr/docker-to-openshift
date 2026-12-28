"""Claim/execute loop shared by the in-process (inline) runner and the standalone worker."""

from __future__ import annotations

import logging
import os
import socket
import threading
import time
import uuid

from . import core

log = logging.getLogger("cmp.jobs")


class JobRunner:
    """N threads, each claiming and executing one job at a time (configurable concurrency, spec §25)."""

    RECOVER_EVERY = 30.0

    def __init__(self, runtime: core.JobRuntime, *, concurrency: int, poll_interval: float, name: str = "inline"):
        self.runtime = runtime
        self.concurrency = concurrency
        self.poll_interval = poll_interval
        self.worker_id = f"{name}:{socket.gethostname()}:{os.getpid()}"
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._last_recover = 0.0
        self._recover_lock = threading.Lock()

    # --------------------------------------------------------------- control
    def start(self) -> None:
        self._maybe_recover(force=True)
        for i in range(self.concurrency):
            t = threading.Thread(target=self._loop, name=f"job-runner-{i}", daemon=True)
            t.start()
            self._threads.append(t)

    def wake(self, _job_id: uuid.UUID | None = None) -> None:
        self._wake.set()

    def stop(self, timeout: float = 10.0) -> None:
        """Stop claiming new jobs and wait briefly for running ones. Unfinished jobs are later
        reconciled as interrupted by `recover` (their heartbeat stops)."""
        self._stop.set()
        self._wake.set()
        deadline = time.monotonic() + timeout
        for t in self._threads:
            t.join(max(0.0, deadline - time.monotonic()))

    # ------------------------------------------------------------------ work
    def run_once(self) -> str | None:
        """Claim and execute at most one job. Returns its final status, or None if nothing was queued."""
        claimed = core.claim(self.runtime.session_factory, self.worker_id)
        if claimed is None:
            return None
        job_id, lease = claimed
        return core.execute(self.runtime, job_id, lease)

    def _maybe_recover(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._last_recover < self.RECOVER_EVERY:
            return
        if not self._recover_lock.acquire(blocking=False):
            return
        try:
            self._last_recover = now
            recovered = core.recover(self.runtime.session_factory, self.runtime.settings)
            if recovered:
                log.warning("reconciled %d interrupted/timed-out job(s)", len(recovered))
        except Exception:  # noqa: BLE001 - keep the runner alive
            log.exception("job recovery failed")
        finally:
            self._recover_lock.release()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._maybe_recover()
                if self.run_once() is None:
                    self._wake.wait(self.poll_interval)
                    self._wake.clear()
            except Exception:  # noqa: BLE001 - e.g. database briefly unavailable
                log.exception("job runner iteration failed")
                self._stop.wait(self.poll_interval * 5)
