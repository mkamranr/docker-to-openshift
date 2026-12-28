"""Standalone job worker: ``python -m app.jobs.worker`` (deployment uses CMP_JOB_EXECUTION=worker on the API).

Any number of worker processes may run against the same database; jobs are claimed atomically.
On SIGTERM the worker stops claiming, waits for running jobs up to the grace period, then exits;
jobs it could not finish are reconciled as ``interrupted`` (retryable) once their heartbeat is stale.
"""

from __future__ import annotations

import logging
import signal
import threading

from app.core.config import get_settings
from app.core.security import Crypto
from app.database.session import get_sessionmaker, init_engine
from app.services.discovery import open_ssh_connector
from app.services.stores import ArtifactStore

from . import core
from . import handlers as _handlers  # noqa: F401  (registers job types)
from .runner import JobRunner

GRACE_SECONDS = 60.0


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = get_settings()
    init_engine(settings.database_url)
    crypto = Crypto(settings.master_key)
    runtime = core.JobRuntime(session_factory=get_sessionmaker(), settings=settings, crypto=crypto,
                              artifacts=ArtifactStore(settings.artifact_dir, crypto),
                              connector_factory=open_ssh_connector)
    runner = JobRunner(runtime, concurrency=settings.job_concurrency,
                       poll_interval=settings.job_poll_interval_seconds, name="worker")
    done = threading.Event()

    def _stop(signum, _frame) -> None:
        logging.getLogger("cmp.jobs").info("signal %s received; stopping", signum)
        done.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    runner.start()
    logging.getLogger("cmp.jobs").info("worker %s started (concurrency %d)", runner.worker_id, runner.concurrency)
    done.wait()
    runner.stop(timeout=GRACE_SECONDS)


if __name__ == "__main__":
    main()
