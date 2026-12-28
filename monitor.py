"""Share bounded checks between dashboard requests and the optional periodic job."""

import logging
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import UTC, datetime
from threading import Lock
from time import monotonic

from certificates import check_cert_expiry


class Monitor:
    def __init__(self, workers=6, ttl=45, timeout=15):
        self.executor = ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix="cert"
        )
        self.ttl = ttl
        self.timeout = timeout
        self.lock = Lock()
        self.jobs = {}

    @staticmethod
    def _probe(key):
        try:
            result = check_cert_expiry(*key[1:])
        except Exception:
            logging.getLogger(__name__).exception("检查任务失败")
            result = dict(success=False, status="error", error="检查任务失败")
        return monotonic(), {**result, "checked_at": datetime.now(UTC)}

    def check(self, domains):
        jobs = []
        with self.lock:
            cutoff = monotonic() - self.ttl
            self.jobs = {
                key: job
                for key, job in self.jobs.items()
                if not job.done() or job.result()[0] > cutoff
            }
            for domain in domains:
                key = tuple(
                    domain[k]
                    for k in (
                        "id",
                        "domain_name",
                        "target_type",
                        "target_value",
                        "port",
                        "proxy",
                    )
                )
                if key not in self.jobs:
                    self.jobs[key] = self.executor.submit(self._probe, key)
                jobs.append(self.jobs[key])
        wait(jobs, timeout=self.timeout)
        return [
            job.result()[1]
            if job.done()
            else dict(
                success=False,
                status="unknown",
                error="本轮等待超时，仍在后台检查",
                checked_at=None,
            )
            for job in jobs
        ]

    def close(self):
        self.executor.shutdown(wait=True, cancel_futures=True)
