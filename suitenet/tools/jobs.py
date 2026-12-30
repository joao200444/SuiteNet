import asyncio
import itertools
import threading
import time


class Job:
    def __init__(self, job_id, kind, title):
        self.id = job_id
        self.kind = kind
        self.title = title
        self.state = "executando"
        self.total = 0
        self.done = 0
        self.message = ""
        self.rows = []
        self.started = time.time()
        self.finished = 0.0
        self.stopped = False
        self._lock = threading.Lock()

    def stop(self):
        self.stopped = True

    def add(self, row):
        with self._lock:
            row["n"] = len(self.rows) + 1
            self.rows.append(row)

    def advance(self, amount=1):
        with self._lock:
            self.done += amount

    def grow(self, amount=1):
        with self._lock:
            self.total += amount

    def snapshot(self, since=0):
        with self._lock:
            rows = self.rows[since:]
            return {
                "id": self.id,
                "kind": self.kind,
                "title": self.title,
                "state": self.state,
                "total": self.total,
                "done": self.done,
                "message": self.message,
                "rows": rows,
                "next": since + len(rows),
                "elapsed": round((self.finished or time.time()) - self.started, 1),
            }

    def summary(self):
        return {
            "id": self.id,
            "kind": self.kind,
            "title": self.title,
            "state": self.state,
            "total": self.total,
            "done": self.done,
            "found": len(self.rows),
        }


class JobManager:
    def __init__(self, runtime, events):
        self._runtime = runtime
        self._events = events
        self._jobs = {}
        self._counter = itertools.count(1)

    def start(self, kind, title, runner):
        job = Job(next(self._counter), kind, title)
        self._jobs[job.id] = job
        self._events.push("job", f"{title} iniciado (#{job.id})")
        self._runtime.submit(self._run(job, runner))
        return job

    async def _run(self, job, runner):
        try:
            await runner(job)
        except asyncio.CancelledError:
            job.state = "parado"
            raise
        except Exception as exc:
            job.state = "erro"
            job.message = f"{type(exc).__name__}: {exc}"
            self._events.push("warn", f"{job.title} falhou: {job.message}")
        else:
            job.state = "parado" if job.stopped else "concluido"
            self._events.push("job", f"{job.title} {job.state}: {len(job.rows)} resultado(s)")
        finally:
            job.finished = time.time()

    def get(self, job_id):
        return self._jobs.get(job_id)

    def listing(self, kind=None):
        return [job.summary() for job in self._jobs.values() if kind is None or job.kind == kind]
