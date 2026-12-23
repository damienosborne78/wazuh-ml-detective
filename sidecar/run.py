#!/usr/bin/env python3
"""
run.py — Sidecar orchestrator.

Wires the data pipeline:
  bearer -> normalize -> (tier1 + tier2) -> tier3 -> alert_writer
using subprocess pipes so each stage is a real process (a crash in one stage is
contained). Every stage reads stdin JSON-lines and writes stdout JSON-lines.

Plus a standalone PARALLEL stage (not in the data pipe):
  status_reporter.py — optionally pushes a threat-intel status snapshot to a
  configured dashboard endpoint (it doesn't consume the anomaly stream).

Stage sets:
  PIPELINE_ORDER   ordered ingest/data stages that form the stdin->stdout pipe
  PARALLEL         stages started independently (their own subprocess)

Env: RUN_STAGES can override which stages run (comma list; 'pipeline' refers to
the ordered set). PIPE_* / PARALLEL_* env can tweak layouts for testing.
"""
import os
import signal
import subprocess
import sys
import time
import threading

BASE = os.path.dirname(os.path.abspath(__file__))
STAGES = {
    "bearer": ["python3", os.path.join(BASE, "bearer.py")],
    "normalize": ["python3", os.path.join(BASE, "normalize.py")],
    "tier0": ["python3", os.path.join(BASE, "tier0.py")],
    "fanout": ["python3", os.path.join(BASE, "fanout.py")],
    "tier1": ["python3", os.path.join(BASE, "tier1.py")],
    "tier2": ["python3", os.path.join(BASE, "tier2.py")],
    "tier3": ["python3", os.path.join(BASE, "tier3.py")],
    "corr": ["python3", os.path.join(BASE, "corr.py")],
    "writer": ["python3", os.path.join(BASE, "alert_writer.py")],
    "status": ["python3", os.path.join(BASE, "status_reporter.py")],
    "signals": ["python3", os.path.join(BASE, "signals.py")],
}
# The ordered data-pipeline (harness P1-P4 shape):
#   bearer -> normalize -> tier0 -> fanout -> tier3 -> corr -> writer
#  - tier0 (P4) distils prior verdicts into an inline classifier prior, passthrough-only.
#  - normalize fans out to tier1 AND tier2 in parallel (both want raw events, NOT each
#    other's output); fanout spawns tier1+tier2 as its own children.
#  - tier3 (sparse LLM triage) annotates; corr (P3) bundles related anomalies into ONE
#    INCIDENT before the writer emits a Wazuh alert (correlate-before-notify).
PIPELINE_ORDER = ["bearer", "normalize", "tier0", "fanout", "tier3", "corr", "writer"]
# Side processes that do not belong in the data pipe.
PARALLEL = ["status", "signals"]


def main():
    override = os.environ.get("RUN_STAGES", "")
    if override:
        tokens = [t.strip() for t in override.split(",") if t.strip()]
        # A token may be a concrete stage name or a pre-defined set label.
        def expand(tok):
            if tok == "pipeline":
                return PIPELINE_ORDER
            if tok == "parallel":
                return PARALLEL
            return [tok]
        expanded = []
        for t in tokens:
            expanded.extend(expand(t))
        pipe_names = [n for n in PIPELINE_ORDER if n in expanded]
        parallel_names = [n for n in PARALLEL if n in expanded]
    else:
        pipe_names = PIPELINE_ORDER
        parallel_names = PARALLEL

    # Build the pipeline: each stage reads its predecessor's stdout. Only the LAST
    # pipe stage's stdout and the PARALLEL stages' stdout are TERMINAL (read by us) —
    # mid-pipe stages' stdout feeds the next stage, so we must NOT touch it (the next
    # stage is the only reader; a second reader would steal lines and corrupt the stream).
    procs = []
    prev = None
    for name in pipe_names:
        cmd = STAGES[name]
        stdin_arg = prev if prev is not None else None
        p = subprocess.Popen(cmd, stdin=stdin_arg,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        procs.append({"name": name, "proc": p})
        prev = p.stdout
    for name in parallel_names:
        p = subprocess.Popen(STAGES[name], stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        procs.append({"name": name, "proc": p})

    # WATCHDOG — two guards so a wedged/crashed stage can NEVER silently freeze the feed:
    #  1. terminal liveness: we drain ONLY the terminal outputs (last pipe stage + parallel
    #     stages). A live-but-wedged stage upstream (e.g. blocked on a DB write-lock) makes
    #     the terminal output go quiet -> idle timer fires -> we tear down + restart.
    #     Draining the parallel stages' stdout ALSO fixes the historical wedge where
    #     status_reporter blocked on `pipe_write` because its stdout was never read.
    #  2. exit: any stage that exits non-zero is detected and we tear down so the docker
    #     restart policy brings the whole stack back up (no half-dead pipe limping).
    WATCHDOG_IDLE_S = float(os.environ.get("WATCHDOG_IDLE_S", "120"))
    # terminal outputs = [last pipe stage] + parallel stages
    terminal_idx = ([len(pipe_names) - 1] if pipe_names else []) + \
                   list(range(len(pipe_names), len(pipe_names) + len(parallel_names)))
    last_out = {i: time.time() for i in terminal_idx}
    stop = threading.Event()

    def drain_terminal():
        import select
        pipes = {i: procs[i]["proc"].stdout for i in terminal_idx}
        while not stop.is_set():
            try:
                r, _, _ = select.select(list(pipes.values()), [], [], 0.5)
            except (OSError, ValueError):
                break
            for pipe in r:
                try:
                    line = pipe.readline()
                except Exception:
                    continue
                if line:
                    for i, own in pipes.items():
                        if own is pipe:
                            last_out[i] = time.time()
                            break

    t = threading.Thread(target=drain_terminal, daemon=True)
    t.start()

    print("sidecar pipeline started: {} | parallel: {}".format(
        " -> ".join(pipe_names), ",".join(parallel_names) or "-"), flush=True)

    try:
        while not stop.is_set():
            time.sleep(2)
            now = time.time()
            for i, c in enumerate(procs):
                rc = c["proc"].poll()
                if rc is not None:
                    sys.stderr.write("stage {} exited rc={} -> tearing down so supervisor restarts\n".format(c["name"], rc))
                    stop.set()
                    break
                if i in terminal_idx and now - last_out[i] > WATCHDOG_IDLE_S:
                    sys.stderr.write("stage {} idle {:.0f}s (locked?) -> restarting pipeline\n".format(
                        c["name"], now - last_out[i]))
                    stop.set()
                    break
            if stop.is_set():
                break
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        for c in procs:
            try:
                if c["proc"].poll() is None:
                    c["proc"].kill()
            except Exception:
                pass


def _hup(signum, frame):
    sys.exit(0)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, _hup)
    main()