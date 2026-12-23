#!/usr/bin/env python3
"""
fanout.py — split one stdin JSON-lines stream to TWO parallel consumer stages and
merge their stdout back into one stream.

Makes the pipeline correct:
  bearer -> normalize -> fanout(tier1 + tier2) -> tier3 -> alert_writer

tier1 (behavioral/rate) and tier2 (sequence) BOTH want the raw normalized events,
NOT each other's output. A linear `normalize -> tier1 -> tier2 -> ...` pipe is
wrong because tier2 never forwards what it reads, so tier1's alerts were swallowed
(and tier2 modelled tier1's output instead of the events). fanout hands every
normalized event to BOTH tiers in parallel and forwards the anomalies each emits
to the downstream stream (tier3 -> alert_writer).

Flush semantics matter: raw writes to a pipe are block-buffered by default, so we
explicitly flush after every line write OR use os.fdopen(..., buffering=1/0) for
line/unbuffered mode. Without it a fast producer bursts past a slow consumer's
buffer (or vice-versa) and lines never arrive.

Usage: as a pipe element; no args.
"""
import subprocess
import sys

BASE = __file__.rsplit("/", 1)[0]
TIER1 = ["python3", BASE + "/tier1.py"]
TIER2 = ["python3", BASE + "/tier2.py"]


def main():
    p1 = subprocess.Popen(TIER1, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    p2 = subprocess.Popen(TIER2, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    import threading

    def pump(src):
        try:
            for raw in src:
                text = raw.decode(errors="replace")
                sys.stdout.write(text)
                sys.stdout.flush()
        except Exception:
            pass

    t1 = threading.Thread(target=pump, args=(p1.stdout,), daemon=True)
    t2 = threading.Thread(target=pump, args=(p2.stdout,), daemon=True)
    t1.start()
    t2.start()

    for raw in sys.stdin:
        if not raw.strip():
            continue
        try:
            data = (raw if raw.endswith("\n") else raw + "\n").encode()
            p1.stdin.write(data)
            p1.stdin.flush()
            p2.stdin.write(data)
            p2.stdin.flush()
        except (BrokenPipeError, OSError):
            break

    p1.stdin.close()
    p2.stdin.close()
    # Let the children drain their output and exit; pump threads forward it.
    p1.wait()
    p2.wait()
    t1.join(timeout=3)
    t2.join(timeout=3)


if __name__ == "__main__":
    main()