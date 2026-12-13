"""Run signed investigation checks against synthetic, transaction-local retries."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


LAYOUTS = {
    "control": ("0", "0", "0"),
    "text": ("text", "0", "0"),
    "compact": ("1", "1", "0"),
    "direct": ("1", "direct", "0"),
    "fixed": ("1", "0", "0"),
    "incremental": ("1", "0", "1"),
    "paged": ("1", "0", "page"),
}


def run(exe, layout, mode, *args):
    segment, compact, grow = LAYOUTS[layout]
    env = {k: v for k, v in os.environ.items() if not k.startswith("EDR_")}
    env.update(EDR_TEST_HISTORY_SEGMENTS=segment, EDR_TEST_HISTORY_COMPACT=compact,
               EDR_TEST_HISTORY_GROW=grow, EDR_TEST_HISTORY_REPLAY=mode)
    with tempfile.TemporaryDirectory() as d:
        result = subprocess.run([exe, *args], cwd=d, env=env, timeout=30, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if result.returncode:
            raise RuntimeError(f"{layout}/{mode} {args[0]} rc={result.returncode}: {result.stderr[-450:]}")
        if args[0] == "--history-trial-replay":
            if "exact=1 decoded=2" not in result.stdout:
                raise ValueError("missing boundary checks")
            return
        summary, = (s for s in result.stdout.splitlines() if s.startswith("ingress "))
        row = dict(field.split("=") for field in summary.split()[1:])
        values = {k: float(v) if k in ("cpu_ms", "worst_us") else int(v) for k, v in row.items()}
        if values["copies"] != int(args[1]) or values["enabled"] != int(mode != "0"):
            raise ValueError("fixture configuration mismatch")
        # Transaction boundaries can preserve individual retries. Require
        # complete investigation coverage, not a fixed suppression ratio.
        if mode != "0" and (values["unique"], values["source"]) != (112, 1):
            raise ValueError(f"{layout}/{mode}: incomplete signed investigation after replay")
        if args[1] == "2" and mode == "0":
            edge, = (s for s in result.stdout.splitlines() if s.startswith("edges "))
            values.update({"edges_" + k: int(v) for k, v in
                           (field.split("=") for field in edge.split()[1:])})
        sizes = {f.name: f.stat().st_blocks * 512 for f in Path(d).glob("ingress.db*")}
        base = "ingress.db.ordinary-history"
        suffix = {"control": "", "text": ".text"}.get(layout, ".trial")
        if (base + suffix not in sizes or
                (base + ".trial.segments" in sizes) != (layout in ("fixed", "incremental", "paged"))):
            raise ValueError("fixture wrote a different layout")
        history = sum(v for k, v in sizes.items() if k.startswith(base))
        return dict(layout=layout, mode=mode, history_bytes=history, cache_bytes=sum(sizes.values()), **values)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--rounds", type=int, default=1, choices=range(1, 11))
    parser.add_argument("--layouts", nargs="+", choices=LAYOUTS, default=["control", "direct", "paged"])
    args = parser.parse_args()
    exe = args.exe.resolve(strict=True)
    for mode in ("1", "sparse"):
        run(exe, "control", mode, "--history-trial-replay")
    cases = [(l, copies, m) for l in args.layouts for copies in ("1", "2") for m in ("0", "1", "sparse")]
    for i in range(args.rounds):
        t = str(time.time_ns())
        for layout, copies, mode in cases if i % 2 == 0 else reversed(cases):
            row = run(exe, layout, mode, "--history-trial-ingress", copies, t)
            print(json.dumps(dict(round=i + 1, **row)), flush=True)


if __name__ == "__main__":
    main()
