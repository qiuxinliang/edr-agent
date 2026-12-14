"""D11: compare signed script reads and the frozen P0 window on identical arrivals."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from run_ordinary_history_replay_trial import LAYOUTS


ORDERS = ("solo", "grouped", "interleaved")
SECONDS = (270, 60, 13, 1)


def fields(line):
    result = {}
    for item in line.split()[1:]:
        key, value = item.split("=")
        if key in result:
            raise ValueError(f"duplicate measurement {key}")
        if key in ("order", "rows_sha256"):
            result[key] = value
        else:
            result[key] = float(value) if key == "cpu_ms" else int(value)
    return result


def coverage(order, manifest, gap):
    # The fixture writes one target per second at T-112 through T-1.
    # Do not derive the number due from the ring's own surviving rows.
    expected = 60
    missing = expected - manifest["frozen"]
    explicit = bool(gap["truncated"])
    if manifest["seconds"] != expected or not gap["unknown"]:
        raise ValueError(f"{order} changed the window or lost the coverage warning")
    if (manifest["omitted"] or manifest["evicted"]) and not explicit:
        raise ValueError(f"{order} failed to report known truncation")
    # Grouped late arrivals can currently displace all evidence of a gap.
    # Report that counterexample without requiring a future fix to lose data.
    if order != "grouped":
        if manifest["frozen"] < 32 or (missing and not explicit):
            raise ValueError(f"{order} lost frozen events or hid a fixture gap")
        if manifest["observed"] < expected and not manifest["evicted"]:
            raise ValueError(f"{order} lost the subject eviction witness")
    return dict(expected=expected, missing=missing, unreported_loss=bool(missing and not explicit))


def investigation(lines, layout, seconds):
    summary, = [v for v in lines["scope"] if v["seconds"] == seconds]
    pages = [p for p in lines["scope_page"] if p["seconds"] == seconds]
    n = min(112, seconds)
    if not pages or summary["scripts"] != n or summary["rows"] != n + 1 or summary["pages"] != len(pages):
        raise ValueError(f"incomplete signed window at {seconds}s")
    for key in ("rows", "body", "wall_us", "reads", "expanded"):
        if sum(p[key] for p in pages) != summary[key]:
            raise ValueError(f"inconsistent {key} total at {seconds}s")
    for i, page in enumerate(pages, 1):
        if page["page"] != i or not 1 <= page["rows"] <= n + 1 or len(page["rows_sha256"]) != 64:
            raise ValueError(f"invalid page at {seconds}s")
        # The current reader verifies the entire authorized snapshot on
        # each page. An unrelated generation must not add any decodes.
        if layout != "control" and (page["reads"], page["expanded"]) != (n, summary["plain"]):
            raise ValueError(f"{layout} decoded outside the expected scope at {seconds}s page {i}")
    if layout == "control":
        # No preview decoder instrumentation on the original path.
        for row in [summary, *pages]:
            del row["reads"], row["expanded"]
    return dict(summary=summary, pages=pages)


def run(exe, order, layout, trigger):
    segments, compact, grow = LAYOUTS[layout]
    env = {k: v for k, v in os.environ.items() if not k.startswith("EDR_")}
    env.update(EDR_TEST_HISTORY_SEGMENTS=segments, EDR_TEST_HISTORY_COMPACT=compact,
               EDR_TEST_HISTORY_GROW=grow, EDR_TEST_HISTORY_REPLAY="0",
               EDR_TEST_HISTORY_ZSTD="0" if layout == "control" else "1", EDR_EVIDENCE_CONTEXT_WINDOW_S="60")
    with tempfile.TemporaryDirectory(prefix="history-scope-") as tmp:
        result = subprocess.run([exe, "--history-trial-scope", order, str(trigger)],
                                env=env, cwd=tmp, capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise RuntimeError(f"{order}/{layout} failed ({result.returncode}): {result.stderr[-450:]}")
        sizes = {p.name: p.stat().st_blocks * 512 for p in Path(tmp).glob("ingress.db*")}
        base = "ingress.db.ordinary-history"
        if (base + ("" if layout == "control" else ".trial") not in sizes or
                (base + ".trial.segments" in sizes) != (layout == "paged")):
            raise ValueError(f"missing or different history layout for {layout}")
    lines = {name: [fields(s) for s in result.stdout.splitlines() if s.startswith(name + " ")]
             for name in ("admission", "manifest", "window_gap", "scope", "scope_page")}
    admission, = lines["admission"]
    manifest, = lines["manifest"]
    gap, = lines["window_gap"]
    subjects = 1 if order == "solo" else 8
    if (admission["order"], admission["subjects"], admission["stored"], admission["target"],
            admission["post"], admission["protected"]) != (order, subjects, 112 * subjects, 112, 1, 2):
        raise ValueError(f"{order}/{layout} lost inputs or post-alert evidence")
    pre = coverage(order, manifest, gap)
    if (tuple(row["seconds"] for row in lines["scope"]) != SECONDS or
            any(page["seconds"] not in SECONDS for page in lines["scope_page"])):
        raise ValueError(f"{order}/{layout} unexpected signed window set")
    windows = [investigation(lines, layout, seconds) for seconds in SECONDS]
    if windows[0]["summary"]["plain"] != admission["target_bytes"]:
        raise ValueError(f"{order}/{layout} changed target bytes")
    return dict(layout=layout, admission=admission, manifest=manifest, window_gap=gap, coverage=pre,
                cache_bytes=sum(sizes.values()), history_bytes=sum(v for k, v in sizes.items() if k.startswith(base)),
                windows=windows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--rounds", type=int, default=1, choices=range(1, 11))
    args = parser.parse_args()
    exe = args.exe.resolve(strict=True)
    cases = [(order, layout) for order in ORDERS for layout in ("control", "direct", "paged")]
    for i in range(args.rounds):
        trigger = time.time_ns()
        answers = {}
        for order, layout in cases if i % 2 == 0 else reversed(cases):
            report = run(exe, order, layout, trigger)
            # Arrival order changes global host_seq. Compare identical orders
            # only, and keep the grants and their individual deadlines intact.
            pages = [[(p["rows_sha256"], p["body"]) for p in w["pages"]] for w in report["windows"]]
            facts = report["admission"], report["manifest"], report["window_gap"], pages
            if answers.setdefault(order, facts) != facts:
                raise ValueError(f"{order}/{layout} changed the evidence or response size")
            print(json.dumps(dict(round=i + 1, **report)), flush=True)


if __name__ == "__main__":
    main()
