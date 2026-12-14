"""Check signed investigations across retries, preview workloads and 4104 projections."""
import argparse
import json
import os
from pathlib import Path
from statistics import median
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
PROFILES = ("short", "typical", "mixed", "entropy")
# Distinct script bodies, ScriptBlockIds and projected fields. These are
# different from the number of execution identities, always 112 in this trial.
XML_PROFILES = {
    "xml-distinct": (1, 112, 112),
    "xml-stable": (1, 1, 1),
    "xml-varied": (112, 1, 112),
}
LEVELS = (0, 1, 3, 5)


def run(exe, layout, mode, *args, profile=None, level=0):
    segment, compact, grow = LAYOUTS[layout]
    env = {k: v for k, v in os.environ.items() if not k.startswith("EDR_")}
    env.update(EDR_TEST_HISTORY_SEGMENTS=segment, EDR_TEST_HISTORY_COMPACT=compact,
               EDR_TEST_HISTORY_GROW=grow, EDR_TEST_HISTORY_REPLAY=mode)
    if profile:
        env.update(EDR_TEST_HISTORY_PROFILE=profile, EDR_TEST_HISTORY_ZSTD=str(level),
                   EDR_TEST_HISTORY_ALLOCATION="1")
    with tempfile.TemporaryDirectory() as d:
        result = subprocess.run([exe, *args], cwd=d, env=env, timeout=30, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if result.returncode:
            if profile:
                raise RuntimeError(f"{layout}/{profile} zstd={level} rc={result.returncode}")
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
        if profile:
            for line in result.stdout.splitlines():
                if line.startswith("allocation "):
                    values.update({k: int(v) for k, v in (field.split("=") for field in line.split()[1:])})
            for stage in ("pre", "post"):
                if not 0 < values[stage + "_history"] < values[stage + "_cache"]:
                    raise ValueError("missing live allocation sample")
            stats, = (s for s in result.stdout.splitlines() if s.startswith("profile "))
            for field in stats.split()[1:]:
                k, v = field.split("=")
                values[k] = float(v) if k in ("p99_us", "read_cpu_ms") else int(v)
            if (values["rows"], values["stored"], values["unique"], values["source"],
                    values["post"], values["protected"]) != (112, 112, 112, 1, 1, 2):
                raise ValueError("profile did not preserve the investigation")
            if not 0 < values["encoded"] <= values["plain"] or (layout != "control" and values["reads"] < 112):
                raise ValueError("invalid profile byte or read accounting")
            if not level and (values["encoded"] != values["plain"] or values["packed"] or values["expanded"]):
                raise ValueError("non-compressing control used compression")
            if level and (profile == "typical" or profile in XML_PROFILES):
                if not (values["packed"] and values["expanded"] and values["encoded"] < values["plain"]):
                    raise ValueError(f"{profile} did not exercise the compressed reader")
            if profile in XML_PROFILES:
                line, = (s for s in result.stdout.splitlines() if s.startswith("projection "))
                counts = dict(field.split("=") for field in line.split()[1:])
                observed = tuple(int(counts[k]) for k in ("bodies", "blocks", "previews"))
                if int(counts["rows"]) != values["rows"] or observed != XML_PROFILES[profile]:
                    raise ValueError(f"{profile} changed body, block or preview identity: {observed}")
                bodies, blocks, previews = observed
                # Each fixture has either all-equal fields or all-distinct
                # fields. This is a payload bound, never allocated space saved.
                duplicate_bytes = 0
                if previews == 1:
                    width, remainder = divmod(values["encoded"], values["rows"])
                    if remainder:
                        raise ValueError("identical fields have inconsistent encoded lengths")
                    duplicate_bytes = values["encoded"] - width
                values.update(script_bodies=bodies, script_blocks=blocks, distinct_previews=previews,
                              duplicate_payload_bytes=duplicate_bytes)
            if layout == "control":
                del values["reads"], values["expanded"]  # no decoder instrumentation on this path
            values["index_bytes"] = sizes[base + suffix]
            values["segment_bytes"] = sizes.get(base + suffix + ".segments", 0)
        return dict(layout=layout, mode=mode, history_bytes=history, cache_bytes=sum(sizes.values()), **values)


def profiles_trial(exe, profiles, layouts, levels, rounds):
    cases = [(p, l, z) for p in profiles for l in layouts for z in levels if not z or l != "control"]
    samples = {case: [] for case in cases}
    for i in range(rounds):
        t = str(time.time_ns())
        answers = {}
        for profile, layout, level in cases if i % 2 == 0 else reversed(cases):
            row = run(exe, layout, "0", "--history-trial-ingress", "1", t, profile=profile, level=level)
            evidence = tuple(row[k] for k in ("plain", "pages", "body", "unique", "source"))
            if answers.setdefault(profile, evidence) != evidence:
                raise ValueError(f"{profile}/{layout} changed the signed result volume")
            samples[profile, layout, level].append({k: v for k, v in row.items() if k not in ("layout", "mode")})
    for profile in profiles:
        for layout in layouts:
            report = {}
            for level in ((0,) if layout == "control" else levels):
                rows = samples[profile, layout, level]
                mid = {k: median(row[k] for row in rows) for k in rows[0]}
                group = dict(median=mid, samples=rows)
                if level and 0 in levels:
                    controls = samples[profile, layout, 0]
                    group["median_paired_saved_bytes"] = {
                        k: median(base[k] - row[k] for base, row in zip(controls, rows))
                        for k in ("history_bytes", "cache_bytes")}
                report[level] = group
            print(json.dumps(dict(profile=profile, layout=layout, rounds=rounds, levels=report)), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--rounds", type=int, default=1, choices=range(1, 11))
    parser.add_argument("--layouts", nargs="+", choices=LAYOUTS)
    parser.add_argument("--profiles", nargs="*", metavar="PROFILE",
                        help="112 events without retries (default: short typical mixed entropy; "
                             "optional 4104 projections: xml-distinct xml-stable xml-varied)")
    parser.add_argument("--levels", nargs="+", type=int, choices=LEVELS, help="Zstd trial levels for --profiles")
    args = parser.parse_args()
    exe = args.exe.resolve(strict=True)
    if args.profiles is not None:
        profiles = args.profiles or PROFILES
        layouts = args.layouts or ("direct", "paged")
        levels = args.levels or LEVELS
        if any(p not in PROFILES and p not in XML_PROFILES for p in profiles):
            parser.error("unknown profile, choose from " + ", ".join((*PROFILES, *XML_PROFILES)))
        if any(l not in ("control", "direct", "paged") for l in layouts):
            parser.error("--profiles requires control, direct or paged layouts")
        if "control" in layouts and 0 not in levels:
            parser.error("control requires level 0")
        if any(len(set(items)) != len(items) for items in (profiles, layouts, levels)):
            parser.error("duplicate profile, layout or level")
        profiles_trial(exe, profiles, layouts, levels, args.rounds)
        return
    if args.levels:
        parser.error("--levels requires --profiles")
    layouts = args.layouts or ["control", "direct", "paged"]
    for mode in ("1", "sparse"):
        run(exe, "control", mode, "--history-trial-replay")
    cases = [(l, copies, m) for l in layouts for copies in ("1", "2") for m in ("0", "1", "sparse")]
    for i in range(args.rounds):
        t = str(time.time_ns())
        for layout, copies, mode in cases if i % 2 == 0 else reversed(cases):
            row = run(exe, layout, mode, "--history-trial-ingress", copies, t)
            print(json.dumps(dict(round=i + 1, **row)), flush=True)


if __name__ == "__main__":
    main()
