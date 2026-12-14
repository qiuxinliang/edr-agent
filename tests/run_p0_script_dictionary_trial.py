"""Compare Zstd level 1 with and without one trained dictionary after deduplication.

Only deterministic, non-executable comments are accepted. No endpoint data,
installed Agent, existing database or dictionary files are used.
"""
import hashlib
import json
import statistics
from pathlib import Path
import tempfile

from run_ordinary_history_codec_trial import load_zstd, measure_zstd, train


def sample(day, index, noisy=False):
    # IDs disjoint across training and test. Avoid teaching the compressor
    # the 4104 metadata suffix because it stays with each execution.
    ident = f"{day}-{index:06d}"
    if noisy:
        state = 12345 + index
        body = bytearray(b"#")
        for _ in range(2046):
            state = (state * 1664525 + 1013904223) & 0xffffffff
            body.append(33 + (state >> 24) % 94)
        return bytes(body)
    fields = ("maintenance inventory", "application update", "resource usage", "cache validation",
              "scheduled reporting", "export status", "endpoint inventory", "service health")
    rows = [f"# synthetic {ident}"]
    for pos in range(12):
        label = fields[(pos + index) % len(fields)]
        digest = hashlib.sha256(f"{ident}-{pos}".encode()).hexdigest()[:12]
        rows.append(f"# {label} sample={digest} group={(index + pos) % 13} sequence={pos}")
    return "\n".join(rows).encode()


def trial():
    z = load_zstd()
    training = [sample("train", i) for i in range(1024)]
    dictionary = train(z, training)
    wrong = train(z, [sample("other", i) for i in range(512)])
    result = dict(version=z.ZSTD_versionString().decode(), training_count=len(training),
                  dictionary_bytes=len(dictionary), profiles={})
    with tempfile.TemporaryDirectory(prefix="script-dictionary-") as directory:
        for name, unique in (("repeat", 8), ("distinct", 512), ("out_of_domain", 512)):
            inputs = [sample("holdout", i, name == "out_of_domain") for i in range(unique)]
            events = [inputs[i % unique] for i in range(512)]
            frames = list(dict.fromkeys(events))
            if set(frames).intersection(training) or len(frames) != unique:
                raise ValueError("Corpus overlap or unintended duplicates")
            index = {frame: i for i, frame in enumerate(frames)}
            report = dict(events=len(events), objects=len(frames), raw_bytes=sum(map(len, frames)),
                          corpus_sha256=hashlib.sha256(b"".join(frames)).hexdigest())
            for mode, data in (("plain", b""), ("trained", dictionary)):
                samples = []
                for run in range(5):
                    path = Path(directory) / f"{name}-{mode}-{run}.bin"
                    decoded, cost = measure_zstd(z, frames, 1, data, wrong, path)
                    if [decoded[index[event]] for event in events] != events:
                        raise ValueError("Ordered recall changed a synthetic observation")
                    samples.append(cost)
                if len({c["total_one_copy_bytes"] for c in samples}) != 1:
                    raise ValueError("Unstable compression size")
                for key in ("encode_cpu_ms", "decode_cpu_ms"):
                    cost[key] = statistics.median(c[key] for c in samples)
                report[mode] = cost
            report["net_saved_bytes"] = (report["plain"]["total_one_copy_bytes"] -
                                         report["trained"]["total_one_copy_bytes"])
            result["profiles"][name] = report
    return result


if __name__ == "__main__":
    print(json.dumps(trial(), indent=2))
