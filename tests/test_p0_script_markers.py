"""Check which lab rule inputs survive alert delivery and signed local recall.

Use inert normalized 4104 records. The receiving process signs a lab query
against the actual P0 candidate. It does not assert a platform grant.
"""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time


MARKER = "EDR4104" + "0123456789abcdef" * 2


def script_snippet(text, block):
    return (text + f" source=eventlog_ps_4104 scriptblock_id=00000000-0000-4000-8000-{block:012d}"
            f" original_length={len(text.encode())}")


def observation(stamp, index, offset, split=""):
    text = ("# before", "# " + "x" * 3070, "# after")[index]
    if index == 1 and offset is not None:
        text = text[:offset] + MARKER + text[offset + len(MARKER):]
        if split:
            # The 2000-byte platform cut is just a position in the input.
            # Keep the marker and the original script length at fixed byte offsets.
            raw, char = bytearray(text.encode()), split.encode()
            raw[1999:1999 + len(char)] = char
            raw[2049 - len(char):2049] = char
            text = raw.decode()
            assert len(raw) == 3072 and raw.index(MARKER.encode()) == offset
    return dict(event_id=f"e-2a-{stamp:x}-01", event_time_ns=str(stamp), pid=42, ppid=0, priority=1,
                process_start_key="10234", process_creation_filetime_100ns="133000000000000111",
                process_generation_source="process_tree_cache_verified", process_name="",
                source_completeness="", source_truncated_fields="", script_snippet=script_snippet(text, index + 1))


def check(writer, reader, start, offset, auxiliary="", split="", shared_prefix_case=None, pair_rules=()):
    records = [observation(start + i * 10**9, i, offset, split) for i in range(3)]
    if shared_prefix_case is not None:
        records[1]["script_snippet"] = shared_prefix_case
    if auxiliary:
        records[1]["powershell_script_block"] = auxiliary
    expected = [r["script_snippet"].encode()[:2048] for r in records]
    if split:
        # The second character ends one byte past the stored preview.
        expected[1] = expected[1][:2049 - len(split.encode())]
    ids = [r["event_id"] for r in records]
    hashes = [hashlib.sha256(s).hexdigest() for s in expected]
    env = {k: v for k, v in os.environ.items() if not k.startswith("EDR_")}
    with tempfile.TemporaryDirectory(prefix="p0-script-") as directory:
        work = Path(directory)
        env.update(EDR_P0_PURPOSE_ARCHIVE_BASE=str(work / "rules"), EDR_EVIDENCE_FIELD_ENCRYPT="1")
        mode = "lab-pair" if pair_rules else "lab"
        run = subprocess.run([writer, "--p0-4104-sequence", mode], cwd=work, env=env, timeout=20,
                             input=json.dumps(records, ensure_ascii=False).encode(), capture_output=True)
        assert not run.returncode, f"offset={offset} writer exit={run.returncode}"
        steps = json.loads(run.stdout)
        assert len(steps) == len(records)
        history = work / "ps4104-cache.db.ordinary-history"
        # The writer has exited. Do not create WAL side files before the
        # independent cold read, or inspect an uncheckpointed main file.
        wal = Path(str(history) + "-wal")
        assert not wal.exists() or not wal.stat().st_size, "cannot inspect a main file with a live WAL"
        with closing(sqlite3.connect(history.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            encrypted_ids = db.execute(
                "SELECT source_event_id FROM ordinary_events WHERE substr(cmdline,1,7)='enc:v1:' ORDER BY host_seq"
            ).fetchall()
            assert encrypted_ids == [(event_id,) for event_id in ids]
            assert db.execute("SELECT count(*) FROM ordinary_events").fetchone() == (len(ids),)
        for i, step in enumerate(steps):
            hit = int(i == 1 and offset is not None)
            source = records[i]["script_snippet"].encode()
            assert step["event_id"] == ids[i] and step["snippet_sha256"] == hashlib.sha256(source).hexdigest()
            counts = ("emitted", "queued", "delivered")
            for key in counts if pair_rules else ("matched", *counts):
                assert step[key] == hit * (len(pair_rules) or 1), f"offset={offset} step={i} {key}={step[key]}"
            assert step["pending_after"] == 0
            if pair_rules:
                frames = step.get("batches", [])
                assert sorted(f["wire_rule_id"] for f in frames) == (list(pair_rules) if hit else [])
                assert len({f["batch_id"] for f in frames}) == len(frames)
                assert step["candidates"] == int(i >= 1)
            elif hit:
                assert step["wire_rule_id"] == step["rule_id"] == "R-LAB-4104"
                frames = [step]
            else:
                frames = []
            for frame in frames:
                assert frame["wire_event_id"] == frame["wire_outer_event_id"] == ids[i]
                assert frame["wire_script_exact"] == frame["wire_marker"] == frame["wire_block"] == 1
                assert frame["wire_script_bytes"] == len(source)
                # Inspect the subject separately from the protobuf script field.
                size = frame["wire_aux_bytes"]
                assert frame["wire_aux_prefix"] and 0 <= size <= len(auxiliary)
                assert frame["wire_subject_marker"] == frame["wire_aux_marker"] == int(MARKER in auxiliary[:size])
            for prefix in ("", "reopened_"):
                page = step[prefix + "v2_single"]
                assert page["rc"] == 0 and page["output_truncated"] is False
                assert page["ids"] == [ids[i]] and page["sha256"] == [hashes[i]]
                assert page["bytes"] == [len(expected[i])]

        last = steps[-1]
        assert last["candidates"] == int(offset is not None)
        assert last["ordinary_rc"] == last["reopened_rc"] == 0
        assert last["history_ids"] == last["reopened_history_ids"] == ids
        assert last["history_sha256"] == last["reopened_history_sha256"] == hashes
        rows = []
        if offset is not None:
            run = subprocess.run([reader, "--history-v2-native-script", "encrypted"], cwd=work,
                                 env=env, timeout=25, capture_output=True)
            if run.returncode:
                statuses = [line[:100] for line in run.stderr.decode(errors="replace").splitlines()
                            if line.startswith("history status=")]
                raise AssertionError(f"offset={offset} signed reader exit={run.returncode} {statuses}")
            envelope = json.loads((work / "history-page-1.json").read_bytes())
            receipt = json.loads(envelope["detail"])
            scope = receipt["scope"]
            assert scope == json.loads(envelope["payload"]) and scope["source_event_id"] == ids[1]
            assert scope["source_time_ns"] == records[1]["event_time_ns"]
            for field in ("pid", "process_start_key", "process_creation_filetime_100ns"):
                assert scope[field] == records[1][field]
            assert receipt["integrity_errors"] == 0 and receipt["output_truncated"] is False
            rows = receipt["rows"]
            assert [r["source_event_id"] for r in rows] == ids
            assert [r["first_ns"] for r in rows] == [r["event_time_ns"] for r in records]
            assert [r["cmdline"] for r in rows] == [s.decode() for s in expected]
            assert all(r["type"] == 40 for r in rows)
            # In the shared-prefix pair both previews contain this literal,
            # but only the shorter one includes its own trailing metadata.
            assert ["scriptblock_id=" in r["cmdline"] for r in rows] == [True, shared_prefix_case is not None, True]
            assert (MARKER in rows[1]["cmdline"]) == (offset + len(MARKER) <= 2048)
            frames = steps[1]["batches"] if pair_rules else [steps[1]]
            bat1_bytes = sum(frame["wire_frame_bytes"] for frame in frames)
            print(f"offset={offset} wire={frames[0]['wire_script_bytes']} bat1_total={bat1_bytes} "
                  f"delivered={steps[1]['delivered']} preview={len(rows[1]['cmdline'].encode())} "
                  f"marker={int(MARKER in rows[1]['cmdline'])} detail={len(envelope['detail'].encode())}")
        return steps[1], last["reopened_history_sha256"][1], rows


def signed_page(work, tasks, number):
    page = work / f"history-page-{number}.json"
    envelope = json.loads(page.read_bytes())
    page.unlink()
    tasks.add(envelope["task_id"])
    receipt = json.loads(envelope["detail"])
    assert receipt["scope"] == json.loads(envelope["payload"])
    assert len(envelope["detail"].encode()) <= receipt["scope"]["max_bytes"] == 8192
    assert receipt["absence_is_evidence"] is False and not receipt["integrity_errors"]
    return envelope, receipt


def check_post_context(work, trigger, post, until):
    # Inspect only the closed owner's DB. The signed command must remain
    # the first reader of the original ordinary history.
    with closing(sqlite3.connect((work / "ps4104-cache.db").as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        owner, = db.execute(
            "SELECT c.candidate_id,c.tenant_id,c.endpoint_id,c.pid,c.process_start_key,c.process_creation_filetime_100ns,"
            "c.process_generation_source,c.event_time_ns,c.context_post_until_ns,a.manifest_json "
            "FROM p0_candidates c JOIN artifacts a "
            "USING(candidate_id,tenant_id,endpoint_id) WHERE a.artifact_type='p0_context_bundle'")
        bundle = json.loads(owner["manifest_json"])
        assert bundle["schema"] == "p0_context_bundle.v1" and bundle["candidate_id"] == owner["candidate_id"]
        assert bundle["source_event_id"] == trigger["event_id"]
        assert bundle["event_time_ns"] == owner["event_time_ns"] == int(trigger["event_time_ns"])
        assert bundle["post_until_ns"] == owner["context_post_until_ns"] == until
        generation = ("pid", "process_start_key", "process_creation_filetime_100ns", "process_generation_source")
        for field in generation:
            assert bundle[field] == owner[field] == trigger[field]
        facts = []
        for link in db.execute(
                "SELECT r.candidate_id,f.tenant_id,f.endpoint_id,f.manifest_template_json "
                "FROM context_reference_projection r JOIN context_facts f USING(fact_id)"):
            fact = json.loads(link["manifest_template_json"])
            if fact["schema"] == "p0_post_context_event.v1":
                for field in ("candidate_id", "tenant_id", "endpoint_id"):
                    assert link[field] == owner[field]
                for field in generation:
                    assert fact[field] == post[field]
                facts.append((fact["source_event_id"], fact["event_time_ns"], fact["type"]))
        stamp = int(post["event_time_ns"])
        assert facts == ([(post["event_id"], stamp, 40)] if stamp <= until else [])
        return owner["tenant_id"], owner["endpoint_id"]


def check_cold_pair(writer, reader, start, snippet, baseline, mode, *, jobs=(), label_at=2048, paged=False):
    records = [observation(start + i * 10**9, i, 64) for i in range(3)]
    records[1]["script_snippet"] = snippet
    for i, job in zip((0, 2), jobs):
        # Move the same label without changing the record or metadata length.
        text = ("# synthetic maintenance ".ljust(label_at, "x") + " job=" + job).ljust(2058, "x")
        if paged:
            assert text[512:1024] == "x" * 512
            text = text[:512] + "\t" * 512 + text[1024:]
        records[i]["script_snippet"] = script_snippet(text, i + 1)
    return cold_sequence(writer, reader, records, mode, baseline=baseline, jobs=jobs, paged=paged)


def cold_sequence(writer, reader, records, mode, *, baseline=None, jobs=(), paged=False, until=None,
                  protected=False, failure=None, cas=False, legacy_pool=False):
    hit = len(records) - 2
    trigger = records[hit]
    ids = [r["event_id"] for r in records]
    env = {k: v for k, v in os.environ.items() if not k.startswith("EDR_")}
    with tempfile.TemporaryDirectory(prefix="p0-cold-") as directory:
        work = Path(directory)
        env.update(EDR_P0_PURPOSE_ARCHIVE_BASE=str(work / "rules"), EDR_EVIDENCE_FIELD_ENCRYPT="1")
        if cas:
            assert protected and until is not None
            env["EDR_P0_SCRIPT_CAS"] = "1"
            if legacy_pool:
                env["EDR_TEST_P0_FIXTURE_LEGACY_POOL"] = "1"
        if until is not None:
            env["EDR_EVIDENCE_CONTEXT_WINDOW_S"] = "60"
        run = subprocess.run([writer, "--p0-4104-sequence", mode], cwd=work, env=env, timeout=20,
                             input=json.dumps(records).encode(), capture_output=True)
        assert run.returncode == (73 if mode.endswith("-exit") else 0), f"{mode} writer exit={run.returncode}"
        if cas:
            # A newer reader must understand already-committed pooled rows
            # after the write policy has been disabled.
            del env["EDR_P0_SCRIPT_CAS"]
            env.pop("EDR_TEST_P0_FIXTURE_LEGACY_POOL", None)
            with closing(sqlite3.connect((work / "ps4104-cache.db").as_uri() + "?mode=ro", uri=True)) as db:
                assert db.execute("SELECT count(*) FROM p0_script_cas").fetchone()[0] > 0
        steps = json.loads(run.stdout)
        assert [s["event_id"] for s in steps] == ids
        hashes = [s["snippet_sha256"] for s in steps]
        assert hashes == [hashlib.sha256(r["script_snippet"].encode()).hexdigest() for r in records]
        for key in ("emitted", "queued", "delivered"):
            assert [s[key] for s in steps] == [0] * hit + [2, 0]
        assert [s["candidates"] for s in steps] == [0] * hit + [1, 1]
        frames = steps[hit]["batches"]
        assert sorted(f["wire_rule_id"] for f in frames) == ["R-LAB-4104", "R-LAB-4104-B"]
        for frame in frames:
            assert frame["wire_script_exact"] and frame["wire_event_id"] == frame["wire_outer_event_id"] == ids[hit]
            assert frame["wire_event_time_ns"] == frame["wire_outer_event_time_ns"] == trigger["event_time_ns"]
        batches = {f["wire_rule_id"]: f["batch_id"] for f in frames}
        assert len(set(batches.values())) == 2

        # Recover the stopped writer's DB and WAL together on a copy. Leave
        # the original untouched until the first signed reader opens it.
        history = work / "ps4104-cache.db.ordinary-history"
        copy = work / "snapshot.db"
        shutil.copyfile(history, copy)
        wal = Path(str(history) + "-wal")
        if wal.exists():
            shutil.copyfile(wal, str(copy) + "-wal")
        with closing(sqlite3.connect(copy)) as db:
            assert db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
            stored = db.execute("SELECT source_event_id,host_seq,substr(cmdline,1,7) FROM ordinary_events "
                                "ORDER BY first_ns,host_seq").fetchall()
        positions = [ids.index(event) for event, _, _ in stored]
        assert positions == sorted(set(positions)) and all(tag == "enc:v1:" for _, _, tag in stored)
        if until is not None:
            # An out-of-window observation must still exist in encrypted
            # history, even though neither grant may return it.
            assert positions == [0, 1]
            owner = check_post_context(work, trigger, records[1], until)
            visible = [(r, str(st[1])) for r, st in zip(records, stored) if int(r["event_time_ns"]) <= until]
        elif mode == "lab-start":
            assert positions == [0, 1, 2]
        elif mode == "lab-trigger":
            assert positions[-2:] == [1, 2]
        elif mode == "lab-start-exit":
            assert 0 in positions  # The direct alert published the earlier batch.
        # A future writer may commit earlier. Check every durable fact,
        # without requiring an interrupted run to lose a particular row.
        if until is None:
            expected = [dict(baseline[i], host_seq=str(row[1])) for i, row in zip(positions, stored)]
        if failure:
            # The native harness checks the exact signed failure code and
            # absence of rows. No fallback to the encrypted previews.
            assert protected and failure in ("budget", "incomplete")
            run = subprocess.run([reader, "--history-v2-native-script", "p0-" + failure], cwd=work, env=env,
                                 timeout=25, capture_output=True)
            assert not run.returncode and not list(work.glob("history-page-*.json")), failure
            print(f"p0_script_v1 rejected={failure}")
            return
        tasks = set()
        prefix = ("p0-" if protected else "") + ("paged-" if paged else "")
        for label in ("lab-4104-A", "lab-4104-B"):
            run = subprocess.run([reader, "--history-v2-native-script", prefix + label], cwd=work, env=env,
                                 timeout=25, capture_output=True)
            assert not run.returncode, f"{mode} {label} reader exit={run.returncode}"
            envelope, receipt = signed_page(work, tasks, 1)
            scope = receipt["scope"]
            assert scope["alert_id"] == label
            assert scope["source_event_id"] == ids[hit] and scope["source_time_ns"] == trigger["event_time_ns"]
            for field in ("pid", "process_start_key", "process_creation_filetime_100ns"):
                assert scope[field] == trigger[field]
            rows = receipt["rows"]
            if paged:
                assert receipt["output_truncated"] is True and len(rows) == (1 if protected else 2)
                # Reconstruct the exact signed continuation from the first
                # receipt bytes. The rest of the grant must remain unchanged.
                cursor = dict(scope["history_page"], consumed=len(rows), after_first_ns=rows[-1]["first_ns"],
                              after_host_seq=rows[-1]["host_seq"], snapshot_sha256=receipt["snapshot_sha256"],
                              previous_task_id=envelope["task_id"],
                              previous_result_sha256=hashlib.sha256(envelope["detail"].encode()).hexdigest())
                child, receipt = signed_page(work, tasks, 2)
                seed = b"ordinary_history_v2\0" + envelope["task_id"].encode()
                assert child["task_id"] == "lcq-" + hashlib.sha256(seed).hexdigest()[:48]
                assert receipt["scope"] == dict(scope, history_page=cursor)
                assert receipt["snapshot_sha256"] == cursor["snapshot_sha256"]
                rows = rows + receipt["rows"]
                sizes = [len(item["detail"].encode()) for item in (envelope, child)]
                print(f"paged={label} detail_bytes={sizes} merged={len(rows)}")
            assert not receipt["output_truncated"]
            if until is not None:
                assert (scope["tenant_id"], scope["endpoint_id"]) == owner
                if protected:
                    assert scope["history_page"]["selection"] == "p0_script_v1"
                    assert scope["from_ns"] == trigger["event_time_ns"]
                    assert int(scope["until_ns"]) == int(scope["source_time_ns"]) + 120 * 10**9
                else:
                    assert scope["until_ns"] == str(until)
                assert len(rows) == len(visible)
                for index, (row, (source, seq)) in enumerate(zip(rows, visible), 1):
                    assert row["host_seq"] == (str(index) if protected else seq)
                    assert row["source_event_id"] == source["event_id"]
                    assert row["first_ns"] == row["last_ns"] == source["event_time_ns"]
                    assert row["type"] == 40 and row["count"] == 1 and row["cmdline"] == source["script_snippet"]
                    if protected:
                        assert row["net_dport"] == 0 and len(row) == 16
                        for field in ("path", "old_path", "net_dst", "dns_query", "reg_key", "reg_op", "task_path", "logon_id"):
                            assert row[field] == ""
                if label == "lab-4104-A":
                    # The second signed grant must also agree on every
                    # remaining field, including the exact row order.
                    expected = rows
                    continue
            elif jobs and label == "lab-4104-A":
                # Accept a longer faithful preview. Both grants must return
                # the same rows, including any newly visible suffix.
                for i in (0, 2):
                    length = len(rows[i]["cmdline"].encode())
                    assert length >= 2048
                    expected[i]["cmdline"] = records[i]["script_snippet"].encode()[:length].decode()
            assert rows == expected
        assert len(tasks) == (4 if paged else 2)
        preview = next((len(r["cmdline"].encode()) for r in rows if r["source_event_id"] == ids[hit]), 0)
        print(f"{mode} committed={positions} signed={len(tasks)} rows={len(rows)} preview={preview} protected={protected}")
        return batches, hashes, rows


def main(writer, reader):
    if not __debug__:
        raise RuntimeError("Test assertions must be enabled")
    # One process, new cache and fresh test key per capture configuration.
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("EDR_")}
    for flags in ("00", "01", "10", "11"):
        with tempfile.TemporaryDirectory(prefix="p0-switches-") as work:
            subprocess.run([writer, "--p0-script-switches", flags], cwd=work, env=env, check=True, timeout=15)
    start = time.time_ns() - 4 * 10**9
    # The 39-byte marker at 2003 fits the local preview but starts beyond
    # the platform source projection. The late and absent cases look alike.
    offsets = (64, 1500, 2003, 2700, None)
    cases = [check(writer, reader, start, offset) for offset in offsets]
    assert len({step["snippet_sha256"] for step, _, _ in cases}) == len(cases)
    assert len({preview for _, preview, _ in cases}) == len(cases) - 1
    assert cases[-2][1] == cases[-1][1]

    # Each comment crosses both byte boundaries. Only the local preview is
    # asserted here. BAT1 still carries the entire original UTF-8 text.
    for split, offset, size, kept in (("测", 2003, 2046, True), ("🧪", 2049, 2045, False)):
        step, _, rows = check(writer, reader, start, offset, split=split)
        assert step["wire_script_bytes"] == cases[0][0]["wire_script_bytes"]
        preview = rows[1]["cmdline"]
        assert len(preview.encode()) == size and preview.count(split) == 1
        assert (MARKER in preview) == kept

    # A long comment contains a complete shorter observation, including
    # metadata-looking text. Do not infer completeness from those tokens.
    short = script_snippet(("# " + "x" * 62 + MARKER).ljust(1902, "x"), 2)
    long = script_snippet(short + "汉" + "x" * 600, 6)
    first, short_hash, short_rows = check(writer, reader, start, 64, shared_prefix_case=short)
    second, long_hash, long_rows = check(writer, reader, start + 1, 64, shared_prefix_case=long)
    assert first["wire_script_bytes"] == 1999 and second["wire_script_bytes"] == 2699
    assert first["wire_event_id"] != second["wire_event_id"] and short_hash != long_hash
    assert short_rows[1]["cmdline"] == short
    assert long_rows[1]["cmdline"] == short + "汉" + "x" * 46

    # Replay the same three events in a fresh cache with a second matching
    # rule. Both reports must preserve the source and share one local fact.
    paired, paired_hash, paired_rows = check(writer, reader, start + 1, 64, shared_prefix_case=long,
                                             pair_rules=("R-LAB-4104", "R-LAB-4104-B"))
    assert paired["event_id"] == second["wire_event_id"]
    assert paired["snippet_sha256"] == second["snippet_sha256"] and paired_hash == long_hash
    assert paired_rows == long_rows
    for mode in ("lab-start", "lab-trigger", "lab-start-exit", "lab-trigger-exit"):
        check_cold_pair(writer, reader, start + 1, long, paired_rows, mode)

    # Same trigger and same follow-up script in two fresh caches. The
    # configured post window is inclusive at 60 s. Change only the event
    # timestamp and its derived event ID by one nanosecond.
    t0 = start - 60 * 10**9
    until = t0 + 60 * 10**9
    trigger = dict(observation(t0, 1, 64), script_snippet=short)
    for delta in (0, 1):
        post = observation(until + delta, 2, 64)
        cold_sequence(writer, reader, [trigger, post], "lab-trigger", until=until)

    # Enable retention before the first native emission. A 120 s signed
    # grant cannot expand the actual 60 s owner. Both bodies exceed 2048 B.
    trigger = dict(trigger, script_snippet=long)
    for delta in (0, 1):
        post = observation(until + delta, 2, 64)
        post["script_snippet"] = script_snippet("# maintenance".ljust(2048, "x") + " job=bravo", 3)
        cold_sequence(writer, reader, [trigger, post], "lab-start", protected=True, until=until)

    # Each maximum-size body fits a single page. JSON escaping can make
    # even one complete row exceed the same signed budget.
    body = "# " + "x" * 62 + MARKER
    trigger["script_snippet"] = script_snippet(body.ljust(3998, "x"), 2)
    post = observation(until, 2, 64)
    post["script_snippet"] = script_snippet("# maintenance".ljust(3998, "y"), 3)
    assert len(trigger["script_snippet"]) == len(post["script_snippet"]) == 4095
    cold_sequence(writer, reader, [trigger, post], "lab-start", protected=True, until=until, paged=True)
    partial = dict(post, source_truncated_fields="script_snippet")
    cold_sequence(writer, reader, [trigger, partial], "lab-start", protected=True, until=until, failure="incomplete")
    trigger["script_snippet"] = script_snippet(body.ljust(3998, "\t"), 2)
    cold_sequence(writer, reader, [trigger, post], "lab-start", protected=True, until=until, failure="budget")

    # Swap only the two non-trigger job labels. Observe whether either
    # the delivered batch IDs or the signed investigation can tell them apart.
    args = writer, reader, start + 1, long, paired_rows, "lab-start"
    first_batches, first_hashes, first_rows = check_cold_pair(*args, jobs=("alpha", "bravo"))
    next_batches, next_hashes, next_rows = check_cold_pair(*args, jobs=("bravo", "alpha"))
    assert [i for i in range(3) if first_hashes[i] != next_hashes[i]] == [0, 2]
    same = sum(first_batches[rule] == next_batches[rule] for rule in first_batches)
    changed = [i for i in range(3) if first_rows[i] != next_rows[i]]
    print(f"swapped_jobs=2 identical_batches={same}/2 signed_row_changes={changed} "
          f"preview_bytes={[len(r['cmdline'].encode()) for r in first_rows]}")
    # Positive control. A consumer must be able to distinguish the two jobs
    # in execution order when their names are within the retained text.
    for jobs in (("alpha", "bravo"), ("bravo", "alpha")):
        batches, hashes, rows = check_cold_pair(*args, jobs=jobs, label_at=64)
        assert hashes[1] == first_hashes[1] and rows[1] == first_rows[1]
        # The same number of script bytes needs two pages after JSON escaping.
        reports, escaped, merged = check_cold_pair(*args, jobs=jobs, label_at=64, paged=True)
        assert reports == batches and merged[1] == rows[1]
        assert [i for i in range(3) if escaped[i] != hashes[i]] == [0, 2]
        for i, job in zip((0, 2), jobs):
            text = rows[i]["cmdline"]
            assert text[64:74] == " job=" + job
            assert merged[i] == dict(rows[i], cmdline=text[:512] + "\t" * 512 + text[1024:])

    # Change one byte and use the same two-rule bundle for a new event.
    control, _, control_rows = check(writer, reader, start + 3, 64, shared_prefix_case="# y" + long[3:],
                                     pair_rules=("R-LAB-4104",))
    assert paired["event_id"] != control["event_id"]
    assert control_rows[1]["cmdline"] == "# y" + paired_rows[1]["cmdline"][3:]

    # Only the fixture knows this interval. Compare the actual projection,
    # without prescribing a production preview length or a clipping policy.
    late = offsets[-2]
    baseline, preview, signed = cases[-2]
    body = observation(start + 10**9, 1, late)["script_snippet"].split(" source=", 1)[0]
    nearby = body[late - 60:late + 100]
    for block in (body, nearby):
        step, reopened, rows = check(writer, reader, start, late, block)
        assert step["snippet_sha256"] == baseline["snippet_sha256"]
        assert reopened == preview and rows == signed
        delta = step["wire_frame_bytes"] - baseline["wire_frame_bytes"]
        assert step["wire_aux_bytes"] > 0 and delta > 0
        if block == nearby:
            assert step["wire_aux_bytes"] == len(nearby) and step["wire_aux_marker"]
        print(f"input={len(block)} subject_block={step['wire_aux_bytes']} "
              f"subject_marker={step['wire_subject_marker']} bat1_delta={delta}")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
