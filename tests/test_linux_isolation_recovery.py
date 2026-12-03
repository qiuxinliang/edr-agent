"""Isolated firewall adapter failure tests; never touches a kernel firewall."""
import os
import pathlib
import subprocess
import tempfile

script = pathlib.Path(__file__).resolve().parents[1] / 'scripts/linux_isolate_host.sh'
with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp).resolve()
    bins = root / 'bin'
    bins.mkdir()
    def executable(name, body):
        target = bins / name
        target.write_text('#!/bin/bash\n' + body)
        target.chmod(0o700)
    executable('id', 'echo 0\n')
    executable('flock','exit 0\n')
    executable('stat', 'if [ \"$3\" = \"${BAD_FILE:-}\" ] && [ \"$2\" = \"${BAD_FIELD:-}\" ]; then echo \"$BAD_VALUE\"; exit; fi; if [ "$2" = %u ]; then echo 0; elif [ "$2" = %h ]; then echo 1; else echo 700; fi\n')
    executable('sha256sum', 'shasum -a 256 "$@"\n')
    executable('nft', '''case "$*" in
"list tables") [ ! -e "$TEST_TABLE" ] || echo 'table inet edr_isolate';;
"-s list table inet edr_isolate") cat "$TEST_TABLE";;
"delete table inet edr_isolate") [ "${FAIL_DELETE:-0}" != 1 ] || exit 1; rm "$TEST_TABLE";;
"-f "*) cp "$2" "$TEST_TABLE";;
*) exit 1;; esac
''')
    env = dict(os.environ, PATH=str(bins)+':'+os.environ['PATH'], EDR_ISOLATE_STATE_PATH=str(root/'state'), TEST_TABLE=str(root/'table'), EDR_ISOLATE_ALLOW_REMOTE_ADDRS='198.18.0.2')
    def run(action, ok=True, **extra):
        result = subprocess.run(['bash', str(script), action], env=dict(env, **extra), capture_output=True, text=True)
        assert (result.returncode == 0) == ok, (action, result.stdout, result.stderr)
        return result
    run('unknown', False, EDR_ISOLATE_DRY_RUN='1')
    for invalid in [',', ',,,', ' ', '198.18.0.2,', ',198.18.0.2']:
        run('enable', False, EDR_ISOLATE_ALLOW_REMOTE_ADDRS=invalid)
        assert not (root/'state').exists() and not (root/'table').exists()
    run('enable', EDR_ISOLATE_DRY_RUN='1')
    assert not (root/'state').exists() and not (root/'table').exists()
    run('status', False, EDR_ISOLATE_DRY_RUN='1')
    run('enable')
    baseline = (root/'state').read_bytes()
    for target in [root/'state', root/'state.lock']:
        saved = target.read_bytes()
        for field,value in [('%u','1000'),('%h','2'),('%a','666')]:
            denied=run('status',False,BAD_FILE=str(target),BAD_FIELD=field,BAD_VALUE=value)
            assert 'unsafe' in denied.stderr or 'writable' in denied.stderr
            assert target.read_bytes()==saved

    table = (root/'table').read_bytes()
    run('remove', False, FAIL_DELETE='1')
    assert (root/'state').read_bytes() == baseline and (root/'table').read_bytes() == table
    (root/'table').write_text(table.decode()+'# administrator changed rules\n')
    run('remove', False)
    assert (root/'state').read_bytes() == baseline
    (root/'table').write_bytes(table)
    run('remove')
    assert 'phase=restored' in (root/'state').read_text() and not (root/'table').exists()
    (root/'state').write_text('engine=iptables\nINPUT_POLICY=DROP\n')
    legacy=(root/'state').read_bytes()
    run('remove', False)
    assert (root/'state').read_bytes()==legacy
    (bins/'nft').rename(bins/'nft-disabled')
    run('remove', False)
    assert (root/'state').read_bytes()==legacy
    (bins/'nft-disabled').rename(bins/'nft')
    (root/'state').unlink()
    (root/'table').write_text('administrator-owned table')
    run('enable', False)
    assert (root/'table').read_text()=='administrator-owned table'
    (root/'table').unlink()
    (root/'state').symlink_to(root/'private')
    run('enable', False)
    assert not (root/'private').exists()
print('PASS: adapter deletion failure, rule mutation, legacy baseline and symlink preserve recovery state')
