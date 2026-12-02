"""Disposable --network none NET_ADMIN container only; copy candidate to /isolation.sh."""
import os
import pathlib
import shutil
import subprocess

assert os.environ.get('EDR_ISOLATION_NETNS_TEST') == '1' and pathlib.Path('/.dockerenv').exists()
real_nft = shutil.which('nft')
tools = pathlib.Path('/nft-recovery-tools')
tools.mkdir(mode=0o700, exist_ok=True)
wrapper = tools/'nft'
wrapper.write_text('#!/bin/bash\nif [[ "$*" = "-s list table inet edr_isolate" && -e /kill-on-list ]]; then\n rm /kill-on-list\n kill -KILL "$PPID"\n sleep 0.1\nfi\nexec '+real_nft+' "$@"\n')
wrapper.chmod(0o700)
env = dict(os.environ, PATH=str(tools)+':'+os.environ['PATH'], EDR_ISOLATE_ALLOW_REMOTE_ADDRS='198.18.0.2')
state = pathlib.Path('/var/lib/fdsecurity/isolation/state')
def run(action, ok=True):
    result = subprocess.run(['bash','/isolation.sh',action], env=env, capture_output=True, text=True)
    assert (result.returncode == 0) == ok, (action,result.stdout,result.stderr)
    return result

def killed_apply():
    pathlib.Path('/kill-on-list').touch()
    result=run('enable',False)
    assert result.returncode == -9
    assert 'rules_sha256=' not in state.read_text()
    subprocess.run([real_nft,'list','table','inet','edr_isolate'],check=True,capture_output=True)

killed_apply()
run('remove')
assert 'phase=restored' in state.read_text()
assert '"restored":true' in run('status').stdout
killed_apply()
subprocess.run([real_nft,'add','rule','inet','edr_isolate','output','tcp','dport','65000','accept','comment','administrator'],check=True)
baseline=state.read_bytes()
rules=subprocess.check_output([real_nft,'-s','list','table','inet','edr_isolate'])
run('remove',False)
assert state.read_bytes()==baseline and subprocess.check_output([real_nft,'-s','list','table','inet','edr_isolate'])==rules
# Explicit fixture reset, confined to the disposable namespace.
subprocess.run([real_nft,'delete','table','inet','edr_isolate'],check=True)
state.unlink()
killed_apply()
original=state.read_text()
state.write_text('\n'.join('owner=forged' if x.startswith('owner=') else x for x in original.splitlines())+'\n')
baseline=state.read_bytes()
rules=subprocess.check_output([real_nft,'-s','list','table','inet','edr_isolate'])
run('remove',False)
assert state.read_bytes()==baseline and subprocess.check_output([real_nft,'-s','list','table','inet','edr_isolate'])==rules
print('PASS real SIGKILL after kernel apply: canonical reconstruction recovers; administrator rules and forged owner are preserved/rejected')
