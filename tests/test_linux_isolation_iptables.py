"""Owned iptables adapter contract; fake kernel only, no host firewall access."""
import json, os, pathlib, subprocess, tempfile
script = pathlib.Path(__file__).resolve().parents[1] / 'scripts/linux_isolate_iptables.sh'
with tempfile.TemporaryDirectory() as tmp:
 root=pathlib.Path(tmp).resolve(); bins=root/'bin'; bins.mkdir()
 def tool(name,body):
  p=bins/name;p.write_text(body);p.chmod(0o700)
 tool('id','#!/bin/sh\necho 0\n')
 tool('stat','#!/bin/sh\ncase "$2" in %u) echo 0;; %h) echo 1;; *) echo 700;; esac\n')
 tool('sync','#!/bin/sh\nexit 0\n')
 tool('flock','#!/bin/sh\nexit 0\n')
 tool('sha256sum','#!/bin/sh\nshasum -a 256 "$@"\n')
 fake='''#!/usr/bin/env python3
import json,sys,os
from pathlib import Path
name=Path(sys.argv[0]).name;p=Path(os.environ['FW_ROOT'])/name
s=json.loads(p.read_text()) if p.exists() else {'INPUT':['-A INPUT -j ADMIN'], 'OUTPUT':['-A OUTPUT -j ADMIN'],'ADMIN':[]}
a=sys.argv[1:];a=a[2:] if a[:1]==['-w'] else a
op=a[0];chain=a[1] if len(a)>1 else None
if os.getenv('FAIL_DELETE')=='1' and op=='-X':sys.exit(1)
if op=='-S':
 for c in ([chain] if chain else s):
  if c not in s:sys.exit(1)
  print(('-P '+c+' ACCEPT') if c in ('INPUT','OUTPUT') else '-N '+c)
  for r in s[c]: print(r)
 sys.exit(0)
if op=='-N':
 if chain in s:sys.exit(1)
 s[chain]=[]
elif op=='-A':s[chain].append(' '.join(a))
elif op=='-I':s[chain].insert(0,'-A '+chain+' '+' '.join(a[3:]))
elif op in ('-C','-D'):
 rule='-A '+chain+' '+' '.join(a[2:])
 if rule not in s[chain]:sys.exit(1)
 if op=='-C':sys.exit(0)
 s[chain].remove(rule)
elif op=='-F':s[chain]=[]
elif op=='-X':
 if s[chain]:sys.exit(1)
 del s[chain]
else:sys.exit(1)
p.write_text(json.dumps(s))
if op=='-N' and os.getenv('INTERRUPT_AFTER_CREATE')=='1':
 import signal
 os.kill(os.getppid(),signal.SIGKILL)
'''
 for name in ('iptables','ip6tables'):tool(name,fake)
 for name in ('iptables-translate','ip6tables-translate'):tool(name,'#!/bin/sh\necho nft add rule \"$@\"\n')
 env=dict(os.environ,PATH=str(bins)+':'+os.environ['PATH'],FW_ROOT=str(root),EDR_ISOLATE_STATE_PATH=str(root/'state'),EDR_ISOLATE_ALLOW_REMOTE_ADDRS='198.18.0.2,2001:db8::2')
 def run(action,ok=True,**extra):
  p=subprocess.run(['bash',str(script),action],env=dict(env,**extra),capture_output=True,text=True)
  assert (p.returncode==0)==ok,(action,p.stdout,p.stderr)
  return p
 run('enable');run('status');state=(root/'state').read_bytes()
 for name in ('iptables','ip6tables'):
  rules=json.loads((root/name).read_text());assert rules['INPUT'][0]=='-A INPUT -j EDR_ISOLATE_IN';assert rules['OUTPUT'][0]=='-A OUTPUT -j EDR_ISOLATE_OUT';assert '-A OUTPUT -j ADMIN' in rules['OUTPUT'];assert rules['EDR_ISOLATE_OUT'][-1]=='-A EDR_ISOLATE_OUT -j DROP'
 run('enable');assert (root/'state').read_bytes()==state
 changed=json.loads((root/'iptables').read_text());changed['EDR_ISOLATE_OUT'].insert(0,'-A EDR_ISOLATE_OUT -j ACCEPT');(root/'iptables').write_text(json.dumps(changed))
 run('status',False);run('remove',False);assert (root/'state').read_bytes()==state
 changed['EDR_ISOLATE_OUT'].pop(0);(root/'iptables').write_text(json.dumps(changed))
 run('remove',False,FAIL_DELETE='1');assert (root/'state').exists()
 run('status',False);run('enable',False)
 run('remove');assert 'phase=restored' in (root/'state').read_text();run('status')
 for name in ('iptables','ip6tables'):
  rules=json.loads((root/name).read_text());assert rules=={'INPUT':['-A INPUT -j ADMIN'],'OUTPUT':['-A OUTPUT -j ADMIN'],'ADMIN':[]}
 (root/'state').unlink()
 for value in [',',',,,','198.18.0.2,',',198.18.0.2','198.18.0.2,,2001:db8::2']:
  run('enable',False,EDR_ISOLATE_ALLOW_REMOTE_ADDRS=value)
 run('nonsense',False,EDR_ISOLATE_DRY_RUN='1')
 run('enable',False,INTERRUPT_AFTER_CREATE='1')
 assert (root/'state').exists()
 changed=json.loads((root/'iptables').read_text());changed['EDR_ISOLATE_IN'].append('-A EDR_ISOLATE_IN -j ACCEPT');(root/'iptables').write_text(json.dumps(changed))
 run('remove',False)
 changed['EDR_ISOLATE_IN']=[];(root/'iptables').write_text(json.dumps(changed))
 run('remove');run('status')
 (root/'state').write_text('version=1\nengine=iptables\n');run('remove',False)
print('PASS owned dual-stack chains, entry priority, administrator preservation, idempotence, restore retry and legacy refusal')
