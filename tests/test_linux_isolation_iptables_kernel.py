"""Run only in a disposable --network none --cap-add NET_ADMIN container.
Copy linux_isolate_iptables.sh to /isolation.sh; never mount host namespaces.
"""
import os
import socket
import subprocess
assert os.environ.get('EDR_ISOLATION_NETNS_TEST') == '1' and os.path.exists('/.dockerenv')
def command(*args, ok=True):
    result = subprocess.run(args, capture_output=True, text=True)
    assert (result.returncode == 0) == ok, (args, result.stdout, result.stderr)
    return result.stdout
for args in [
    ('link','add','vethtx','type','veth','peer','name','vethrx'),
    ('addr','add','198.19.0.1/24','dev','vethtx'),
    ('-6','addr','add','2001:db8:19::1/64','dev','vethtx','nodad'),
    ('link','set','vethtx','up'),('link','set','vethrx','up'),
]: command('ip', *args)
for host in ['198.19.0.2','198.19.0.3','2001:db8:19::2','2001:db8:19::3']:
    command('ip', 'neigh', 'replace', host, 'lladdr', '02:00:00:00:00:02', 'dev', 'vethtx')
for tool,host in [('iptables','198.19.0.3'),('ip6tables','2001:db8:19::3')]:
    command(tool,'-A','OUTPUT','-d',host,'-j','ACCEPT')
baseline = {tool:command(tool,'-S') for tool in ['iptables','ip6tables']}
def sent(host,port):
    v6 = ':' in host
    receiver=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x86dd if v6 else 0x0800))
    receiver.bind(('vethrx',0));receiver.settimeout(.3)
    sender=socket.socket(socket.AF_INET6 if v6 else socket.AF_INET,socket.SOCK_STREAM);sender.settimeout(.1)
    try: sender.connect((host,port))
    except OSError: pass
    count=0
    while True:
        try:
            packet=receiver.recv(65535)
            if len(packet)>54 and packet[20 if v6 else 23]==6: count+=1
        except TimeoutError: break
    receiver.close();sender.close();return count
for host in ['198.19.0.3','2001:db8:19::3']: assert sent(host,4444)>0, ('baseline',host)
os.environ['EDR_ISOLATE_ALLOW_REMOTE_ADDRS']='198.19.0.2,2001:db8:19::2'
command('bash','/isolation.sh','enable');command('bash','/isolation.sh','status')
for host in ['198.19.0.3','2001:db8:19::3']: assert sent(host,4444)==0, ('blocked',host)
for host in ['198.19.0.2','2001:db8:19::2']: assert sent(host,443)>0, ('management',host)
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
sender=socket.create_connection(listener.getsockname(),timeout=1);sender.close();listener.close()
command('iptables','-I','EDR_ISOLATE_OUT','1','-j','ACCEPT')
command('bash','/isolation.sh','status',ok=False)
command('bash','/isolation.sh','remove',ok=False)
assert os.path.exists('/var/lib/fdsecurity/isolation/state')
command('iptables','-D','EDR_ISOLATE_OUT','-j','ACCEPT')
# An administrator reference prevents chain deletion. Recovery must retain its
# evidence and must not delete that reference on the administrator's behalf.
command('iptables','-A','INPUT','-j','EDR_ISOLATE_OUT')
command('iptables','-I','OUTPUT','1','-j','EDR_ISOLATE_OUT')
command('bash','/isolation.sh','remove',ok=False)
assert os.path.exists('/var/lib/fdsecurity/isolation/state')
command('bash','/isolation.sh','status',ok=False)
command('bash','/isolation.sh','enable',ok=False)
assert '-A INPUT -j EDR_ISOLATE_OUT' in command('iptables','-S','INPUT')
command('iptables','-D','INPUT','-j','EDR_ISOLATE_OUT')
command('bash','/isolation.sh','remove');command('bash','/isolation.sh','status')
for host in ['198.19.0.3','2001:db8:19::3']: assert sent(host,4444)>0, ('restored',host)
for tool in baseline: assert command(tool,'-S')==baseline[tool], ('administrator policy changed',tool)
print('PASS real kernel IPv4+IPv6: baseline SYN, isolated drop, management+loopback retained, tamper refusal+state retained, failed recovery retry, restored SYN and unchanged administrator rules/policies')
# Reproduce an interrupted -N before final fingerprint, with a durable exact
# predeclared plan. An administrator addition is never adopted as our baseline.
state='/var/lib/fdsecurity/isolation/state'
open(state,'w').write('version=3\nengine=iptables_owned\nprefix=EDR_ISOLATE\n')
command('iptables','-N','EDR_ISOLATE_IN')
plan=state+'.iptables.EDR_ISOLATE_IN.plan'
open(plan,'w').write('-N EDR_ISOLATE_IN\n')
command('iptables','-A','EDR_ISOLATE_IN','-j','ACCEPT')
command('bash','/isolation.sh','remove',ok=False)
command('iptables','-D','EDR_ISOLATE_IN','-j','ACCEPT')
command('bash','/isolation.sh','remove')
assert 'phase=restored' in open(state).read()
assert command('iptables','-S')==baseline['iptables']
print('PASS real kernel interrupted initialization recovered from exact predeclared prefix; administrator addition rejected')
for tool,address in [('iptables','198.19.0.9/24'),('ip6tables','2001:0DB8:0019:0000:0000:0000:0000:0009/64')]:
    open(state,'w').write('version=3\nengine=iptables_owned\nprefix=EDR_ISOLATE\n')
    chain='EDR_ISOLATE_IN'
    plan=state+'.'+tool+'.'+chain+'.plan'
    open(plan,'w').write('-N '+chain+'\n-A '+chain+' -d '+address+' -j DROP\n')
    command(tool,'-N',chain)
    command(tool,'-A',chain,'-d',address,'-j','DROP')
    command('bash','/isolation.sh','remove')
    assert command(tool,'-S')==baseline[tool]
print('PASS equivalent expanded IPv6 and host-bit CIDR recovery plans canonicalized by native iptables translators')
