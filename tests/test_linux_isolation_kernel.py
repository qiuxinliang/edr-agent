"""Run only inside a disposable --network none --cap-add NET_ADMIN container.
Copy linux_isolate_host.sh to /isolation.sh first. No host mounts permitted.
"""
import socket,subprocess,os
assert os.environ.get("EDR_ISOLATION_NETNS_TEST") == "1" and os.path.exists("/.dockerenv"), "disposable container opt-in required"
for cmd in ['ip link add vethtx type veth peer name vethrx','ip addr add 198.19.0.1/24 dev vethtx','ip link set vethtx up','ip link set vethrx up','ip neigh replace 198.19.0.2 lladdr 02:00:00:00:00:02 dev vethtx','ip neigh replace 198.19.0.3 lladdr 02:00:00:00:00:03 dev vethtx']:
 subprocess.run(cmd.split(),check=True)
def sent(host,port):
 r=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0800));r.bind(('vethrx',0));r.settimeout(.3)
 s=socket.socket();s.settimeout(.1)
 try:s.connect((host,port))
 except OSError:pass
 count=0
 while True:
  try:
   pkt=r.recv(65535)
   if len(pkt)>34 and pkt[23]==6:count+=1
  except TimeoutError:break
 r.close();s.close();return count
assert sent('198.19.0.3',4444)>0
os.environ['EDR_ISOLATE_ALLOW_REMOTE_ADDRS']='198.19.0.2'
subprocess.run(['bash','/isolation.sh','enable'],check=True)
assert sent('198.19.0.3',4444)==0
assert sent('198.19.0.2',443)>0
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
s=socket.create_connection(listener.getsockname(),timeout=1);s.close();listener.close()
subprocess.run(['bash','/isolation.sh','remove'],check=True)
assert sent('198.19.0.3',4444)>0
print('PASS real kernel: SYN visible before, blocked during isolation, management+loopback retained, SYN restored after remove')
