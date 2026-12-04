#!/usr/bin/env python3
"""Compare VPP RX modes through an existing isolated NAT client namespace.

Run as root. The temporary echo socket binds only the supplied management IP.
The namespace must already have a LAN lease and a default route through VPP.
"""
import argparse
import json
import socket
import struct
import subprocess
import sys
import threading


CLIENT = r'''
import json,socket,struct,sys,time
peer,port,phase,count=sys.argv[1],int(sys.argv[2]),int(sys.argv[3]),int(sys.argv[4])
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(.5)
latency=[]; missing=[]; late=0
for seq in range(count):
 payload=b'NVUDP1'+struct.pack('!II',phase,seq)
 start=time.monotonic(); s.sendto(payload,(peer,port)); deadline=start+.5
 while True:
  remaining=deadline-time.monotonic()
  if remaining<=0: missing.append(seq); break
  s.settimeout(remaining)
  try: reply=s.recv(2048)
  except socket.timeout: missing.append(seq); break
  if reply==payload: latency.append((time.monotonic()-start)*1000); break
  late+=1
 if len(missing)>=5: break
 time.sleep(.05 if seq%20==0 else .002)
s.close()
print(json.dumps(dict(received=len(latency),expected=count,missing=missing,late=late,
 min_ms=min(latency,default=0),mean_ms=sum(latency)/max(1,len(latency)),max_ms=max(latency,default=0))))
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--netns', required=True)
    parser.add_argument('--peer', default='192.168.1.139')
    parser.add_argument('--packets', type=int, default=100)
    args = parser.parse_args()
    if not 1 <= args.packets <= 1000:
        parser.error('--packets must be between 1 and 1000')
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((args.peer, 0))
    server.settimeout(.1)
    stop = threading.Event()
    received = {}

    def echo():
        while not stop.is_set():
            try:
                data, addr = server.recvfrom(2048)
            except socket.timeout:
                continue
            if len(data) == 14 and data.startswith(b'NVUDP1'):
                phase, seq = struct.unpack('!II', data[6:])
                received.setdefault(phase, set()).add(seq)
                server.sendto(data, addr)

    thread = threading.Thread(target=echo)
    thread.start()
    failed = False
    try:
        # Resolve cold ARP/glean paths before measuring RX wakeups. The
        # unpatched polling baseline can discard its first cold-route packet.
        subprocess.run(['ip', 'netns', 'exec', args.netns, 'ping', '-q',
            '-c', '2', '-W', '2', args.peer], check=True, stdout=subprocess.DEVNULL)
        for phase, mode in enumerate(('polling', 'adaptive', 'interrupt', 'adaptive', 'polling')):
            for port in ('wan0', 'lan0'):
                subprocess.run(['vppctl', 'set', 'interface', 'rx-mode', port, mode], check=True)
            result = subprocess.check_output(['ip', 'netns', 'exec', args.netns,
                sys.executable, '-c', CLIENT, args.peer, str(server.getsockname()[1]),
                str(phase), str(args.packets)], text=True, timeout=20)
            record = json.loads(result)
            record.update(mode=mode, phase=phase, server_received=len(received.get(phase, ())))
            failed |= record['received'] != args.packets
            print(json.dumps(record), flush=True)
    finally:
        stop.set()
        thread.join()
        server.close()
        for port in ('wan0', 'lan0'):
            subprocess.run(['vppctl', 'set', 'interface', 'rx-mode', port, 'adaptive'], check=True)
    return int(failed)


if __name__ == '__main__':
    raise SystemExit(main())
