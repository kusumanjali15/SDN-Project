#!/usr/bin/env python3
"""
Controller scaling bench: N emulated OpenFlow 1.3 switches, one block decision.

  python analysis/bench_switches.py <N> <seconds>

Starts N minimal switches (handshake, echo, port-desc, barrier replies) in one
process, all connected to the controller on 127.0.0.1:6653. Run the controller
first, then issue blocks through its command file; the controller's event log
gives decision -> all-switches-confirmed time (block_verified) for each block.
No Ryu needed (raw OpenFlow headers).
"""
import socket
import struct
import sys
import threading
import time


def switch(dpid, deadline, stats):
    s = socket.create_connection(("127.0.0.1", 6653))
    s.settimeout(0.5)

    def raw(typ, body=b"", xid=0):
        s.sendall(struct.pack("!BBHI", 4, typ, 8 + len(body), xid) + body)

    raw(0)                                   # HELLO
    buf = b""
    while time.time() < deadline:
        try:
            d = s.recv(65535)
            if not d:
                break
            buf += d
        except socket.timeout:
            continue
        except OSError:
            break
        while len(buf) >= 8:
            ver, typ, length, xid = struct.unpack("!BBHI", buf[:8])
            if len(buf) < length:
                break
            msg, buf = buf[:length], buf[length:]
            if typ == 5:                     # FEATURES_REQUEST
                raw(6, struct.pack("!QIBBxxII", dpid, 0, 254, 0, 0, 0), xid)
            elif typ == 2:                   # ECHO_REQUEST
                raw(3, msg[8:], xid)
            elif typ == 18:                  # MULTIPART (port desc): empty
                raw(19, struct.pack("!HHxxxx", 13, 0), xid)
            elif typ == 20:                  # BARRIER_REQUEST
                raw(21, b"", xid)
            elif typ == 14:
                stats[dpid] = stats.get(dpid, 0) + 1
    s.close()


def main():
    n, secs = int(sys.argv[1]), float(sys.argv[2])
    deadline = time.time() + secs
    stats = {}
    ts = [threading.Thread(target=switch, args=(i + 1, deadline, stats), daemon=True)
          for i in range(n)]
    for t in ts:
        t.start()
        time.sleep(0.01)
    for t in ts:
        t.join()
    print(f"{n} switches, flow-mods received: {sum(stats.values())}")


if __name__ == "__main__":
    main()
