#!/usr/bin/env python3
"""Fault-injecting UDP man-in-the-middle proxy for RaSTA interop testing.

Sits between two RaSTA endpoints (e.g. the Rust `rasta_node` and the C
`librasta` `rcat_udp`) and relays UDP datagrams in both directions, optionally
dropping or reordering selected PDUs to exercise the protocol's error-recovery
paths (retransmission, defer-queue reordering) *across implementations*.

Topology (explicit, deterministic addressing — no source learning):

    node  --(a2b_listen)-->  [proxy]  --(forward to librasta_listen)-->  librasta
    node  <--(forward to node_listen)-- [proxy] <--(b2a_listen)--  librasta

Both endpoints must be configured to send to the proxy's listen ports:
  * the Rust node's `--remote` = proxy a2b_listen;
  * librasta's RASTA_REMOTE_REDUNDANCY_CONNECTIONS = proxy b2a_listen.

RaSTA wire framing: an 8-byte outer redundancy header precedes the SR PDU, whose
2-byte little-endian message type sits at SR offset 2, i.e. absolute offset 10.

Fault spec grammar (``--fault``), applied to the a->b (node->librasta) direction
unless ``:b2a`` is appended:
  * ``drop:<TYPE>:<N>``       drop the N-th (1-based) PDU of the given type.
  * ``reorder:<TYPE>:<N>``    hold the N-th PDU of the type and release it only
                              after the next PDU in the direction (out of order).
  * ``duplicate:<TYPE>:<N>``  forward the N-th PDU, then send it a second time
                              (exercises the receiver's duplicate suppression).
  * ``delay:<TYPE>:<N>:<ms>`` hold the N-th PDU for <ms> milliseconds (default
                              200) and release it late, while other PDUs flow.
  * ``mute:any:<N>``          drop every datagram from the N-th onward (blackhole
                              this direction, e.g. to trigger a peer timeout).
``<TYPE>`` is a name (Data, HB, ConnReq, ...) or a decimal wire value; ``any``
matches every type.

Every relayed datagram is logged (direction, type, size, action) to stderr so
the test harness can prove a fault was actually injected.
"""

import argparse
import socket
import struct
import sys
import threading

TYPE_OFFSET = 10  # 8-byte redundancy header + SR type field at SR offset 2
TYPE_NAMES = {
    6200: "ConnReq",
    6201: "ConnResp",
    6212: "RetrReq",
    6213: "RetrResp",
    6216: "DiscReq",
    6220: "HB",
    6240: "Data",
    6241: "RetrData",
}
NAME_TO_TYPE = {v.lower(): k for k, v in TYPE_NAMES.items()}


def pdu_type(data: bytes) -> int:
    if len(data) >= TYPE_OFFSET + 2:
        return struct.unpack_from("<H", data, TYPE_OFFSET)[0]
    return 0


def pdu_seq_cs(data: bytes):
    # SR sequence number at wire offset 20, confirmed-seq (CSPDU) at 24 (u32 LE).
    if len(data) >= 28:
        seq = struct.unpack_from("<I", data, 20)[0]
        cs = struct.unpack_from("<I", data, 24)[0]
        return f"sn={seq} cs={cs}"
    return ""


def type_label(t: int) -> str:
    return TYPE_NAMES.get(t, str(t))


ANY_TYPE = -1  # wildcard: matches every PDU type


def parse_type_token(tok: str) -> int:
    key = tok.strip().lower()
    if key == "any":
        return ANY_TYPE
    if key in NAME_TO_TYPE:
        return NAME_TO_TYPE[key]
    return int(tok)


def parse_addr(text: str):
    host, port = text.rsplit(":", 1)
    return (host, int(port))


class Fault:
    """One drop/reorder/duplicate/delay/mute rule bound to a direction."""

    def __init__(self, spec: str):
        parts = spec.split(":")
        self.direction = "a2b"
        if parts and parts[-1] in ("a2b", "b2a"):
            self.direction = parts[-1]
            parts = parts[:-1]
        # 3 fields for drop/reorder/duplicate/mute; a 4th (ms) for delay.
        if not 3 <= len(parts) <= 4:
            raise ValueError(f"bad fault spec: {spec!r}")
        self.kind = parts[0]
        if self.kind not in ("drop", "reorder", "mute", "duplicate", "delay"):
            raise ValueError(f"unknown fault kind: {self.kind!r}")
        self.pdu_type = parse_type_token(parts[1])
        self.n = int(parts[2])
        # delay:<TYPE>:<N>:<ms> — hold time in milliseconds (default 200).
        self.delay_ms = int(parts[3]) if len(parts) == 4 else 200
        self.seen = 0
        self.held = None  # for reorder
        self.done = False


def log(msg: str):
    sys.stderr.write(msg + "\n")
    sys.stderr.flush()


class Relay(threading.Thread):
    """Relays one direction. RaSTA endpoints only accept datagrams from their
    configured peer address, so the proxy must impersonate the far peer: it
    receives on `in_sock` (bound to the near endpoint's configured remote) and
    forwards using `out_sock` (bound to the far endpoint's configured remote),
    so the destination always sees packets arriving from the address it expects.
    """

    def __init__(self, name, in_sock, out_sock, forward_addr, faults):
        super().__init__(daemon=True)
        self.name = name  # 'a2b' or 'b2a'
        self.in_sock = in_sock
        self.out_sock = out_sock
        self.forward_addr = forward_addr
        self.faults = [f for f in faults if f.direction == name]
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        while not self._stop:
            try:
                data, _src = self.in_sock.recvfrom(65535)
            except OSError:
                return
            t = pdu_type(data)
            action = self._apply_faults(data, t)
            if action == "drop":
                log(f"[{self.name}] {type_label(t):8} {len(data):4}B {pdu_seq_cs(data):16} -> DROPPED")
                continue
            if isinstance(action, tuple) and action[0] == "reorder_hold":
                log(f"[{self.name}] {type_label(t):8} {len(data):4}B {pdu_seq_cs(data):16} -> HELD (reorder)")
                continue
            if isinstance(action, tuple) and action[0] == "delay":
                delay_ms = action[1]
                log(f"[{self.name}] {type_label(t):8} {len(data):4}B {pdu_seq_cs(data):16} -> DELAYED {delay_ms}ms")
                # Release later on a timer so the relay keeps forwarding other
                # datagrams meanwhile — the peer sees this PDU arrive late.
                timer = threading.Timer(
                    delay_ms / 1000.0,
                    self._forward,
                    args=(data, t, f"fwd(released after {delay_ms}ms delay)"),
                )
                timer.daemon = True
                timer.start()
                continue
            # normal forward (possibly followed by a released held PDU / a copy)
            self._forward(data, t, note="fwd")
            if isinstance(action, tuple) and action[0] == "reorder_release":
                held, held_t = action[1], action[2]
                self._forward(held, held_t, note="fwd(released after swap)")
            if action == "duplicate":
                # Send the same datagram a second time to exercise the peer's
                # duplicate suppression (sequence-number deduplication).
                self._forward(data, t, note="fwd(DUPLICATE copy)")

    def _forward(self, data, t, note):
        self.out_sock.sendto(data, self.forward_addr)
        log(f"[{self.name}] {type_label(t):8} {len(data):4}B {pdu_seq_cs(data):16} -> {note}")

    def _apply_faults(self, data, t):
        for f in self.faults:
            if f.done:
                continue
            # A held reorder is released right after the NEXT datagram in this
            # direction (any type), so the receiver sees the held (lower-seq)
            # PDU arrive after a later one — a genuine out-of-order delivery.
            if f.kind == "reorder" and f.held is not None:
                held = f.held
                f.held = None
                f.done = True
                return ("reorder_release", held, f.pdu_type)
            if f.pdu_type != ANY_TYPE and t != f.pdu_type:
                continue
            f.seen += 1
            if f.kind == "drop" and f.seen == f.n:
                f.done = True
                return "drop"
            if f.kind == "reorder" and f.seen == f.n:
                f.held = data
                return ("reorder_hold",)
            if f.kind == "duplicate" and f.seen == f.n:
                f.done = True
                return "duplicate"
            if f.kind == "delay" and f.seen == f.n:
                f.done = True
                return ("delay", f.delay_ms)
            # mute: silently drop every datagram from the N-th onward, so the
            # peer stops hearing this endpoint after the connection is up.
            if f.kind == "mute" and f.seen >= f.n:
                return "drop"
        return None


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--a2b-listen", required=True, help="proxy port the node sends to")
    ap.add_argument("--librasta", required=True, help="librasta real listen addr")
    ap.add_argument("--b2a-listen", required=True, help="proxy port librasta sends to")
    ap.add_argument("--node", required=True, help="node real listen addr")
    ap.add_argument("--fault", action="append", default=[], help="fault spec (repeatable)")
    ap.add_argument("--ready-file", help="touch this file once both relays are bound")
    args = ap.parse_args()

    faults = [Fault(s) for s in args.fault]

    # sock_node is bound to the node's configured remote (a2b_listen): it both
    # receives from the node and is used to send back to the node.
    # sock_libr is bound to librasta's configured remote (b2a_listen): it both
    # receives from librasta and is used to send to librasta.
    def bound(addr):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(parse_addr(addr))
        return s

    sock_node = bound(args.a2b_listen)
    sock_libr = bound(args.b2a_listen)

    # a2b: node -> proxy(sock_node) -> librasta (sent from sock_libr so the
    # source is librasta's expected remote).
    a2b = Relay("a2b", sock_node, sock_libr, parse_addr(args.librasta), faults)
    # b2a: librasta -> proxy(sock_libr) -> node (sent from sock_node).
    b2a = Relay("b2a", sock_libr, sock_node, parse_addr(args.node), faults)
    a2b.start()
    b2a.start()
    log(f"[proxy] a2b {args.a2b_listen} -> {args.librasta} | b2a {args.b2a_listen} -> {args.node}")
    for f in faults:
        log(f"[proxy] fault: {f.kind} {type_label(f.pdu_type)} #{f.n} on {f.direction}")
    if args.ready_file:
        with open(args.ready_file, "w") as fh:
            fh.write("ready\n")
    try:
        while True:
            threading.Event().wait(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        a2b.stop()
        b2a.stop()
        sock_node.close()
        sock_libr.close()


if __name__ == "__main__":
    main()
