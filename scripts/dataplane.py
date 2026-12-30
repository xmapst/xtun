#!/usr/bin/env python3
"""Compare Linux forwarding and xtun TUN throughput for a LAN client."""

import argparse
import contextlib
import os
from pathlib import Path
import select
import socket
import socketserver
import statistics
import struct
import subprocess
import sys
import tempfile
import time


CLIENT = "192.168.40.2"
DESTINATION = "203.0.113.2"
SCRIPT = Path(__file__).resolve()
MIB = 1024 * 1024


class TCPSink(socketserver.BaseRequestHandler):
    def handle(self):
        count = 0
        buffer = bytearray(64 * 1024)
        while received := self.request.recv_into(buffer):
            count += received
        self.request.sendall(struct.pack("!Q", count))


def serve():
    with socketserver.ThreadingTCPServer(("0.0.0.0", 0), TCPSink) as server:
        print(server.server_address[1], flush=True)
        server.serve_forever()


def tcp_upload(address, port, size):
    started = time.monotonic()
    chunk = bytes(min(size, 64 * 1024))
    with socket.create_connection((address, port), timeout=10) as conn:
        remaining = size
        while remaining:
            sent = min(remaining, len(chunk))
            conn.sendall(chunk[:sent])
            remaining -= sent
        conn.shutdown(socket.SHUT_WR)
        with conn.makefile("rb") as response:
            received = struct.unpack("!Q", response.read(8))[0]
        if received != size:
            raise RuntimeError(f"backend received {received} bytes, expected {size}")
    print(time.monotonic() - started)


@contextlib.contextmanager
def process(command, **options):
    with subprocess.Popen(command, text=True, **options) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


def enter(pid, *args):
    return ["nsenter", "--target", str(pid), "--net", "--", *map(str, args)]


def ip(pid, *args):
    subprocess.run(enter(pid, "ip", *args), check=True, timeout=5)


def startup_line(child, name):
    ready, _, _ = select.select([child.stdout], [], [], 10)
    if not ready:
        raise TimeoutError(f"{name} did not start")
    line = child.stdout.readline().strip()
    if not line:
        raise RuntimeError(f"{name} exited before it was ready")
    return line


def has_tun_session(log, port):
    route_fields = {f"destination={DESTINATION}:{port}", "entry=tun", "outbound=direct"}
    return any(
        "route selected" in line
        and f" source={CLIENT}:" in line
        and route_fields.issubset(line.split())
        for line in log.read_text().replace('"', "").splitlines()
    )


def cpu_seconds(pid):
    stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK")


def run(binary, size, rounds):
    keeper = ["unshare", "--net", "sh", "-c", "echo ready; exec sleep infinity"]
    with contextlib.ExitStack() as stack:
        state = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="xtun-dataplane-")))
        client = stack.enter_context(process(keeper, stdout=subprocess.PIPE))
        gateway = stack.enter_context(process(keeper, stdout=subprocess.PIPE))
        backend = stack.enter_context(process(keeper, stdout=subprocess.PIPE))
        for namespace in (client, gateway, backend):
            if startup_line(namespace, "network namespace") != "ready":
                raise RuntimeError("could not create an isolated network namespace")
            ip(namespace.pid, "link", "set", "lo", "up")

        ip(gateway.pid, "link", "add", "lan0", "type", "veth", "peer", "name", "eth0", "netns", client.pid)
        ip(gateway.pid, "addr", "add", "192.168.40.1/24", "dev", "lan0")
        ip(client.pid, "addr", "add", f"{CLIENT}/24", "dev", "eth0")
        ip(gateway.pid, "link", "set", "lan0", "up")
        ip(client.pid, "link", "set", "eth0", "up")
        ip(client.pid, "route", "add", "default", "via", "192.168.40.1", "dev", "eth0")

        ip(gateway.pid, "link", "add", "wan0", "type", "veth", "peer", "name", "peer0", "netns", backend.pid)
        ip(gateway.pid, "addr", "add", "198.51.100.1/30", "dev", "wan0")
        ip(backend.pid, "addr", "add", "198.51.100.2/30", "dev", "peer0")
        ip(gateway.pid, "link", "set", "wan0", "up")
        ip(backend.pid, "link", "set", "peer0", "up")
        ip(backend.pid, "addr", "add", f"{DESTINATION}/32", "dev", "lo")
        ip(gateway.pid, "route", "add", "default", "via", "198.51.100.2", "dev", "wan0")
        ip(backend.pid, "route", "add", "192.168.40.0/24", "via", "198.51.100.1", "dev", "peer0")
        subprocess.run(enter(gateway.pid, "sysctl", "-qw", "net.ipv4.ip_forward=1"), check=True, timeout=5)

        server_command = enter(backend.pid, sys.executable, SCRIPT, "_serve")
        server = stack.enter_context(process(server_command, stdout=subprocess.PIPE))
        port = int(startup_line(server, "TCP receiver"))

        def upload(length):
            command = enter(client.pid, sys.executable, SCRIPT, "_tcp", DESTINATION, port, length)
            return float(subprocess.check_output(command, text=True, timeout=30))

        upload(1024)
        native_rates = [size / MIB / upload(size) for _ in range(rounds)]

        log = state / "xtun.log"
        log_handle = stack.enter_context(log.open("w"))
        notify = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM))
        ready_path = str(state / "ready.sock")
        notify.bind(ready_path)
        notify.settimeout(10)
        proxy_command = enter(gateway.pid, binary, "-listen", "127.0.0.1:0", "-webui", "", "-storage", state)
        proxy = stack.enter_context(process(
            proxy_command, stdout=log_handle, stderr=subprocess.STDOUT,
            env={**os.environ, "NOTIFY_SOCKET": ready_path},
        ))
        try:
            if notify.recv(256) != b"READY=1":
                raise RuntimeError("unexpected gateway readiness notification")
            upload(1024)
            if not has_tun_session(log, port):
                raise RuntimeError(f"the upload from {CLIENT} did not enter TUN with direct outbound")

            tun_rates, cpu_ms = [], []
            for _ in range(rounds):
                cpu_before = cpu_seconds(proxy.pid)
                tun_rates.append(size / MIB / upload(size))
                cpu_ms.append((cpu_seconds(proxy.pid) - cpu_before) * 1000)
        except Exception:
            print(log.read_text(), file=sys.stderr)
            raise

        print(f"TCP upload from {CLIENT} to {DESTINATION}, {size // MIB} MiB per trial, {rounds} trials per path")
        print(f"Linux forwarding median {statistics.median(native_rates):8.1f} MiB/s")
        print(f"TUN direct       median {statistics.median(tun_rates):8.1f} MiB/s  "
              f"median xtun process CPU {statistics.median(cpu_ms):6.1f} ms")


def main():
    if sys.argv[1:2] == ["_serve"]:
        serve()
        return
    if sys.argv[1:2] == ["_tcp"]:
        tcp_upload(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
        return

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--mib", type=int, default=32)
    parser.add_argument("--rounds", type=int, default=3)
    args = parser.parse_args()
    if args.mib < 1 or args.rounds < 1:
        parser.error("--mib and --rounds must be positive")
    run(args.binary.resolve(), args.mib * MIB, args.rounds)


if __name__ == "__main__":
    main()
