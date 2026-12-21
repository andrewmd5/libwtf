#!/usr/bin/env python3
"""Start two libwtf peers and relay their ICE signaling over loopback TCP."""

import argparse
import asyncio
import socket
import subprocess
import tempfile
from contextlib import suppress
from pathlib import Path


async def forward(reader, writer):
    while data := await reader.read(4096):
        writer.write(data)
        await writer.drain()
    writer.write_eof()


async def run(binary, stun, bind_address, cert, key):
    connections = []
    paired = asyncio.Event()

    def accept(reader, writer):
        if paired.is_set():
            writer.close()
            return
        connections.append((reader, writer))
        if len(connections) == 2:
            paired.set()

    broker = await asyncio.start_server(accept, "127.0.0.1", 0)
    port = broker.sockets[0].getsockname()[1]
    print(f"Signaling broker listening on 127.0.0.1:{port}", flush=True)
    if stun:
        print(f"STUN {stun}:3478/udp", flush=True)

    peers = []
    try:
        for role in ("server", "client"):
            key_path = ""
            if role == "server":
                key_path = key
            # The native peer receives one already-connected, blocking TCP socket.
            with socket.create_connection(("127.0.0.1", port), timeout=5) as signaling:
                signaling.setblocking(True)
                fd = signaling.fileno()
                peer = await asyncio.create_subprocess_exec(
                    binary, role, str(fd), stun, bind_address, cert, key_path, pass_fds=(fd,)
                )
            peers.append(peer)
        await asyncio.wait_for(paired.wait(), timeout=10)
        broker.close()
        left, right = connections
        server_result, client_result, _, _ = await asyncio.wait_for(
            asyncio.gather(
                peers[0].wait(), peers[1].wait(),
                forward(left[0], right[1]), forward(right[0], left[1]),
            ),
            timeout=75,
        )
        if server_result or client_result:
            raise RuntimeError(f"server exit {server_result}, client exit {client_result}")
        print("ICE and WebTransport echo succeeded.")
    finally:
        broker.close()
        for _, writer in connections:
            writer.close()
        for peer in peers:
            if peer.returncode is None:
                with suppress(ProcessLookupError):
                    peer.terminate()
        await asyncio.gather(*(peer.wait() for peer in peers))
        await broker.wait_closed()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", type=Path,
                        default=Path("build/output/wtf_ice_echo"))
    parser.add_argument("--no-stun", action="store_true", help="gather host candidates only")
    parser.add_argument("--bind-address", default="", help="use this local IP on both peers")
    args = parser.parse_args()
    if not args.binary.is_file():
        parser.error(f"build wtf_ice_echo first or provide its path ({args.binary})")

    stun = "stun.cloudflare.com"
    if args.no_stun:
        stun = ""
    with tempfile.TemporaryDirectory(prefix="libwtf-ice-echo-") as directory:
        cert = Path(directory) / "localhost.crt"
        key = Path(directory) / "localhost.key"
        try:
            subprocess.run([
                "openssl", "req", "-new", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                "-subj", "/CN=localhost", "-out", cert, "-keyout", key,
            ], check=True, capture_output=True, text=True)
            asyncio.run(run(args.binary.resolve(), stun, args.bind_address, cert, key))
        except subprocess.CalledProcessError as error:
            parser.exit(1, f"Could not generate the demo certificate: {error.stderr.strip()}\n")
        except (OSError, RuntimeError, asyncio.TimeoutError) as error:
            parser.exit(1, f"ICE echo failed ({type(error).__name__}): {error}\n")


if __name__ == "__main__":
    main()
