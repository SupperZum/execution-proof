#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Forward encrypted CONNECT streams from enrolled private guests to one MAA origin."""

import argparse
import asyncio
from ipaddress import IPv4Address
import re
import time

PORT = 15152
HEADER_BYTES = 8192
DIRECTION_BYTES = 4 << 20
PRIVATE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+attest\.azure\.net")


async def transfer(source, target):
    remaining = DIRECTION_BYTES
    while block := await source.read(65536):
        remaining -= len(block)
        if remaining < 0:
            raise ValueError("MAA proxy transfer limit")
        target.write(block)
        await target.drain()
    if target.can_write_eof():
        target.write_eof()


async def handle(reader, writer, peer_hosts, host, connect):
    upstream = None
    try:
        peer = writer.get_extra_info("peername")
        if not peer or peer[0] not in peer_hosts:
            writer.write(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
            await writer.drain()
            return
        async with asyncio.timeout(35):
            request = await reader.readuntil(b"\r\n\r\n")
            request_line = request.split(b"\r\n", 1)[0]
            prefix = f"CONNECT {host}:443 ".encode("ascii")
            if len(request) > HEADER_BYTES or request_line not in (
                prefix + b"HTTP/1.1", prefix + b"HTTP/1.0"
            ):
                writer.write(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                await writer.drain()
                return
            remote_reader, upstream = await asyncio.wait_for(connect(host, 443), 5)
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            async with asyncio.TaskGroup() as tunnel:
                tunnel.create_task(transfer(reader, upstream))
                tunnel.create_task(transfer(remote_reader, writer))
    except (TimeoutError, OSError, ValueError, asyncio.IncompleteReadError,
            asyncio.LimitOverrunError, ExceptionGroup):
        # No attestation requests, tokens, or peer traffic are logged.
        pass
    finally:
        if upstream is not None:
            upstream.close()
        writer.close()


async def serve(bind, peers, host, *, stop_epoch=None):
    active = set()

    async def client(reader, writer):
        if len(active) >= 8:
            writer.close()
            return
        task = asyncio.current_task()
        active.add(task)
        try:
            await handle(reader, writer, peers, host, asyncio.open_connection)
        finally:
            active.remove(task)

    server = await asyncio.start_server(client, str(bind), PORT, limit=HEADER_BYTES)
    async with server:
        if stop_epoch is None:
            await server.serve_forever()
        else:
            remaining = stop_epoch - time.time()
            if not 0 < remaining <= 600 or len(peers) != 1:
                raise ValueError("invalid attestation lease")
            print("MAA_READY", flush=True)
            try:
                async with asyncio.timeout(remaining):
                    await server.serve_forever()
            except TimeoutError:
                pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", type=IPv4Address, required=True)
    parser.add_argument("--peer", action="append", type=IPv4Address, required=True)
    parser.add_argument("--issuer", required=True)
    parser.add_argument("--stop-epoch", type=int)
    args = parser.parse_args()
    peers = set(args.peer)
    if (not 1 <= len(peers) <= 2 or args.bind in peers
            or not all(address.is_private and not address.is_loopback
                       for address in {args.bind, *peers})):
        parser.error("expected a private controller and one or two private guests")
    host = args.issuer.removeprefix("https://")
    if args.issuer == host or not PRIVATE.fullmatch(host):
        parser.error("expected an exact Azure Attestation HTTPS issuer")
    asyncio.run(serve(args.bind, {str(peer) for peer in peers}, host, stop_epoch=args.stop_epoch))


if __name__ == "__main__":
    main()
