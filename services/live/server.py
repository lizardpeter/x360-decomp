#!/usr/bin/env python3
"""The project's own Xbox Live service.

The hosted console's original XAM reaches this server through the hosted router: every
*.XBOXLIVE.COM name resolves to the router's service address, and each datagram to service:port
arrives here at port + offset (the runtime's kernel.live_port_offset). The service answers the
Live protocols as XAM's client code expects them; it never contacts Microsoft.

Ports: 88 Kerberos (XEMACS machine accounts, XEAS, XETGS), 3074 the security gateway.

Usage: server.py [--host 127.0.0.1] [--port-offset 20000] [--log live.log]
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import der  # noqa: E402

LOG = logging.getLogger("live")


class Service(asyncio.DatagramProtocol):
    def __init__(self, port: int, handler):
        self.port = port
        self.handler = handler
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data: bytes, addr):
        LOG.info("port %d <- %s:%d %d bytes", self.port, addr[0], addr[1], len(data))
        try:
            replies = self.handler(data) or []
        except Exception:  # a malformed request must not stop the service
            LOG.exception("port %d handler failed", self.port)
            return
        for reply in replies:
            LOG.info("port %d -> %s:%d %d bytes", self.port, addr[0], addr[1], len(reply))
            self.transport.sendto(reply, addr)


def handle_kerberos(data: bytes) -> list[bytes]:
    try:
        message = der.decode(data)
        LOG.info("kerberos message:\n%s", der.dump(message))
    except der.DerError as error:
        LOG.warning("kerberos: not DER (%s): %s", error, data[:256].hex())
    LOG.warning("kerberos: no reply implemented for this message yet")
    return []


def handle_gateway(data: bytes) -> list[bytes]:
    LOG.info("gateway datagram: %s", data[:256].hex())
    LOG.warning("gateway: no reply implemented yet")
    return []


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port-offset", type=int, default=0)
    parser.add_argument("--log")
    args = parser.parse_args()
    handlers = [logging.StreamHandler()]
    if args.log:
        handlers.append(logging.FileHandler(args.log))
    logging.basicConfig(level=logging.INFO, handlers=handlers,
                        format="%(asctime)s %(levelname)s %(message)s")
    loop = asyncio.get_running_loop()
    for port, handler in ((88, handle_kerberos), (3074, handle_gateway)):
        bound = port + args.port_offset
        await loop.create_datagram_endpoint(lambda p=port, h=handler: Service(p, h),
                                            local_addr=(args.host, bound))
        LOG.info("serving Live port %d on %s:%d", port, args.host, bound)
    await asyncio.Event().wait()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except KeyboardInterrupt:
        pass
