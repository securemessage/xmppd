#!/usr/bin/env python3
"""TCP relay on 127.0.0.1 that can be told to misbehave.

usage: netproxy.py LISTEN_PORT TARGET_PORT MODE_FILE

The mode is read from MODE_FILE:
  pass   relay normally
  stall  connections stay open and nothing moves
  cut    connections are reset and new ones are closed
  slow   2 KiB at a time, 300 ms apart
"""
import asyncio
import socket
import struct
import sys

CHUNK = 65536
SLOW_CHUNK = 2048
SLOW_DELAY_S = 0.3
MODE_CHECK_S = 0.1


class Relay:
    def __init__(self, target_port, mode_file):
        self.target_port = target_port
        self.mode_file = mode_file
        self.mode = "pass"
        self.writers = set()

    async def follow_mode(self):
        while True:
            with open(self.mode_file) as handle:
                self.mode = handle.read().strip() or self.mode
            if self.mode == "cut":
                self.reset_all()
            await asyncio.sleep(MODE_CHECK_S)

    def reset_all(self):
        for writer in self.writers:
            sock = writer.get_extra_info("socket")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            writer.close()
        self.writers.clear()

    async def pump(self, reader, writer):
        try:
            while True:
                data = await reader.read(SLOW_CHUNK if self.mode == "slow" else CHUNK)
                if not data:
                    return
                while self.mode == "stall":
                    await asyncio.sleep(MODE_CHECK_S)
                if self.mode == "slow":
                    await asyncio.sleep(SLOW_DELAY_S)
                writer.write(data)
                await writer.drain()
        except (ConnectionError, OSError):
            return
        finally:
            writer.close()

    async def accept(self, reader, writer):
        if self.mode == "cut":
            writer.close()
            return
        try:
            up_reader, up_writer = await asyncio.open_connection("127.0.0.1", self.target_port)
        except OSError:
            writer.close()
            return
        pair = {writer, up_writer}
        self.writers |= pair
        await asyncio.gather(self.pump(reader, up_writer), self.pump(up_reader, writer))
        self.writers -= pair


async def main():
    relay = Relay(int(sys.argv[2]), sys.argv[3])
    server = await asyncio.start_server(relay.accept, "127.0.0.1", int(sys.argv[1]))
    async with server:
        await asyncio.gather(server.serve_forever(), relay.follow_mode())


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
