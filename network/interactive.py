"""Selector-based stdin/stdout bridge for established network sessions."""

import os
import selectors
import sys
from typing import BinaryIO, TextIO

from network.errors import (
    InteractiveIOError,
    NetworkError,
    PeerUnavailableError,
    ReceiveTimeout,
)
from network.session import NetworkSession


def interactive_bridge(
    session: NetworkSession,
    timeout: float,
    stdin: BinaryIO | None = None,
    stdout: BinaryIO | None = None,
    stderr: TextIO | None = None,
) -> None:
    """Relay raw bytes between a selectable stdin and a TCP/UDP session.

    No decoding or application-protocol parsing occurs. For an unconnected UDP
    listener, replies go to the most recently received datagram's sender.
    """
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout.buffer
    stderr = stderr or sys.stderr
    selector = selectors.DefaultSelector()
    try:
        try:
            selector.register(stdin.fileno(), selectors.EVENT_READ, "stdin")
            selector.register(session.fileno(), selectors.EVENT_READ, "socket")
        except (OSError, ValueError) as exc:
            raise InteractiveIOError(
                "interactive mode requires stdin and the network socket to be "
                "selectable on this platform"
            ) from exc

        stdin_open = True
        datagrams_sent = 0
        datagrams_received = 0
        while True:
            events = selector.select(timeout)
            if not events:
                raise ReceiveTimeout("no network or terminal activity before timeout")
            for key, _mask in events:
                if key.data == "socket":
                    if session.transport == "udp" and not session.connected:
                        data, peer = session.receive_datagram()
                        print(
                            f"\n[UDP datagram from {peer[0]}:{peer[1]}]",
                            file=stderr,
                        )
                    else:
                        data = session.receive()
                        if session.transport == "tcp" and data == b"":
                            return
                        if session.transport == "udp" and session.connected:
                            datagrams_received += 1
                    if data:
                        try:
                            stdout.write(data)
                            stdout.flush()
                        except BrokenPipeError:
                            return
                    if (
                        session.transport == "udp"
                        and session.connected
                        and not stdin_open
                        and datagrams_received >= datagrams_sent
                    ):
                        return
                elif key.data == "stdin" and stdin_open:
                    try:
                        data = os.read(stdin.fileno(), 4096)
                    except OSError as exc:
                        raise InteractiveIOError(f"stdin read failed: {exc}") from exc
                    if not data:
                        selector.unregister(stdin.fileno())
                        stdin_open = False
                        if session.transport == "tcp":
                            session.shutdown_write()
                        elif not session.connected:
                            return
                        elif datagrams_sent == 0 or datagrams_received >= datagrams_sent:
                            return
                    else:
                        if (
                            session.transport == "udp"
                            and not session.connected
                            and session.remote_endpoint is None
                        ):
                            raise PeerUnavailableError(
                                "wait for a UDP datagram before typing a reply"
                            )
                        session.send(data)
                        if session.transport == "udp" and session.connected:
                            datagrams_sent += 1
    except OSError as exc:
        raise NetworkError(f"interactive bridge failed: {exc}") from exc
    finally:
        selector.close()
