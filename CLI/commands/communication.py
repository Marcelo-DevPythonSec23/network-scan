"""Handler do comando ``communication`` (EVO-015 Etapa I)."""

from __future__ import annotations

from network.errors import NetworkError
from network.server import accept_tcp_session
import argparse
from network.client import connect_tcp
from network.client import connect_udp
from network.interactive import interactive_bridge
import ipaddress
import sys
from network.server import tcp_listener
from network.server import udp_listener




def run_communication(args: argparse.Namespace) -> int:
    """Run one interactive communication mode and translate expected errors."""
    if args.command in {"listen", "udp-listen"}:
        bind_address = ipaddress.IPv4Address(args.bind_address)
        if not bind_address.is_loopback:
            print(
                "warning: binding to a non-loopback address exposes this "
                "listener to the network",
                file=sys.stderr,
            )
    connect_timeout = getattr(args, "connect_timeout", None) or args.timeout
    receive_timeout = getattr(args, "receive_timeout", None) or args.timeout
    try:
        if args.command == "connect":
            with connect_tcp(
                args.host,
                args.port,
                connect_timeout,
                source_address=args.source_address,
                source_port=args.source_port,
            ) as session:
                session.set_timeout(receive_timeout)
                print(
                    f"TCP connected to {session.remote_endpoint}; local {session.local_endpoint}",
                    file=sys.stderr,
                )
                interactive_bridge(session, receive_timeout)
        elif args.command == "listen":
            with tcp_listener(args.bind_address, args.port, connect_timeout) as listener:
                local = listener.getsockname()
                print(
                    f"TCP listener on {local[0]}:{local[1]}; waiting for one client",
                    file=sys.stderr,
                )
                with accept_tcp_session(listener, receive_timeout) as session:
                    print(f"TCP client {session.remote_endpoint}", file=sys.stderr)
                    interactive_bridge(session, receive_timeout)
        elif args.command == "udp-connect":
            with connect_udp(
                args.host,
                args.port,
                receive_timeout,
                source_address=args.source_address,
                source_port=args.source_port,
            ) as session:
                print(
                    f"UDP peer selected: {session.remote_endpoint}; local {session.local_endpoint} "
                    "(UDP has no connection handshake)",
                    file=sys.stderr,
                )
                interactive_bridge(session, receive_timeout)
        elif args.command == "udp-listen":
            with udp_listener(args.bind_address, args.port, receive_timeout) as session:
                print(
                    f"UDP listener on {session.local_endpoint[0]}:{session.local_endpoint[1]}",
                    file=sys.stderr,
                )
                interactive_bridge(session, receive_timeout)
        else:
            print(f"error: unsupported communication command {args.command}", file=sys.stderr)
            return 2
    except KeyboardInterrupt:
        print("\ncommunication interrupted", file=sys.stderr)
        return 130
    except NetworkError as exc:
        print(f"network error: {exc}", file=sys.stderr)
        return 1
    return 0
