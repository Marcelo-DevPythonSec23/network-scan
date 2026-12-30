"""Handler do comando ``profiles`` (EVO-015 Etapa I)."""

from __future__ import annotations

from knowledge.repository import BuiltinProfileError
from knowledge.database import KnowledgeDatabase
from knowledge.repository import PortRepository
from knowledge.repository import ProfileNotFoundError
import argparse
from knowledge.database import builtin_profile_names
from CLI.engine import safe_terminal_text
import sqlite3
import sys




def _print_unknown_profile(name: str) -> int:
    print(f"error: unknown profile {name!r}", file=sys.stderr)
    return 2




def run_profiles(args: argparse.Namespace) -> int:
    """List, inspect or edit local port profiles."""
    action = args.profile_action
    try:
        with KnowledgeDatabase() as database:
            repository = PortRepository(database)
            if action == "list":
                for name in repository.get_profiles():
                    tcp = len(repository.get_ports(name, "tcp"))
                    udp = len(repository.get_ports(name, "udp"))
                    print(f"{safe_terminal_text(name)}: {tcp} tcp, {udp} udp")
                return 0

            if action == "show":
                if not repository.profile_exists(args.name):
                    return _print_unknown_profile(args.name)
                print(f"profile: {safe_terminal_text(args.name)}")
                for protocol in ("tcp", "udp"):
                    ports = repository.get_ports(args.name, protocol)
                    rendered = ", ".join(str(port) for port in ports) or "(none)"
                    print(f"{protocol}: {rendered}")
                return 0

            if action == "create":
                if repository.create_profile(args.name):
                    print(f"profile {args.name!r} created")
                    return 0
                print(f"error: profile {args.name!r} already exists", file=sys.stderr)
                return 1

            if action == "delete":
                if args.name in builtin_profile_names():
                    print(
                        f"error: built-in profile {args.name!r} cannot be deleted",
                        file=sys.stderr,
                    )
                    return 2
                if repository.delete_profile(args.name):
                    print(f"profile {args.name!r} deleted")
                    return 0
                return _print_unknown_profile(args.name)

            if action in {"add", "remove"}:
                if not repository.profile_exists(args.name):
                    return _print_unknown_profile(args.name)
                if action == "add":
                    if repository.add_profile_port(
                        args.name, args.protocol, args.port
                    ):
                        print(
                            f"port {args.port}/{args.protocol} added to profile "
                            f"{args.name!r}"
                        )
                        return 0
                    print(
                        f"error: port {args.port}/{args.protocol} already present "
                        f"in profile {args.name!r}",
                        file=sys.stderr,
                    )
                    return 1

                if repository.remove_profile_port(
                    args.name, args.protocol, args.port
                ):
                    print(
                        f"port {args.port}/{args.protocol} removed from profile "
                        f"{args.name!r}"
                    )
                    return 0
                print(
                    f"error: port {args.port}/{args.protocol} is not present in "
                    f"profile {args.name!r}",
                    file=sys.stderr,
                )
                return 1

            print(
                f"error: unsupported profiles action {action!r}", file=sys.stderr
            )
            return 2
    except BuiltinProfileError as exc:
        print(
            f"error: built-in profile {str(exc)!r} cannot be deleted",
            file=sys.stderr,
        )
        return 2
    except ProfileNotFoundError as exc:
        return _print_unknown_profile(str(exc))
    except (OSError, sqlite3.Error, ValueError) as exc:
        print(
            f"error: could not access local profile knowledge: {exc}",
            file=sys.stderr,
        )
        return 2
