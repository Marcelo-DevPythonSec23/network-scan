"""Handlers de ``knowledge`` e atualizacao local (EVO-015 Etapa I)."""

from __future__ import annotations

import logging
from knowledge.database import KnowledgeDatabase
from knowledge.api import KnowledgeSourceError
from knowledge.repository import PortRepository
import argparse
from knowledge.api import fetch_iana_ports
from CLI.engine import safe_terminal_text
import sqlite3
import sys

logger = logging.getLogger(__name__)




def update_knowledge() -> int:
    logger.info("port knowledge update started")
    try:
        entries = fetch_iana_ports()
        with KnowledgeDatabase() as database:
            count = PortRepository(database).replace_iana_entries(entries)
    except (KnowledgeSourceError, OSError, sqlite3.Error, ValueError) as exc:
        logger.error("port knowledge update failed: %s", exc)
        print(f"error: could not update local port knowledge: {exc}", file=sys.stderr)
        return 2

    logger.info("port knowledge update completed: %d records", count)
    print(f"Updated local port knowledge with {count} IANA entries.")
    return 0




def run_knowledge(args: argparse.Namespace) -> int:
    """Inspect local service/port records without treating them as live evidence."""
    try:
        with KnowledgeDatabase() as database:
            entries = PortRepository(database).get_port_knowledge(
                args.port, args.protocol
            )
    except (OSError, sqlite3.Error, ValueError) as exc:
        print(
            f"error: could not read local port knowledge: {exc}", file=sys.stderr
        )
        return 2

    if not entries:
        print(f"no local records for {args.port}/{args.protocol}")
        return 0
    print(f"{args.port}/{args.protocol}:")
    for entry in entries:
        service = safe_terminal_text(entry.service)
        detail = (
            f" - {safe_terminal_text(entry.description)}"
            if entry.description
            else ""
        )
        print(f"  {service}{detail}")
    return 0
