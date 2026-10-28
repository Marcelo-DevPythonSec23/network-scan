"""Terminal branding shown when a command begins execution."""

import sys
from typing import TextIO


BLUE = "\033[94m"
RESET = "\033[0m"

BANNER = """\
███╗   ██╗███████╗
████╗  ██║██╔════╝
██╔██╗ ██║███████╗
██║╚██╗██║╚════██║
██║ ╚████║███████║
╚═╝  ╚═══╝╚══════╝
   NETWORK SCANNER
by: Cyber Mr. M 
"""


def show_banner(stream: TextIO | None = None) -> None:
    """Print the banner to a stream, using blue only for terminals."""
    stream = stream or sys.stdout
    banner = BANNER.rstrip()
    if stream.isatty():
        print(f"{BLUE}{banner}{RESET}", file=stream)
    else:
        print(banner, file=stream)
