"""Command handlers for the Network Scanner CLI (EVO-015 Etapa I).

Each command handler lives in its own module and exposes a ``run_<command>``
function. The dispatcher in ``main.py`` maps a command name to its handler, so
the entry point only initializes, configures and forwards execution.
"""

