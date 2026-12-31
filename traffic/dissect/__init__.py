"""Dissecação modular de protocolos.

Para acrescentar um protocolo, implemente :class:`Dissector` (datagramas) ou
:class:`StreamDissector` (sobre TCP) e registre-o em um :class:`Registry`.
"""

from traffic.dissect.base import (
    Binding, Context, DecodeError, Dissection, Dissector, Layer, Message, StreamDissector,
)
from traffic.dissect.engine import (
    ApplicationData, DissectedPacket, DissectionEngine, default_registry,
)
from traffic.dissect.registry import PluginError, Registry

__all__ = [
    "ApplicationData", "Binding", "Context", "DecodeError", "DissectedPacket", "Dissection",
    "DissectionEngine", "Dissector", "Layer", "Message", "PluginError", "Registry",
    "StreamDissector", "default_registry",
]
