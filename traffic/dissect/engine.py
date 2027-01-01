"""Motor de dissecação: percorre as camadas e contém falhas de dissectors."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from traffic.dissect.base import (
    Binding, Context, DecodeError, Dissection, Dissector, Layer, Message, StreamDissector,
)
from traffic.dissect.core import CORE
from traffic.dissect.dns import Dns
from traffic.dissect.http import Http
from traffic.dissect.registry import Registry
from traffic.dissect.stream import Conversation
from traffic.dissect.tls import Tls
from traffic.pcap import PcapPacket, packet_linktype
from traffic.reassembly import TcpStream
from traffic.segments import ExtractionStats, IpDefragmenter

_MAX_LAYERS = 24


def default_registry() -> Registry:
    """Registro novo com os dissectors embutidos."""
    registry = Registry()
    for kind in (*CORE, Dns, Http, Tls):
        registry.register(kind())
    return registry


@dataclass
class DissectedPacket:
    index: int
    timestamp: float
    captured_length: int
    original_length: int
    layers: list[Layer] = field(default_factory=list)
    fragment_packets: tuple[int, ...] = ()

    def get(self, protocol: str) -> Layer | None:
        """Camada mais interna com esse protocolo."""
        for layer in reversed(self.layers):
            if layer.protocol == protocol:
                return layer
        return None

    @property
    def protocols(self) -> tuple[str, ...]:
        return tuple(layer.protocol for layer in self.layers)

    @property
    def ip(self) -> Layer | None:
        return next((layer for layer in reversed(self.layers)
                     if layer.protocol in ("ipv4", "ipv6")), None)

    @property
    def errors(self) -> list[str]:
        return [f"{layer.protocol}: {error}" for layer in self.layers for error in layer.errors]

    @property
    def summary(self) -> str:
        """Texto da camada mais alta que tem algo a dizer."""
        return next((layer.summary for layer in reversed(self.layers) if layer.summary), "")

    def endpoints(self) -> tuple[str, str]:
        ip, arp = self.ip, self.get("arp")
        if ip is not None and "src" in ip.fields:
            return ip.fields["src"], ip.fields["dst"]
        if arp is not None and "sender_ip" in arp.fields:
            return arp.fields["sender_ip"], arp.fields["target_ip"]
        link = self.get("ethernet")
        return (link.fields["src"], link.fields["dst"]) if link and link.fields else ("?", "?")

    def to_dict(self) -> dict:
        result: dict = {"protocols": list(self.protocols), "summary": self.summary,
                        "layers": [layer.to_dict() for layer in self.layers]}
        if self.fragment_packets:
            result["fragment_packets"] = list(self.fragment_packets)
        return result


class DissectionEngine:
    """Aplica os dissectors registrados a pacotes e a streams.

    Guarda apenas os fragmentos IP pendentes, com limite de tempo e quantidade.
    """

    def __init__(self, registry: Registry | None = None, *, defragment: bool = True) -> None:
        self.registry = registry or default_registry()
        self.stats = ExtractionStats()
        self._defragmenter = IpDefragmenter(self.stats) if defragment else None

    def dissect(self, packet: PcapPacket, linktype: int = 1) -> DissectedPacket:
        data = packet.data
        wire = max(packet.original_len, len(data))
        result = DissectedPacket(packet.index, packet.timestamp, len(data), wire)
        bindings: tuple[Binding, ...] = (Binding("link", packet_linktype(packet, linktype)),)
        offset = 0
        heuristics: str | None = None
        while data and bindings:
            if len(result.layers) >= _MAX_LAYERS:
                result.layers.append(Layer("data", {}, offset, len(data), errors=(
                    f"mais de {_MAX_LAYERS} camadas encapsuladas",)))
                break
            dissector = self.registry.find(bindings)
            if dissector is None and heuristics is not None:
                table = heuristics
                dissector = self.registry.heuristic(
                    data, lambda item: any(b.table == table for b in item.bindings))
            if dissector is None:
                result.layers.append(Layer("data", {}, offset, wire))
                break
            context = Context(packet.index, packet.timestamp, wire, tuple(result.layers),
                              bindings[0])
            layer, outcome = self._apply(dissector, data, context, offset)
            result.layers.append(layer)
            if outcome is None:
                break
            start = outcome.header_length
            wire = max(wire - start, 0)
            if outcome.payload_length is not None:
                wire = min(wire, max(outcome.payload_length, 0))
            data = data[start : start + wire]
            offset += start
            if outcome.fragment is not None:
                key, at, more = outcome.fragment
                if self._defragmenter is None or len(data) < wire:
                    break
                whole = self._defragmenter.add(key, at, more, data, packet.index,
                                               packet.timestamp)
                if whole is None:
                    break
                data, result.fragment_packets = whole
                wire, offset = len(data), 0
            bindings, heuristics = outcome.next, outcome.heuristics
        return result

    @staticmethod
    def _apply(dissector: Dissector, data: bytes, context: Context,
               offset: int) -> tuple[Layer, Dissection | None]:
        name = dissector.protocol
        try:
            outcome = dissector.dissect(data, context)
            header = outcome.header_length
            if not isinstance(outcome.fields, dict) or not 0 <= header <= len(data):
                raise TypeError("resultado de dissector inválido")
            errors = tuple(outcome.errors)
            unknown = outcome.fields.keys() - dissector.fields.keys()
            if unknown:
                errors += (f"campos não declarados: {', '.join(sorted(map(str, unknown)))}",)
            return Layer(name, outcome.fields, offset, header, outcome.summary, errors), outcome
        except (DecodeError, struct.error, IndexError) as exc:
            cut = len(data) < context.wire_length
            reason = f"cortado pela captura (snaplen): {exc}" if cut else f"malformado: {exc}"
        except Exception as exc:  # um dissector defeituoso não derruba a análise
            reason = f"falha interna do dissector: {type(exc).__name__}: {exc}"
        return Layer(name, {}, offset, len(data), errors=(reason,)), None

    def identify(self, conversation: Conversation) -> tuple[StreamDissector | None, str]:
        """Escolhe o dissector do stream e diz como: conteúdo, porta ou nenhum.

        O conteúdo prevalece sobre a porta declarada, mas não sobre ``decode_as``.
        """
        stream = conversation.stream
        ports = (Binding("tcp.port", stream.server[1]), Binding("tcp.port", stream.client[1]))
        forced = self.registry.forced(ports)
        if isinstance(forced, StreamDissector):
            return forced, "decode_as"
        for side in conversation.sides:
            head = side.read(0, 64)
            if head:
                found = self.registry.heuristic(
                    head, lambda item: isinstance(item, StreamDissector))
                if isinstance(found, StreamDissector):
                    return found, "content"
        # só a porta do servidor identifica o serviço por convenção; a porta do
        # cliente é efêmera e pode coincidir com uma porta conhecida por acaso.
        found = self.registry.find((Binding("tcp.port", stream.server[1]),))
        if isinstance(found, StreamDissector) and any(side.end for side in conversation.sides):
            return found, "port"
        return None, "unknown"

    def dissect_stream(self, stream: TcpStream) -> "ApplicationData":
        conversation = Conversation(stream)
        dissector, source = self.identify(conversation)
        if dissector is None:
            return ApplicationData(None, source, [])
        try:
            messages = dissector.dissect_stream(conversation)
            messages.sort(key=lambda item: (item.packets[-1] if item.packets else -1,
                                            item.direction, item.offset))
        except Exception as exc:
            return ApplicationData(dissector.protocol, source, [],
                                   f"{dissector.protocol}: {type(exc).__name__}: {exc}")
        # Porta conhecida com conteúdo irreconhecível não identifica o protocolo.
        if source == "port" and messages and all(
                item.kind == "unrecognized" for item in messages):
            return ApplicationData(None, "port_mismatch", messages, None, dissector.protocol)
        return ApplicationData(dissector.protocol, source, messages)

    def finish(self) -> None:
        if self._defragmenter is not None:
            self._defragmenter.finish()


@dataclass
class ApplicationData:
    """Mensagens de um stream e a origem da identificação do protocolo."""

    protocol: str | None
    source: str  # content | port | decode_as | port_mismatch | unknown
    messages: list[Message]
    error: str | None = None
    expected: str | None = None

    def to_dict(self) -> dict:
        return {"protocol": self.protocol, "identified_by": self.source, "error": self.error,
                "expected_by_port": self.expected,
                "messages": [message.to_dict() for message in self.messages]}
