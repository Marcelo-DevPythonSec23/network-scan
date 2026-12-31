"""Contratos dos dissectors: declaração, resultado e contexto.

Um dissector transforma bytes em campos nomeados. Ele nunca imprime, nunca
acessa a rede e nunca decide o que é uma ameaça. Entrada inválida é sinalizada
com :class:`DecodeError`; qualquer outra exceção é contida pelo motor.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Mapping, NamedTuple

if TYPE_CHECKING:
    from traffic.dissect.stream import Conversation

# Tabelas de despacho: de onde vem a chave que escolhe o próximo dissector.
TABLES = ("link", "ethertype", "ip.proto", "tcp.port", "udp.port", "sctp.port")


class DecodeError(ValueError):
    """Os bytes não obedecem ao formato do protocolo."""


class Binding(NamedTuple):
    """Entrada de uma tabela de despacho, como ``("udp.port", 53)``."""

    table: str
    key: int


class Fragment(NamedTuple):
    """Pedido de remontagem de um datagrama IP fragmentado."""

    key: tuple
    offset: int
    more: bool


@dataclass(frozen=True)
class Context:
    """O que o dissector pode saber além dos próprios bytes."""

    packet_index: int
    timestamp: float
    wire_length: int  # tamanho no fio desta camada; maior que os bytes se houve corte
    layers: tuple["Layer", ...] = ()
    binding: Binding | None = None  # entrada da tabela que selecionou o dissector

    def parent(self, protocol: str) -> "Layer | None":
        for layer in reversed(self.layers):
            if layer.protocol == protocol:
                return layer
        return None


@dataclass
class Dissection:
    """Resultado de um dissector de pacote."""

    fields: dict
    summary: str = ""
    header_length: int = 0
    payload_length: int | None = None  # ``None``: tudo o que vem após o cabeçalho
    next: tuple[Binding, ...] = ()
    heuristics: str | None = None  # tabela cujas heurísticas podem ser tentadas
    fragment: Fragment | None = None
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class Layer:
    """Camada decodificada de um pacote."""

    protocol: str
    fields: dict
    offset: int  # posição no quadro; em datagramas remontados, no datagrama
    length: int
    summary: str = ""
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        result = {"protocol": self.protocol, "offset": self.offset, "length": self.length,
                  "fields": self.fields}
        if self.errors:
            result["errors"] = list(self.errors)
        return result


@dataclass
class Message:
    """Mensagem de aplicação extraída de um stream ou datagrama."""

    protocol: str
    kind: str
    direction: str  # client_to_server | server_to_client
    fields: dict
    summary: str
    start_time: float
    end_time: float
    packets: tuple[int, ...]  # primeiro e último pacote que contribuíram
    offset: int = 0
    length: int = 0
    complete: bool = True
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "protocol": self.protocol, "kind": self.kind, "direction": self.direction,
            "summary": self.summary, "complete": self.complete,
            "start_time": self.start_time, "end_time": self.end_time,
            "packets": list(self.packets), "stream_offset": self.offset,
            "length": self.length, "errors": list(self.errors), "fields": self.fields,
        }


class Dissector:
    """Classe base. Subclasses declaram os atributos e implementam ``dissect``."""

    protocol: str = ""
    title: str = ""
    bindings: tuple[Binding, ...] = ()
    requires: tuple[str, ...] = ()
    fields: Mapping[str, str] = {}
    validations: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()

    def matches(self, data: bytes) -> bool:
        """Heurística opcional, consultada quando nenhuma porta decide."""
        return False

    def dissect(self, data: bytes, context: Context) -> Dissection:
        raise NotImplementedError

    def describe(self) -> dict:
        return {
            "protocol": self.protocol, "title": self.title,
            "kind": "stream" if isinstance(self, StreamDissector) else "packet",
            "bindings": [{"table": item.table, "key": item.key} for item in self.bindings],
            "heuristic": type(self).matches is not Dissector.matches,
            "requires": list(self.requires), "fields": dict(self.fields),
            "validations": list(self.validations), "limitations": list(self.limitations),
        }


class StreamDissector(Dissector):
    """Dissector que lê os dois sentidos de uma conexão TCP já remontada."""

    def dissect(self, data: bytes, context: Context) -> Dissection:
        raise DecodeError(f"{self.protocol} só é decodificado sobre o stream remontado")

    def dissect_stream(self, conversation: "Conversation") -> list[Message]:
        raise NotImplementedError


def need(data: bytes, size: int, what: str) -> None:
    if len(data) < size:
        raise DecodeError(f"{what}: esperados {size} bytes, há {len(data)}")


def clean(value: object, limit: int = 200) -> str:
    """Texto de uma linha seguro para terminal, mesmo vindo da rede."""
    text = "".join(char if char.isprintable() else "." for char in str(value))
    return text if len(text) <= limit else text[: limit - 1] + "…"
