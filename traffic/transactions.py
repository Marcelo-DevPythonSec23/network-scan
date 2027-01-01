"""Correlação de mensagens em transações DNS e HTTP e em sessões TLS."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field

from traffic.dissect.base import Message
from traffic.dissect.x509 import name_matches
from traffic.reassembly import CLIENT_TO_SERVER, TcpStream

Endpoint = tuple[str, int]
# Respostas multicast (mDNS, LLMNR) não seguem o par consulta/resposta unicast.
_MULTICAST_PORTS = frozenset({5353, 5355})


def _endpoint(value: Endpoint) -> str:
    return f"[{value[0]}]:{value[1]}" if ":" in value[0] else f"{value[0]}:{value[1]}"


# -- DNS ------------------------------------------------------------------------


@dataclass
class DnsTransaction:
    """Uma consulta, suas repetições e a resposta observada."""

    client: Endpoint
    server: Endpoint
    transport: str
    ident: int
    name: str
    type: str
    query_time: float | None = None
    query_packets: list[int] = field(default_factory=list)
    last_query_time: float | None = None
    response_time: float | None = None
    response_packet: int | None = None
    rcode: str | None = None
    answers: list[dict] = field(default_factory=list)
    truncated: bool = False
    fallback: bool = False  # refeita por TCP após resposta truncada
    mismatched_ids: list[int] = field(default_factory=list)
    mismatch_packets: list[int] = field(default_factory=list)

    @property
    def latency(self) -> float | None:
        """Da última consulta à resposta: contar da primeira somaria o reenvio."""
        if self.response_time is None or self.last_query_time is None:
            return None
        return max(0.0, self.response_time - self.last_query_time)

    @property
    def packets(self) -> list[int]:
        tail = [] if self.response_packet is None else [self.response_packet]
        return self.query_packets + self.mismatch_packets + tail

    def to_dict(self) -> dict:
        return {
            "client": _endpoint(self.client), "server": _endpoint(self.server),
            "transport": self.transport, "id": self.ident, "name": self.name, "type": self.type,
            "query_time": self.query_time, "query_packets": self.query_packets,
            "response_time": self.response_time, "response_packet": self.response_packet,
            "latency_seconds": self.latency, "rcode": self.rcode, "answers": self.answers,
            "truncated": self.truncated, "tcp_fallback": self.fallback,
            "mismatched_ids": self.mismatched_ids,
        }


class DnsTracker:
    """Correlaciona consultas e respostas por endereços, porta e identificador."""

    def __init__(self, *, timeout: float = 5.0) -> None:
        self.timeout = timeout
        self._pending: OrderedDict[tuple, DnsTransaction] = OrderedDict()
        self._truncated: dict[tuple, float] = {}

    @property
    def pending(self) -> int:
        return len(self._pending)

    def feed(self, fields: dict, source: Endpoint, target: Endpoint, transport: str,
             packet: int, timestamp: float) -> list[DnsTransaction]:
        """Processa uma mensagem e devolve as transações concluídas por ela."""
        if "id" not in fields:
            return []
        # só a porta do servidor (quem responde) indica mDNS/LLMNR; a porta do
        # cliente é efêmera e pode coincidir com 5353/5355 por acaso.
        server_port = source[1] if fields["response"] else target[1]
        if server_port in _MULTICAST_PORTS:
            return []
        question = fields["questions"][0] if fields["questions"] else {"name": "?", "type": "?"}
        name, kind, ident = question["name"], question["type"], fields["id"]
        if not fields["response"]:
            key = (source, target, transport, ident, name.lower(), kind)
            entry = self._pending.get(key)
            done = []
            if entry is not None and timestamp - (entry.query_time or 0) > 10 * self.timeout:
                done.append(self._pending.pop(key))
                entry = None
            if entry is None:
                entry = self._pending[key] = DnsTransaction(
                    source, target, transport, ident, name, kind, timestamp)
                retry = (source[0], target[0], name.lower(), kind)
                if transport == "tcp" and timestamp - self._truncated.pop(retry, -1e18) < 30:
                    entry.fallback = True
            entry.query_packets.append(packet)
            entry.last_query_time = timestamp
            return done
        key = (target, source, transport, ident, name.lower(), kind)
        entry = self._pending.pop(key, None)
        if entry is None:
            similar = next((item for item in self._pending.values()
                            if (item.client, item.server, item.transport) == key[:3]
                            and item.name.lower() == key[4] and item.type == kind), None)
            if similar is not None:
                # Mesma pergunta e porta, outro identificador: a espera continua.
                similar.mismatched_ids.append(ident)
                similar.mismatch_packets.append(packet)
                return []
            entry = DnsTransaction(target, source, transport, ident, name, kind)
        entry.response_time, entry.response_packet = timestamp, packet
        entry.rcode = fields["rcode_name"] or str(fields["rcode"])
        entry.answers, entry.truncated = fields["answers"], fields["truncated"]
        if entry.truncated and transport == "udp":
            self._truncated[(target[0], source[0], name.lower(), kind)] = timestamp
        return [entry]

    def expire(self, now: float) -> list[DnsTransaction]:
        limit = 2 * self.timeout
        for key in [key for key, when in self._truncated.items() if now - when > 30]:
            del self._truncated[key]
        old = [key for key, item in self._pending.items()
               if now - (item.last_query_time or 0) > limit]
        return [self._pending.pop(key) for key in old]

    def finish(self) -> list[DnsTransaction]:
        items = list(self._pending.values())
        self._pending.clear()
        return items


# -- HTTP -----------------------------------------------------------------------


@dataclass
class HttpTransaction:
    """Requisição e resposta correspondente na ordem da conexão."""

    stream_id: int
    flow: str
    request: Message | None
    response: Message | None
    interim: list[Message] = field(default_factory=list)  # respostas 1xx

    @property
    def latency(self) -> float | None:
        """Fim da requisição ao primeiro byte da resposta definitiva."""
        if self.request is None or self.response is None:
            return None
        return max(0.0, self.response.start_time - self.request.end_time)

    @property
    def packets(self) -> list[int]:
        items = (self.request, *self.interim, self.response)
        return [index for item in items if item is not None for index in item.packets]

    def to_dict(self) -> dict:
        def brief(message: Message | None) -> dict | None:
            return None if message is None else message.to_dict()
        return {"stream_id": self.stream_id, "flow": self.flow, "latency_seconds": self.latency,
                "request": brief(self.request), "interim": [brief(m) for m in self.interim],
                "response": brief(self.response)}


def pair_http(stream: TcpStream, messages: list[Message]) -> list[HttpTransaction]:
    """Emparelha na ordem de cada sentido, o que cobre pipelining."""
    requests = [item for item in messages if item.kind == "request"]
    responses = [item for item in messages if item.kind == "response"]
    # Uma requisição perdida desloca todos os pares seguintes: só o tempo separa.
    lossy = any(item.kind in ("incomplete", "unrecognized") for item in messages)
    result: list[HttpTransaction] = []
    interim: list[Message] = []
    position = 0
    for response in responses:
        if response.fields["status"] < 200 and response.fields["status"] != 101:
            interim.append(response)
            continue
        request = None
        if position < len(requests):
            candidate = requests[position]
            if not lossy or candidate.start_time <= response.start_time:
                request = candidate
                position += 1
        result.append(HttpTransaction(stream.stream_id, stream.key, request, response, interim))
        interim = []
    for request in requests[position:]:
        result.append(HttpTransaction(stream.stream_id, stream.key, request, None, interim))
        interim = []
    return result


# -- TLS ------------------------------------------------------------------------


@dataclass
class TlsSession:
    """O que se observa de uma sessão TLS, sem descriptografia."""

    stream_id: int
    flow: str
    client_hello: Message | None = None
    server_hello: Message | None = None
    retried: bool = False
    certificates: list[dict] = field(default_factory=list)
    alerts: list[Message] = field(default_factory=list)
    state: str = "no_handshake"
    resumed: bool | None = None
    start_time: float | None = None
    established_time: float | None = None
    probable_encrypted_alert: Message | None = None
    packets: list[int] = field(default_factory=list)

    @property
    def server_name(self) -> str | None:
        return self.client_hello.fields.get("server_name") if self.client_hello else None

    @property
    def handshake_seconds(self) -> float | None:
        if self.start_time is None or self.established_time is None:
            return None
        return max(0.0, self.established_time - self.start_time)

    @property
    def offered(self) -> dict:
        fields = self.client_hello.fields if self.client_hello else {}
        return {"versions": fields.get("offered_versions", []),
                "ciphers": fields.get("offered_ciphers", []),
                "alpn": fields.get("alpn", []), "groups": fields.get("groups", [])}

    @property
    def selected(self) -> dict | None:
        """Escolha do servidor, mesmo que o handshake não tenha terminado."""
        fields = self.server_hello.fields if self.server_hello else {}
        if "version" not in fields:
            return None
        return {key: fields[key] for key in ("version", "cipher", "alpn", "group")}

    @property
    def negotiated(self) -> dict | None:
        """Só há negociação quando os dois lados avançaram para dados cifrados."""
        return self.selected if self.state == "established" else None

    def certificate_covers_name(self) -> bool | None:
        if not self.server_name or not self.certificates or "subject" not in self.certificates[0]:
            return None
        return name_matches(self.server_name, self.certificates[0])

    def to_dict(self) -> dict:
        return {
            "stream_id": self.stream_id, "flow": self.flow, "state": self.state,
            "server_name": self.server_name, "offered": self.offered, "selected": self.selected,
            "negotiated": self.negotiated, "hello_retry": self.retried, "resumed": self.resumed,
            "handshake_seconds": self.handshake_seconds, "certificates": self.certificates,
            "certificate_covers_name": self.certificate_covers_name(),
            "alerts": [item.to_dict() for item in self.alerts],
            "probable_encrypted_alert": self.probable_encrypted_alert is not None,
            "packets": self.packets,
        }


def build_tls_session(stream: TcpStream, messages: list[Message]) -> TlsSession:
    session = TlsSession(stream.stream_id, stream.key)
    seen: dict[str, set[str]] = {"client": set(), "server": set()}
    first_data: Message | None = None
    last_protected = 0.0
    for item in messages:
        side = "client" if item.direction == CLIENT_TO_SERVER else "server"
        seen[side].add(item.kind)
        if item.kind != "application_data":
            session.packets += [index for index in item.packets if index not in session.packets]
        if item.kind == "client_hello":
            session.client_hello = item
            if session.start_time is None:
                session.start_time = item.start_time
        elif item.kind == "server_hello":
            if item.fields.get("hello_retry_request"):
                session.retried = True
            else:
                session.server_hello = item
        elif item.kind == "certificate" and side == "server":
            session.certificates = item.fields.get("certificates", [])
        elif item.kind == "alert":
            session.alerts.append(item)
        elif item.kind == "application_data" and side == "client" and first_data is None:
            first_data = item
        elif item.kind == "encrypted_handshake":
            last_protected = max(last_protected, item.end_time)
    selected = session.selected
    if session.client_hello is not None:
        session.state = "client_hello_only"
    if selected is None:
        if session.client_hello is None and seen["client"] | seen["server"]:
            session.state = "midstream"
        return session
    session.state = "server_hello_received"
    client, server = session.client_hello, session.server_hello
    assert server is not None
    if selected["version"] == "TLS 1.3":
        session.resumed = server.fields["pre_shared_key"]
        # O Finished do cliente cifrado ocupa ao menos 53 bytes; um alerta, 19.
        if first_data is not None:
            if first_data.fields["bytes"] >= 53:
                session.state, session.established_time = "established", first_data.start_time
            elif first_data.fields["records"] == 1:
                session.probable_encrypted_alert = first_data
    else:
        if client is not None:
            same = client.fields.get("session_id") == server.fields.get("session_id") != ""
            session.resumed = "certificate" not in seen["server"] and (
                same or client.fields.get("session_ticket", False)
                and "server_hello_done" not in seen["server"])
        if all({"change_cipher_spec", "encrypted_handshake"} <= kinds for kinds in seen.values()):
            session.state, session.established_time = "established", last_protected
    return session
