"""Dissector HTTP/1.x sobre o stream remontado."""

from __future__ import annotations

import hashlib
import re
from typing import TYPE_CHECKING

from traffic.dissect.base import Binding, Message, StreamDissector, clean

if TYPE_CHECKING:
    from traffic.dissect.stream import Conversation, StreamSide

_REQUEST = re.compile(rb"([!#$%&'*+\-.^_`|~0-9A-Za-z]{1,32}) (\S{1,65536}) HTTP/(\d\.\d)\r?\n")
_STATUS = re.compile(rb"HTTP/(\d\.\d) (\d{3})(?: ([^\r\n]*))?\r?\n")
_LINE_START = re.compile(rb"HTTP/\d|[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,32} ")
_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ",
            b"CONNECT ", b"TRACE ", b"HTTP/1.")
_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
_HEADER_LIMIT = 256 * 1024
_PREVIEW = 256
_HASH_LIMIT = 64 * 1024 * 1024


class _Body:
    """Extensão e conteúdo de um corpo, sem juntar o que não é contíguo."""

    def __init__(self) -> None:
        self.end = 0
        self.framing = "none"
        self.length = 0
        self.missing = 0
        self.parts: list[tuple[int, int]] = []
        self.complete = True
        self.lost = False  # o enquadramento se perdeu: a próxima mensagem é desconhecida
        self.errors: list[str] = []
        self.trailers: list[list[str]] = []


def _parse_headers(raw: bytes) -> tuple[list[list[str]], list[str]]:
    headers: list[list[str]] = []
    errors: list[str] = []
    for line in raw.replace(b"\r\n", b"\n").split(b"\n"):
        if not line:
            continue
        if line[:1] in b" \t" and headers:
            headers[-1][1] += " " + line.strip().decode("latin-1")
            errors.append("cabeçalho com continuação de linha obsoleta")
            continue
        name, separator, value = line.partition(b":")
        if not separator or not name or name != name.strip():
            errors.append(f"linha de cabeçalho inválida: {clean(line.decode('latin-1'), 60)}")
            continue
        headers.append([name.decode("latin-1"), value.strip().decode("latin-1")])
    return headers, errors


def _values(headers: list[list[str]], name: str) -> list[str]:
    return [value for key, value in headers if key.lower() == name]


def _tokens(headers: list[list[str]], name: str) -> list[str]:
    return [item.strip().lower() for value in _values(headers, name)
            for item in value.split(",") if item.strip()]


def _read_chunked(side: "StreamSide", start: int, body: _Body) -> None:
    body.framing = "chunked"
    position = start
    while True:
        line_end = side.find(b"\n", position, 1024)
        if line_end < 0:
            body.complete, body.lost, body.end = False, True, side.end
            if side.missing(position, position + 1024) == 0:
                body.errors.append("tamanho de chunk inválido")
            else:
                body.errors.append("corpo chunked incompleto")
            return
        text = side.read(position, line_end - position).split(b";")[0].strip()
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,16}", text):
            body.complete, body.lost, body.end = False, True, side.end
            body.errors.append("tamanho de chunk inválido")
            return
        size, position = int(text, 16), line_end + 1
        if size == 0:
            while True:
                line_end = side.find(b"\n", position, _HEADER_LIMIT)
                if line_end < 0:
                    body.complete, body.lost, body.end = False, True, side.end
                    body.errors.append("corpo chunked sem terminador")
                    return
                line = side.read(position, line_end - position).strip()
                position = line_end + 1
                if not line:
                    body.end = position
                    return
                body.trailers += _parse_headers(line)[0]
        body.parts.append((position, position + size))
        body.length += size
        body.missing += side.missing(position, position + size)
        position += size
        if position > side.end:
            body.complete, body.lost, body.end = False, True, side.end
            body.errors.append("corpo chunked incompleto")
            return
        separator = side.read(position, 2)
        position += 2 if separator == b"\r\n" else 1 if separator[:1] == b"\n" else 0
        if separator and separator[:1] not in (b"\r", b"\n"):
            body.complete, body.lost, body.end = False, True, side.end
            body.errors.append("chunk sem CRLF final")
            return


def _read_body(side: "StreamSide", start: int, headers: list[list[str]], *, response: bool,
               status: int, method: str) -> _Body:
    body = _Body()
    body.end = start
    encodings = _tokens(headers, "transfer-encoding")
    lengths = sorted(set(_tokens(headers, "content-length")))
    if encodings and lengths:
        body.errors.append("Content-Length e Transfer-Encoding presentes ao mesmo tempo")
    if len(lengths) > 1:
        body.errors.append(f"valores de Content-Length divergentes: {clean(', '.join(lengths))}")
    if response and (method == "HEAD" or status < 200 or status in (204, 304)
                     or (method == "CONNECT" and status < 300)):
        return body
    if encodings and encodings[-1] == "chunked":
        _read_chunked(side, start, body)
    elif lengths and not encodings and lengths[0].isascii() and lengths[0].isdigit() \
            and len(lengths[0]) <= 18:
        size = int(lengths[0])
        body.framing, body.length, body.end = "content-length", size, start + size
        if size:
            body.parts.append((start, start + size))
            body.missing = side.missing(start, start + size)
            if body.end > side.end:
                body.complete = False
                seen = max(side.end - start, 0)
                body.errors.append(f"Content-Length {size}, observados {seen}")
                body.end = side.end
    elif lengths and not encodings:
        body.errors.append("Content-Length inválido")
        body.complete, body.lost, body.end = False, True, side.end
    elif response:
        # RFC 9112 §6.3: sem delimitador, o corpo vai até o fechamento.
        body.framing, body.end, body.length = "close", side.end, side.end - start
        if body.length:
            body.parts.append((start, side.end))
            body.missing = side.missing(start, side.end)
        if not side.closed:
            body.complete = False
            body.errors.append("corpo delimitado pelo fechamento, que não foi capturado")
    elif encodings:
        body.errors.append("Transfer-Encoding sem chunked em requisição")
        body.complete, body.lost, body.end = False, True, side.end
    return body


def _describe_body(side: "StreamSide", body: _Body) -> dict:
    result: dict = {"framing": body.framing, "length": body.length,
                    "missing_bytes": body.missing}
    preview = b""
    for start, end in body.parts:
        preview += side.read(start, min(end - start, _PREVIEW - len(preview)))
        if len(preview) >= _PREVIEW or side.missing(start, end):
            break
    if preview:
        result["preview_hex"] = preview.hex()
    if body.length and not body.missing and body.complete and body.length <= _HASH_LIMIT:
        digest = hashlib.sha256()
        for start, end in body.parts:
            digest.update(side.read(start, end - start))
        result["sha256"] = digest.hexdigest()
    if body.trailers:
        result["trailers"] = body.trailers
    return result


class Http(StreamDissector):
    protocol = "http"
    title = "HTTP/1.0 e HTTP/1.1"
    bindings = tuple(Binding("tcp.port", port) for port in (80, 8080, 8000, 3128))
    requires = ("tcp",)
    fields = {"method": "método", "target": "alvo da requisição", "version": "versão",
              "status": "código de status", "reason": "frase do status", "headers": "cabeçalhos",
              "host": "Host", "content_type": "Content-Type", "cookies": "nomes de cookies",
              "keep_alive": "conexão persistente", "body": "enquadramento, tamanho e hash",
              "upgrade": "protocolo assumido após 101", "request_method": "método da requisição",
              "protocol": "protocolo identificado e não decodificado"}
    validations = ("linha inicial", "cabeçalhos", "Content-Length", "chunked",
                   "conflito entre Content-Length e Transfer-Encoding")
    limitations = ("HTTP/2 é identificado pelo prefácio, sem decodificar frames.",
                   "Corpos comprimidos não são descomprimidos.",
                   "WebSocket e túneis CONNECT são identificados, sem decodificar o conteúdo.")

    def matches(self, data: bytes) -> bool:
        return data.startswith(_METHODS) or data.startswith(b"PRI * HTTP/2")

    def dissect_stream(self, conversation: "Conversation") -> list[Message]:
        client, server = conversation.sides
        if client.read(0, len(_PREFACE)) == _PREFACE:
            return [client.message(
                "http", "http2", {"protocol": "h2c"},
                "HTTP/2 em texto claro (identificado, não decodificado)", 0, client.end)]
        methods: list[str] = []
        messages = self._side(client, methods, response=False)
        messages += self._side(server, methods, response=True)
        return messages

    def _side(self, side: "StreamSide", methods: list[str], *, response: bool) -> list[Message]:
        pattern = _STATUS if response else _REQUEST
        messages: list[Message] = []
        # Com início desconhecido, nada garante que o offset 0 abra uma mensagem.
        position: int | None = 0 if side.result.start_known else self._resync(side, 0, pattern)
        answered = 0
        while position is not None and position < side.end:
            while side.read(position, 2) == b"\r\n":  # CRLF tolerado entre mensagens
                position += 2
            if position >= side.end:
                break
            finish = side.find(b"\r\n\r\n", position, _HEADER_LIMIT)
            header_end = finish + 4 if finish >= 0 else -1
            head = side.read(position, header_end - position if finish >= 0 else 65536 + 64)
            match = pattern.match(head)
            if match is None or finish < 0:
                partial = match is not None or side.read(position, 1) == b""
                resumed = self._resync(side, position + 1, pattern)
                end = side.end if resumed is None else resumed
                messages.append(side.message(
                    "http", "incomplete" if partial else "unrecognized", {},
                    "HTTP incompleto" if partial else "bytes não reconhecidos como HTTP",
                    position, end, complete=False,
                    errors=["cabeçalho incompleto ou com lacuna" if partial
                            else "início de mensagem HTTP inválido"]))
                position = resumed
                continue
            headers, errors = _parse_headers(head[match.end() : -2])
            fields: dict = {"version": match[1 if response else 3].decode(), "headers": headers}
            method, status = "", 0
            if response:
                status = int(match[2])
                # Respostas 1xx antecedem a definitiva e não consomem requisição.
                method = methods[answered] if answered < len(methods) else ""
                fields.update(status=status, reason=(match[3] or b"").decode("latin-1"),
                              request_method=method or None)
                if status >= 200 or status == 101:
                    answered += 1
            else:
                method = match[1].decode()
                fields.update(method=method, target=match[2].decode("latin-1"))
                methods.append(method)
                hosts = _values(headers, "host")
                fields["host"] = hosts[0] if hosts else None
                if len(hosts) != 1 and fields["version"] == "1.1":
                    errors.append("HTTP/1.1 exige exatamente um cabeçalho Host")
            kinds = _values(headers, "content-type")
            if kinds:
                fields["content_type"] = kinds[0]
            cookies = _values(headers, "set-cookie" if response else "cookie")
            if cookies:
                fields["cookies"] = [
                    part.split("=", 1)[0].strip() for value in cookies
                    for part in (value.split(";")[:1] if response else value.split(";"))]
            connection = _tokens(headers, "connection")
            fields["keep_alive"] = ("close" not in connection if fields["version"] == "1.1"
                                    else "keep-alive" in connection)
            body = _read_body(side, header_end, headers, response=response, status=status,
                              method=method)
            fields["body"] = _describe_body(side, body)
            errors += body.errors
            if body.missing and body.complete:
                errors.append(f"{body.missing} bytes do corpo não capturados")
            tunnel = response and (status == 101 or (method == "CONNECT" and 200 <= status < 300))
            if tunnel:
                upgrade = _values(headers, "upgrade")
                fields["upgrade"] = upgrade[0] if upgrade else "tunnel"
            summary = (f"HTTP {status} {fields['reason']}" if response
                       else f"HTTP {method} {fields['target']}")
            if body.length:
                summary += f" ({body.length} B)"
            messages.append(side.message(
                "http", "response" if response else "request", fields, clean(summary),
                position, max(body.end, header_end),
                complete=body.complete and not body.missing, errors=errors))
            if tunnel or body.lost and not side.has_gaps:
                break
            if not response and method == "CONNECT":
                break  # o que segue pertence ao túnel
            if not response and _values(headers, "upgrade") and "upgrade" in connection:
                following = side.read(body.end, 64)
                if following and not _REQUEST.match(side.read(body.end, 65536)):
                    break
            position = (self._resync(side, header_end, pattern) if body.lost else body.end)
        return messages

    @staticmethod
    def _resync(side: "StreamSide", offset: int, pattern: re.Pattern[bytes]) -> int | None:
        """Próximo início de segmento que abre uma mensagem válida."""
        for start in side.segment_starts(offset):
            # Verificação barata antes da expressão completa.
            if start >= offset and _LINE_START.match(side.read(start, 40)) and pattern.match(side.read(start, 65536 + 64)):
                return start
        return None
