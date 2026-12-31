"""Dissector TLS: registros, handshake visível e alertas.

Separa o que o cliente *anunciou*, o que o servidor *selecionou* e o que foi
*negociado* — isto é, selecionado em um handshake que comprovadamente avançou.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from traffic.dissect.base import Binding, DecodeError, Message, StreamDissector, clean
from traffic.dissect.x509 import parse_certificate

if TYPE_CHECKING:
    from traffic.dissect.stream import Conversation, StreamSide

VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2",
            0x0304: "TLS 1.3"}
RECORDS = {20: "change_cipher_spec", 21: "alert", 22: "handshake", 23: "application_data",
           24: "heartbeat"}
HANDSHAKES = {0: "hello_request", 1: "client_hello", 2: "server_hello", 4: "new_session_ticket",
              5: "end_of_early_data", 8: "encrypted_extensions", 11: "certificate",
              12: "server_key_exchange", 13: "certificate_request", 14: "server_hello_done",
              15: "certificate_verify", 16: "client_key_exchange", 20: "finished",
              22: "certificate_status", 24: "key_update"}
ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
          21: "decryption_failed", 22: "record_overflow", 40: "handshake_failure",
          41: "no_certificate", 42: "bad_certificate", 43: "unsupported_certificate",
          44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown",
          47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied", 50: "decode_error",
          51: "decrypt_error", 70: "protocol_version", 71: "insufficient_security",
          80: "internal_error", 86: "inappropriate_fallback", 90: "user_canceled",
          100: "no_renegotiation", 109: "missing_extension", 110: "unsupported_extension",
          112: "unrecognized_name", 113: "bad_certificate_status_response",
          115: "unknown_psk_identity", 116: "certificate_required",
          120: "no_application_protocol"}
CERTIFICATE_ALERTS = frozenset({41, 42, 43, 44, 45, 46, 48, 113, 116})
CIPHERS = {
    0x0004: "TLS_RSA_WITH_RC4_128_MD5", 0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", 0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", 0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256", 0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
    0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", 0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384", 0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", 0x00FF: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256", 0x1304: "TLS_AES_128_CCM_SHA256",
    0x5600: "TLS_FALLBACK_SCSV", 0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", 0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
}
GROUPS = {23: "secp256r1", 24: "secp384r1", 25: "secp521r1", 29: "x25519", 30: "x448",
          256: "ffdhe2048", 257: "ffdhe3072", 258: "ffdhe4096", 4588: "X25519MLKEM768"}
_RETRY = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
_MAX_RECORD = 16384 + 2048
_MAX_HANDSHAKE = 1 << 20


def is_grease(value: int) -> bool:
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF


def version_name(value: int) -> str:
    return VERSIONS.get(value, f"0x{value:04x}")


def cipher_name(value: int) -> str:
    return CIPHERS.get(value, f"0x{value:04x}")


class _Reader:
    """Cursor com verificação de limites sobre uma mensagem de handshake."""

    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def take(self, size: int) -> bytes:
        value = self.data[self.at : self.at + size]
        if len(value) < size:
            raise DecodeError("campo TLS incompleto")
        self.at += size
        return value

    def number(self, size: int) -> int:
        return int.from_bytes(self.take(size), "big")

    def vector(self, prefix: int) -> bytes:
        return self.take(self.number(prefix))

    @property
    def left(self) -> int:
        return len(self.data) - self.at


def _numbers(raw: bytes) -> list[int]:
    if len(raw) % 2:
        raise DecodeError("lista TLS de tamanho ímpar")
    return [value for (value,) in struct.iter_unpack(">H", raw)]


def _extensions(reader: _Reader) -> dict[int, bytes]:
    found: dict[int, bytes] = {}
    if reader.left:
        inner = _Reader(reader.vector(2))
        while inner.left:
            kind = inner.number(2)
            found[kind] = inner.vector(2)
    return found


def _alpn(raw: bytes) -> list[str]:
    reader, names = _Reader(_Reader(raw).vector(2)), []
    while reader.left:
        names.append(reader.vector(1).decode("ascii", "backslashreplace"))
    return names


def parse_client_hello(body: bytes) -> dict:
    reader = _Reader(body)
    legacy, rand, session = reader.number(2), reader.take(32), reader.vector(1)
    ciphers = _numbers(reader.vector(2))
    reader.vector(1)
    extensions = _extensions(reader)
    versions = _numbers(_Reader(extensions[43]).vector(1)) if 43 in extensions else [legacy]
    server_name = None
    if extensions.get(0):
        names = _Reader(_Reader(extensions[0]).vector(2))
        while names.left:
            kind, value = names.number(1), names.vector(2)
            if kind == 0:
                server_name = value.decode("ascii", "backslashreplace")
                break
    groups = _numbers(_Reader(extensions[10]).vector(2)) if 10 in extensions else []
    return {
        "legacy_version": version_name(legacy), "random": rand.hex(), "session_id": session.hex(),
        "offered_versions": [version_name(item) for item in versions if not is_grease(item)],
        "offered_ciphers": [cipher_name(item) for item in ciphers if not is_grease(item)],
        "server_name": server_name, "alpn": _alpn(extensions[16]) if 16 in extensions else [],
        "groups": [GROUPS.get(item, f"0x{item:04x}") for item in groups if not is_grease(item)],
        "session_ticket": bool(extensions.get(35)), "pre_shared_key": 41 in extensions,
        "early_data": 42 in extensions, "encrypted_client_hello": 0xFE0D in extensions,
        "extensions": [item for item in extensions if not is_grease(item)],
    }


def parse_server_hello(body: bytes) -> dict:
    reader = _Reader(body)
    legacy, rand, session = reader.number(2), reader.take(32), reader.vector(1)
    cipher = reader.number(2)
    reader.take(1)
    extensions = _extensions(reader)
    version = _Reader(extensions[43]).number(2) if 43 in extensions else legacy
    names = _alpn(extensions[16]) if 16 in extensions else []
    group = _Reader(extensions[51]).number(2) if 51 in extensions else None
    return {
        "version": version_name(version), "random": rand.hex(), "session_id": session.hex(),
        "cipher": cipher_name(cipher), "alpn": names[0] if names else None,
        "group": None if group is None else GROUPS.get(group, f"0x{group:04x}"),
        "hello_retry_request": rand == _RETRY, "pre_shared_key": 41 in extensions,
        "extensions": list(extensions),
    }


def parse_certificates(body: bytes) -> tuple[list[dict], list[str]]:
    reader, found, errors = _Reader(_Reader(body).vector(3)), [], []
    while reader.left:
        der = reader.vector(3)
        try:
            found.append(parse_certificate(der))
        except (DecodeError, IndexError) as exc:
            errors.append(f"certificado {len(found)}: {exc}")
            found.append({"length": len(der), "undecoded": True})
    return found, errors


class Tls(StreamDissector):
    protocol = "tls"
    title = "Transport Layer Security"
    bindings = tuple(Binding("tcp.port", port) for port in (443, 465, 636, 853, 993, 995, 8443))
    requires = ("tcp",)
    fields = {
        "record_version": "versão do registro", "legacy_version": "versão legada anunciada",
        "random": "random", "session_id": "session ID", "offered_versions": "versões anunciadas",
        "offered_ciphers": "suítes anunciadas", "server_name": "SNI", "groups": "grupos anunciados",
        "alpn": "ALPN anunciado (cliente) ou selecionado (servidor)",
        "session_ticket": "ticket enviado", "pre_shared_key": "PSK oferecido ou aceito",
        "early_data": "0-RTT oferecido", "encrypted_client_hello": "ECH presente",
        "extensions": "números das extensões", "version": "versão selecionada",
        "cipher": "suíte selecionada", "group": "grupo selecionado",
        "hello_retry_request": "servidor pediu novo ClientHello", "certificates": "cadeia enviada",
        "level": "warning ou fatal", "description": "nome do alerta", "code": "código do alerta",
        "encrypted": "conteúdo cifrado", "records": "quantidade de registros",
        "bytes": "bytes cifrados", "handshake_type": "número da mensagem"}
    validations = ("comprimento e tipo dos registros", "vetores do handshake", "DER dos certificados")
    limitations = (
        "Não há descriptografia: em TLS 1.3 o certificado e os alertas ficam cifrados.",
        "Certificados são lidos, não validados contra uma cadeia de confiança.",
        "Suítes fora da tabela interna aparecem pelo número.")

    def matches(self, data: bytes) -> bool:
        return (len(data) >= 6 and data[0] == 22 and data[1] == 3 and data[2] <= 4
                and data[5] in (1, 2))

    def dissect_stream(self, conversation: "Conversation") -> list[Message]:
        messages: list[Message] = []
        for side in conversation.sides:
            messages += self._side(side)
        return messages

    def _side(self, side: "StreamSide") -> list[Message]:
        messages: list[Message] = []
        position, encrypted = 0, False
        pending, pending_start = bytearray(), 0
        data_start: int | None = None
        data_records = data_bytes = data_end = 0

        def flush_data() -> None:
            nonlocal data_start, data_records, data_bytes
            if data_start is not None:
                messages.append(side.message(
                    "tls", "application_data",
                    {"encrypted": True, "records": data_records, "bytes": data_bytes},
                    f"TLS dados cifrados: {data_records} registros, {data_bytes} B",
                    data_start, data_end))
            data_start, data_records, data_bytes = None, 0, 0

        def broken(kind: str, text: str) -> None:
            flush_data()
            messages.append(side.message("tls", kind, {}, f"TLS: {text}", position, side.end,
                                         complete=False, errors=[text]))

        if not side.result.start_known and side.end:
            header = side.read(0, 3)
            if len(header) < 3 or header[0] not in RECORDS or header[1] != 3:
                broken("incomplete", "início da conexão não capturado; registros sem alinhamento")
                return messages
        while position < side.end:
            header = side.read(position, 5)
            if len(header) < 5:
                broken("incomplete", "registro interrompido por lacuna ou fim da captura")
                return messages
            kind, version, length = struct.unpack(">BHH", header)
            if kind not in RECORDS or version >> 8 != 3 or length > _MAX_RECORD:
                broken("unrecognized", "bytes não reconhecidos como registro TLS")
                return messages
            end = position + 5 + length
            if kind == 23:
                # O conteúdo é opaco: uma lacuna aqui não impede de seguir adiante.
                if data_start is None:
                    data_start = position
                data_records, data_bytes, data_end = data_records + 1, data_bytes + length, end
                encrypted = True
                if end > side.end:
                    broken("incomplete", "último registro de dados incompleto")
                    return messages
                position = end
                continue
            flush_data()
            body = side.read(position + 5, length)
            if len(body) < length:
                broken("incomplete", f"registro {RECORDS[kind]} incompleto")
                return messages
            if kind == 20:
                messages.append(side.message("tls", "change_cipher_spec", {},
                                             "TLS ChangeCipherSpec", position, end))
                encrypted = True
            elif kind == 21:
                self._alert(side, messages, body, encrypted, position, end)
            elif kind == 22 and encrypted and not (
                    # Após um HelloRetryRequest, novos hellos seguem em texto claro.
                    length > 4 and body[0] in (1, 2)
                    and int.from_bytes(body[1:4], "big") == length - 4):
                messages.append(side.message(
                    "tls", "encrypted_handshake", {"encrypted": True, "bytes": length},
                    "TLS handshake cifrado", position, end))
            elif kind == 22:
                if not pending:
                    pending_start = position
                pending += body
                while len(pending) >= 4:
                    size = int.from_bytes(pending[1:4], "big")
                    if size > _MAX_HANDSHAKE:
                        broken("unrecognized", "mensagem de handshake com tamanho inválido")
                        return messages
                    if len(pending) < 4 + size:
                        break
                    self._handshake(side, messages, pending[0], bytes(pending[4 : 4 + size]),
                                    version, pending_start, end)
                    del pending[: 4 + size]
                    pending_start = position
            position = end
        flush_data()
        if pending:
            position = pending_start
            broken("incomplete", "mensagem de handshake incompleta")
        return messages

    @staticmethod
    def _alert(side: "StreamSide", messages: list[Message], body: bytes, encrypted: bool,
               start: int, end: int) -> None:
        if encrypted or len(body) != 2:
            messages.append(side.message(
                "tls", "alert", {"encrypted": True},
                "TLS alerta cifrado (tipo não observável)", start, end))
            return
        level = {1: "warning", 2: "fatal"}.get(body[0], str(body[0]))
        name = ALERTS.get(body[1], str(body[1]))
        messages.append(side.message(
            "tls", "alert", {"level": level, "description": name, "code": body[1],
                             "encrypted": False}, f"TLS alerta {level}: {name}", start, end))

    @staticmethod
    def _handshake(side: "StreamSide", messages: list[Message], kind: int, body: bytes,
                   version: int, start: int, end: int) -> None:
        name = HANDSHAKES.get(kind, f"handshake_{kind}")
        fields: dict = {"handshake_type": kind}
        errors: list[str] = []
        summary = f"TLS {name}"
        try:
            if kind == 1:
                fields.update(parse_client_hello(body), record_version=version_name(version))
                summary += f" SNI={fields['server_name'] or '-'} oferece " + "/".join(
                    fields["offered_versions"])
            elif kind == 2:
                fields.update(parse_server_hello(body), record_version=version_name(version))
                summary += (" (retry)" if fields["hello_retry_request"] else "")
                summary += f" seleciona {fields['version']} {fields['cipher']}"
            elif kind == 11:
                fields["certificates"], errors = parse_certificates(body)
                if fields["certificates"]:
                    summary += f" {fields['certificates'][0].get('subject', '?')}"
        except DecodeError as exc:
            errors.append(str(exc))
        messages.append(side.message("tls", name, fields, clean(summary), start, end,
                                     errors=errors))
