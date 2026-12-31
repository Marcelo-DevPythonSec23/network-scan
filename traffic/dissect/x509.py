"""Leitura mínima de certificados X.509 (DER), somente para exibição.

Não valida assinaturas nem cadeias: isso exige uma loja de confiança e não pode
ser afirmado a partir da captura.
"""

from __future__ import annotations

import hashlib
import ipaddress
from datetime import datetime, timezone

from traffic.dissect.base import DecodeError

_NAMES = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O",
          "2.5.4.11": "OU", "1.2.840.113549.1.9.1": "emailAddress"}
_SAN = "2.5.29.17"
_BASIC = "2.5.29.19"


def _element(data: bytes, offset: int, end: int) -> tuple[int, int, int]:
    """Devolve ``(tag, início do conteúdo, fim do conteúdo)``."""
    if offset + 2 > end:
        raise DecodeError("elemento DER incompleto")
    tag, length = data[offset], data[offset + 1]
    start = offset + 2
    if length & 0x80:
        size = length & 0x7F
        if not 1 <= size <= 4 or start + size > end:
            raise DecodeError("comprimento DER inválido")
        length = int.from_bytes(data[start : start + size], "big")
        start += size
    if start + length > end:
        raise DecodeError("conteúdo DER ultrapassa o certificado")
    return tag, start, start + length


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    items = []
    while start < end:
        item = _element(data, start, end)
        items.append(item)
        start = item[2]
    return items


def _oid(raw: bytes) -> str:
    values, value = [], 0
    for byte in raw:
        value = value << 7 | byte & 0x7F
        if not byte & 0x80:
            values.append(value)
            value = 0
    if not values:
        raise DecodeError("OID vazio")
    first = min(values[0] // 40, 2)
    return ".".join(map(str, [first, values[0] - 40 * first, *values[1:]]))


def _name(data: bytes, start: int, end: int) -> str:
    parts = []
    for _, low, high in _children(data, start, end):
        for _, inner_low, inner_high in _children(data, low, high):
            pair = _children(data, inner_low, inner_high)
            if len(pair) != 2:
                raise DecodeError("atributo de nome X.509 inválido")
            kind = _oid(data[pair[0][1] : pair[0][2]])
            encoding = "utf-16-be" if pair[1][0] == 0x1E else "utf-8"
            value = data[pair[1][1] : pair[1][2]].decode(encoding, "replace")
            parts.append(f"{_NAMES.get(kind, kind)}={value}")
    return ", ".join(parts)


def _time(tag: int, raw: bytes) -> str:
    text = raw.decode("ascii", "replace")
    try:
        if tag == 0x17:
            # RFC 5280: anos 50 a 99 são do século XX.
            text = ("19" if int(text[:2]) >= 50 else "20") + text
        moment = datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise DecodeError("data X.509 inválida") from exc
    return moment.isoformat()


def parse_certificate(der: bytes) -> dict:
    """Campos de identificação e validade de um certificado."""
    result: dict = {"sha256": hashlib.sha256(der).hexdigest(), "length": len(der)}
    _, start, end = _element(der, 0, len(der))
    _, start, end = _element(der, start, end)  # tbsCertificate
    items = _children(der, start, end)
    if items and items[0][0] == 0xA0:
        items = items[1:]
    if len(items) < 6:
        raise DecodeError("tbsCertificate incompleto")
    serial, _, issuer, validity, subject, _ = items[:6]
    dates = _children(der, *validity[1:])
    if len(dates) != 2:
        raise DecodeError("validade X.509 inválida")
    result.update(
        serial=der[serial[1] : serial[2]].hex(), issuer=_name(der, *issuer[1:]),
        subject=_name(der, *subject[1:]),
        not_before=_time(dates[0][0], der[dates[0][1] : dates[0][2]]),
        not_after=_time(dates[1][0], der[dates[1][1] : dates[1][2]]),
        self_issued=der[issuer[1] : issuer[2]] == der[subject[1] : subject[2]],
        dns_names=[], ip_addresses=[], is_ca=False)
    for tag, low, high in items[6:]:
        if tag != 0xA3:
            continue
        for _, ext_low, ext_high in _children(der, *_element(der, low, high)[1:]):
            parts = _children(der, ext_low, ext_high)
            kind, value = _oid(der[parts[0][1] : parts[0][2]]), parts[-1]
            if kind == _SAN:
                for name_tag, name_low, name_high in _children(
                        der, *_element(der, value[1], value[2])[1:]):
                    raw = der[name_low:name_high]
                    if name_tag == 0x82:
                        result["dns_names"].append(raw.decode("ascii", "replace"))
                    elif name_tag == 0x87 and len(raw) in (4, 16):
                        result["ip_addresses"].append(str(ipaddress.ip_address(raw)))
            elif kind == _BASIC:
                flags = _children(der, *_element(der, value[1], value[2])[1:])
                result["is_ca"] = bool(flags and flags[0][0] == 1 and der[flags[0][1]])
    return result


def name_matches(host: str, certificate: dict) -> bool:
    """Compara o nome pedido com os nomes do certificado (RFC 6125)."""
    host = host.rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(host)) in certificate.get("ip_addresses", [])
    except ValueError:
        pass
    for pattern in certificate.get("dns_names", []):
        pattern = pattern.lower()
        if pattern == host:
            return True
        if pattern.startswith("*.") and host.partition(".")[2] == pattern[2:]:
            return True
    return False
