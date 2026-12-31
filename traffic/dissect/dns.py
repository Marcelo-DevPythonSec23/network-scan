"""Dissector DNS (UDP, TCP, mDNS e LLMNR)."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from traffic.dissect.base import (
    Binding, Context, DecodeError, Dissection, Message, StreamDissector, clean, need,
)
from traffic.dissect.core import ipv4, ipv6

if TYPE_CHECKING:
    from traffic.dissect.stream import Conversation

TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT",
         28: "AAAA", 29: "LOC", 33: "SRV", 35: "NAPTR", 39: "DNAME", 41: "OPT", 43: "DS",
         46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 50: "NSEC3", 52: "TLSA", 64: "SVCB",
         65: "HTTPS", 251: "IXFR", 252: "AXFR", 255: "ANY", 257: "CAA"}
CLASSES = {1: "IN", 3: "CH", 4: "HS", 254: "NONE", 255: "ANY"}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
          6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE", 16: "BADVERS"}
OPCODES = {0: "QUERY", 1: "IQUERY", 2: "STATUS", 4: "NOTIFY", 5: "UPDATE"}
_MAX_RECORDS = 4096


def read_name(data: bytes, offset: int) -> tuple[str, int]:
    """Lê um nome com compressão; ponteiros só podem apontar para trás."""
    labels: list[str] = []
    size, end, limit = 0, None, offset
    while True:
        if offset >= len(data):
            raise DecodeError("nome DNS ultrapassa a mensagem")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise DecodeError("ponteiro DNS incompleto")
            target = (length & 0x3F) << 8 | data[offset + 1]
            if end is None:
                end = offset + 2
            if target >= limit:
                raise DecodeError("ponteiro DNS não aponta para trás")
            offset = limit = target
            continue
        if length & 0xC0:
            raise DecodeError(f"rótulo DNS reservado: 0x{length:02x}")
        offset += 1
        if not length:
            break
        label = data[offset : offset + length]
        if len(label) < length:
            raise DecodeError("rótulo DNS incompleto")
        size += length + 1
        if size > 254:
            raise DecodeError("nome DNS maior que 255 bytes")
        labels.append("".join(
            chr(byte) if 0x21 <= byte < 0x7F and byte not in b'."\\' else f"\\{byte:03d}"
            for byte in label))
        offset += length
    return ".".join(labels) or ".", offset if end is None else end


def _strings(data: bytes) -> list[str]:
    values, position = [], 0
    while position < len(data):
        length = data[position]
        if position + 1 + length > len(data):
            raise DecodeError("texto TXT incompleto")
        values.append(data[position + 1 : position + 1 + length].decode("utf-8", "backslashreplace"))
        position += 1 + length
    return values


def _options(data: bytes) -> list[dict]:
    options, position = [], 0
    while position + 4 <= len(data):
        code, length = struct.unpack_from(">HH", data, position)
        options.append({"code": code, "data": data[position + 4 : position + 4 + length].hex()})
        position += 4 + length
    if position != len(data):
        raise DecodeError("opção EDNS incompleta")
    return options


def _record_data(data: bytes, start: int, length: int, kind: int) -> object:
    raw = data[start : start + length]
    if kind == 1 and length == 4:
        return ipv4(raw)
    if kind == 28 and length == 16:
        return ipv6(raw)
    if kind in (2, 5, 12, 39):
        return read_name(data, start)[0]
    if kind == 15 and length > 2:
        return {"preference": int.from_bytes(raw[:2], "big"),
                "exchange": read_name(data, start + 2)[0]}
    if kind == 16:
        return _strings(raw)
    if kind == 33 and length > 6:
        priority, weight, port = struct.unpack_from(">HHH", raw)
        return {"priority": priority, "weight": weight, "port": port,
                "target": read_name(data, start + 6)[0]}
    if kind == 6:
        primary, position = read_name(data, start)
        mailbox, position = read_name(data, position)
        need(data, position + 20, "registro SOA")
        serial, refresh, retry, expire, minimum = struct.unpack_from(">IIIII", data, position)
        return {"mname": primary, "rname": mailbox, "serial": serial, "refresh": refresh,
                "retry": retry, "expire": expire, "minimum": minimum}
    if kind == 257 and length > 2:
        tag = raw[2 : 2 + raw[1]]
        return {"flags": raw[0], "tag": tag.decode("ascii", "backslashreplace"),
                "value": raw[2 + raw[1] :].decode("ascii", "backslashreplace")}
    return {"hex": raw.hex()}


def parse_dns(data: bytes) -> tuple[dict, list[str]]:
    """Decodifica a mensagem; o que foi lido antes de um erro é preservado."""
    need(data, 12, "cabeçalho DNS")
    ident, flags, *counts = struct.unpack_from(">HHHHHH", data)
    rcode = flags & 15
    fields: dict = {
        "id": ident, "response": bool(flags & 0x8000), "opcode": flags >> 11 & 15,
        "opcode_name": OPCODES.get(flags >> 11 & 15), "authoritative": bool(flags & 0x400),
        "truncated": bool(flags & 0x200), "recursion_desired": bool(flags & 0x100),
        "recursion_available": bool(flags & 0x80), "authentic_data": bool(flags & 0x20),
        "checking_disabled": bool(flags & 0x10), "rcode": rcode,
        "counts": dict(zip(("questions", "answers", "authority", "additional"), counts)),
        "questions": [], "answers": [], "authority": [], "additional": [],
    }
    errors: list[str] = []
    position = 12
    try:
        if sum(counts) > _MAX_RECORDS:
            raise DecodeError(f"{sum(counts)} registros declarados")
        for _ in range(counts[0]):
            name, position = read_name(data, position)
            need(data, position + 4, "pergunta DNS")
            kind, klass = struct.unpack_from(">HH", data, position)
            position += 4
            fields["questions"].append({
                "name": name, "type": TYPES.get(kind, f"TYPE{kind}"),
                # Em mDNS o bit alto pede resposta unicast.
                "class": CLASSES.get(klass & 0x7FFF, klass)})
        for section, count in zip(("answers", "authority", "additional"), counts[1:]):
            for _ in range(count):
                name, position = read_name(data, position)
                need(data, position + 10, "registro DNS")
                kind, klass, ttl, length = struct.unpack_from(">HHIH", data, position)
                position += 10
                need(data, position + length, "dados do registro DNS")
                record: dict = {"name": name, "type": TYPES.get(kind, f"TYPE{kind}")}
                if kind == 41:
                    rcode |= ttl >> 24 << 4
                    fields["edns"] = {
                        "udp_size": klass, "version": ttl >> 16 & 0xFF,
                        "dnssec_ok": bool(ttl & 0x8000),
                        "options": _options(data[position : position + length])}
                else:
                    record.update({"class": CLASSES.get(klass & 0x7FFF, klass), "ttl": ttl})
                    try:
                        record["data"] = _record_data(data, position, length, kind)
                    except (DecodeError, struct.error, IndexError) as exc:
                        errors.append(f"registro {record['type']} de {name}: {exc}")
                        record["data"] = {"hex": data[position : position + length].hex()}
                    fields[section].append(record)
                position += length
        if position < len(data):
            errors.append(f"{len(data) - position} bytes após o fim da mensagem")
    except DecodeError as exc:
        errors.append(str(exc))
    fields["rcode"], fields["rcode_name"] = rcode, RCODES.get(rcode)
    return fields, errors


def summarize(fields: dict) -> str:
    question = fields["questions"][0] if fields["questions"] else {"name": "?", "type": "?"}
    text = f"DNS {'resposta' if fields['response'] else 'consulta'} id=0x{fields['id']:04x} "
    text += f"{question['type']} {question['name']}"
    if fields["response"]:
        answers = [clean(item["data"], 60) for item in fields["answers"][:3]]
        text += f" {fields['rcode_name'] or fields['rcode']}"
        if answers:
            text += " → " + ", ".join(answers)
            if len(fields["answers"]) > 3:
                text += f" (+{len(fields['answers']) - 3})"
    return clean(text, 300)


class Dns(StreamDissector):
    protocol = "dns"
    title = "Domain Name System"
    bindings = (Binding("udp.port", 53), Binding("udp.port", 5353), Binding("udp.port", 5355),
                Binding("tcp.port", 53), Binding("tcp.port", 5355))
    requires = ("udp", "tcp")
    fields = {"id": "identificador da transação", "response": "resposta (QR)", "opcode": "operação",
              "opcode_name": "nome da operação", "authoritative": "AA", "truncated": "TC",
              "recursion_desired": "RD", "recursion_available": "RA", "authentic_data": "AD",
              "checking_disabled": "CD", "rcode": "código, com extensão EDNS",
              "rcode_name": "nome do código", "counts": "contagens declaradas",
              "questions": "seção question", "answers": "seção answer",
              "authority": "seção authority", "additional": "seção additional",
              "edns": "OPT: tamanho UDP, versão, DO e opções"}
    validations = ("ponteiros de compressão", "limites de rótulos e registros", "sobras")
    limitations = ("DNSSEC, SVCB/HTTPS e NAPTR são exibidos em hexadecimal.",
                   "DoT, DoH e DoQ são cifrados e não aparecem como DNS.")

    def dissect(self, data: bytes, context: Context) -> Dissection:
        fields, errors = parse_dns(data)
        return Dissection(fields, summarize(fields), len(data), 0, errors=tuple(errors))

    def dissect_stream(self, conversation: "Conversation") -> list[Message]:
        messages = []
        for side in conversation.sides:
            if not side.result.start_known and side.end:
                # Sem o início não há como localizar os prefixos de comprimento.
                messages.append(side.message(
                    "dns", "incomplete", {}, "DNS/TCP sem o início da conexão", 0, side.end,
                    complete=False, errors=["enquadramento DNS/TCP desconhecido"]))
                continue
            position = 0
            while position < side.end:
                prefix = side.read(position, 2)
                length = int.from_bytes(prefix, "big") if len(prefix) == 2 else None
                body = side.read(position + 2, length) if length is not None else b""
                if length is None or len(body) < length:
                    messages.append(side.message(
                        "dns", "incomplete", {}, "DNS/TCP incompleto", position,
                        min(side.end, position + 2 + (length or 0)), complete=False,
                        errors=["mensagem DNS/TCP incompleta ou com lacuna"]))
                    break
                try:
                    fields, errors = parse_dns(body)
                except DecodeError as exc:
                    messages.append(side.message(
                        "dns", "malformed", {}, "DNS malformado", position,
                        position + 2 + length, errors=[str(exc)]))
                    break
                messages.append(side.message(
                    "dns", "response" if fields["response"] else "query", fields,
                    summarize(fields), position, position + 2 + length, errors=errors))
                position += 2 + length
        return messages
