"""Dissectors das camadas de enlace, rede e transporte."""

from __future__ import annotations

import socket
import struct

from traffic.dissect.base import (
    Binding, Context, DecodeError, Dissection, Dissector, Fragment, need,
)
from traffic.segments import parse_tcp_options

ETHERTYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x8100: "VLAN", 0x88A8: "QinQ",
              0x9100: "QinQ", 0x88CC: "LLDP", 0x8863: "PPPoE", 0x8864: "PPPoE"}
IP_PROTOCOLS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6", 47: "GRE", 50: "ESP",
                51: "AH", 58: "ICMPv6", 89: "OSPF", 132: "SCTP"}
_EXTENSIONS = {0: "hop_by_hop", 43: "routing", 44: "fragment", 51: "authentication",
               60: "destination", 135: "mobility"}


def mac(value: bytes) -> str:
    return value.hex(":")


def ipv4(value: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET, value)


def ipv6(value: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET6, value)


def ones_complement_ok(data: bytes) -> bool:
    if len(data) % 2:
        data += b"\0"
    return int.from_bytes(data, "big") % 0xFFFF == 0


def checksum_status(data: bytes, context: Context, protocol: int) -> str:
    """``ok``, ``bad``, ``absent`` ou ``unverified`` (quadro cortado ou sem IP).

    Em pacotes enviados pela própria máquina, ``bad`` costuma ser só offload.
    """
    ip = context.layers[-1] if context.layers else None
    if ip is None or ip.protocol not in ("ipv4", "ipv6") or len(data) < context.wire_length:
        return "unverified"
    if ip.protocol == "ipv4":
        pseudo = (socket.inet_aton(ip.fields["src"]) + socket.inet_aton(ip.fields["dst"])
                  + struct.pack(">HH", protocol, len(data)))
    else:
        pseudo = (socket.inet_pton(socket.AF_INET6, ip.fields["src"])
                  + socket.inet_pton(socket.AF_INET6, ip.fields["dst"])
                  + struct.pack(">II", len(data), protocol))
    return "ok" if ones_complement_ok(pseudo + data) else "bad"


class Ethernet(Dissector):
    protocol = "ethernet"
    title = "Ethernet II / IEEE 802.3"
    bindings = (Binding("link", 1),)
    fields = {"dst": "MAC de destino", "src": "MAC de origem", "type": "EtherType",
              "type_name": "nome do EtherType", "length": "comprimento 802.3",
              "llc": "DSAP, SSAP e controle do cabeçalho LLC"}

    def dissect(self, data: bytes, context: Context) -> Dissection:
        need(data, 14, "cabeçalho Ethernet")
        kind = int.from_bytes(data[12:14], "big")
        fields: dict = {"dst": mac(data[:6]), "src": mac(data[6:12])}
        if kind < 1536:
            fields["length"] = kind
            if len(data) >= 17:
                fields["llc"] = {"dsap": data[14], "ssap": data[15], "control": data[16]}
                if data[14:17] == b"\xaa\xaa\x03" and len(data) >= 22:
                    # SNAP: o EtherType vem depois do OUI.
                    kind = int.from_bytes(data[20:22], "big")
                    fields.update(type=kind, type_name=ETHERTYPES.get(kind))
                    return Dissection(fields, f"{fields['src']} > {fields['dst']} SNAP", 22,
                                      max(fields["length"] - 8, 0),
                                      next=(Binding("ethertype", kind),))
            return Dissection(fields, f"{fields['src']} > {fields['dst']} 802.3", 14, kind)
        fields.update(type=kind, type_name=ETHERTYPES.get(kind))
        return Dissection(fields, f"{fields['src']} > {fields['dst']}", 14,
                          next=(Binding("ethertype", kind),))


class Vlan(Dissector):
    protocol = "vlan"
    title = "IEEE 802.1Q / 802.1ad (QinQ)"
    bindings = tuple(Binding("ethertype", key) for key in (0x8100, 0x88A8, 0x9100))
    requires = ("ethernet",)
    fields = {"id": "VLAN ID", "priority": "PCP", "drop_eligible": "DEI",
              "type": "EtherType interno"}

    def dissect(self, data: bytes, context: Context) -> Dissection:
        need(data, 4, "rótulo VLAN")
        control, kind = struct.unpack_from(">HH", data)
        return Dissection({"id": control & 0xFFF, "priority": control >> 13,
                           "drop_eligible": bool(control & 0x1000), "type": kind},
                          f"VLAN {control & 0xFFF}", 4, next=(Binding("ethertype", kind),))


class LinuxCooked(Dissector):
    protocol = "sll"
    title = "Linux cooked capture v1 e v2"
    bindings = (Binding("link", 113), Binding("link", 276))
    fields = {"packet_type": "sentido do pacote", "address": "endereço de enlace da origem",
              "type": "EtherType", "interface_index": "índice da interface (somente v2)"}
    _TYPES = {0: "incoming", 1: "broadcast", 2: "multicast", 3: "other_host", 4: "outgoing"}

    def dissect(self, data: bytes, context: Context) -> Dissection:
        if context.binding is not None and context.binding.key == 276:
            need(data, 20, "cabeçalho SLL2")
            kind, _, index, _, packet_type, size = struct.unpack_from(">HHIHBB", data)
            address, header = data[12 : 12 + min(size, 8)], 20
        else:
            need(data, 16, "cabeçalho SLL")
            packet_type, _, size = struct.unpack_from(">HHH", data)
            address, header, index = data[6 : 6 + min(size, 8)], 16, None
            kind = int.from_bytes(data[14:16], "big")
        fields: dict = {"packet_type": self._TYPES.get(packet_type, packet_type),
                        "address": mac(address), "type": kind}
        if index is not None:
            fields["interface_index"] = index
        return Dissection(fields, f"SLL {fields['packet_type']}", header,
                          next=(Binding("ethertype", kind),))


class Loopback(Dissector):
    protocol = "loopback"
    title = "BSD null/loopback"
    bindings = (Binding("link", 0), Binding("link", 108))
    fields = {"family": "família de endereços"}

    def dissect(self, data: bytes, context: Context) -> Dissection:
        need(data, 4, "cabeçalho loopback")
        little, big = (int.from_bytes(data[:4], order) for order in ("little", "big"))  # type: ignore[arg-type]
        family = little if little < 0x10000 else big
        kind = 0x0800 if family == 2 else 0x86DD if family in (10, 24, 28, 30) else None
        return Dissection({"family": family}, "loopback", 4,
                          next=() if kind is None else (Binding("ethertype", kind),))


class RawIp(Dissector):
    protocol = "raw"
    title = "IP sem cabeçalho de enlace"
    bindings = tuple(Binding("link", key) for key in (12, 14, 101, 228, 229))
    fields = {"version": "versão IP"}

    def dissect(self, data: bytes, context: Context) -> Dissection:
        need(data, 1, "pacote IP")
        version = data[0] >> 4
        if version not in (4, 6):
            raise DecodeError(f"versão IP inválida: {version}")
        return Dissection({"version": version}, "", 0,
                          next=(Binding("ethertype", 0x0800 if version == 4 else 0x86DD),))


class Arp(Dissector):
    protocol = "arp"
    title = "Address Resolution Protocol"
    bindings = (Binding("ethertype", 0x0806),)
    fields = {"operation": "request ou reply", "sender_mac": "MAC do emissor",
              "sender_ip": "IP do emissor", "target_mac": "MAC alvo", "target_ip": "IP alvo",
              "gratuitous": "anúncio do próprio endereço", "probe": "sondagem de conflito (RFC 5227)",
              "hardware_type": "tipo de hardware", "protocol_type": "tipo de protocolo"}
    validations = ("comprimentos de endereço",)
    limitations = ("Endereços só são interpretados em Ethernet/IPv4.",)
    _OPERATIONS = {1: "request", 2: "reply", 3: "rarp_request", 4: "rarp_reply"}

    def dissect(self, data: bytes, context: Context) -> Dissection:
        need(data, 8, "cabeçalho ARP")
        hardware, proto, hardware_len, proto_len, operation = struct.unpack_from(">HHBBH", data)
        need(data, 8 + 2 * (hardware_len + proto_len), "corpo ARP")
        fields: dict = {"hardware_type": hardware, "protocol_type": proto,
                        "operation": self._OPERATIONS.get(operation, operation)}
        size = 8 + 2 * (hardware_len + proto_len)
        if proto != 0x0800 or (hardware_len, proto_len) != (6, 4):
            return Dissection(fields, f"ARP {fields['operation']}", size, 0)
        sender, target = ipv4(data[14:18]), ipv4(data[24:28])
        fields.update(sender_mac=mac(data[8:14]), sender_ip=sender,
                      target_mac=mac(data[18:24]), target_ip=target,
                      gratuitous=sender == target, probe=sender == "0.0.0.0")
        text = (f"quem tem {target}? avise {sender}" if operation == 1
                else f"{sender} está em {fields['sender_mac']}")
        return Dissection(fields, f"ARP {text}", size, 0)


class IPv4(Dissector):
    protocol = "ipv4"
    title = "Internet Protocol versão 4"
    bindings = (Binding("ethertype", 0x0800), Binding("ip.proto", 4))
    fields = {"src": "origem", "dst": "destino", "protocol": "protocolo seguinte",
              "protocol_name": "nome do protocolo", "ttl": "TTL", "header_length": "IHL em bytes",
              "total_length": "comprimento total", "identification": "identificação",
              "dont_fragment": "DF", "more_fragments": "MF", "fragment_offset": "deslocamento em bytes",
              "dscp": "DSCP", "ecn": "ECN", "checksum": "ok ou bad", "options": "opções"}
    validations = ("IHL", "comprimento total", "checksum do cabeçalho", "opções")
    _OPTIONS = {7: "record_route", 68: "timestamp", 131: "loose_source_route",
                137: "strict_source_route", 148: "router_alert"}

    def _options(self, raw: bytes) -> tuple[list[dict], bool]:
        found: list[dict] = []
        position = 0
        while position < len(raw) and raw[position]:
            kind = raw[position]
            if kind == 1:
                position += 1
                continue
            length = raw[position + 1] if position + 1 < len(raw) else 0
            if length < 2 or position + length > len(raw):
                return found, True
            found.append({"type": kind, "name": self._OPTIONS.get(kind),
                          "data": raw[position + 2 : position + length].hex()})
            position += length
        return found, False

    def dissect(self, data: bytes, context: Context) -> Dissection:
        need(data, 20, "cabeçalho IPv4")
        if data[0] >> 4 != 4:
            raise DecodeError(f"versão {data[0] >> 4} em pacote IPv4")
        header = (data[0] & 15) * 4
        if header < 20:
            raise DecodeError(f"IHL inválido: {header} bytes")
        need(data, header, "cabeçalho IPv4 com opções")
        total, ident, fragment = struct.unpack_from(">HHH", data, 2)
        errors = []
        if 0 < total < header:
            raise DecodeError(f"comprimento total {total} menor que o cabeçalho")
        if total > context.wire_length:
            errors.append(f"comprimento total {total} excede o quadro ({context.wire_length})")
        protocol, offset, more = data[9], (fragment & 0x1FFF) * 8, bool(fragment & 0x2000)
        fields: dict = {
            "src": ipv4(data[12:16]), "dst": ipv4(data[16:20]), "protocol": protocol,
            "protocol_name": IP_PROTOCOLS.get(protocol), "ttl": data[8], "header_length": header,
            "total_length": total, "identification": ident, "dscp": data[1] >> 2,
            "ecn": data[1] & 3, "dont_fragment": bool(fragment & 0x4000), "more_fragments": more,
            "fragment_offset": offset,
            "checksum": "ok" if ones_complement_ok(data[:header]) else "bad",
        }
        if header > 20:
            fields["options"], malformed = self._options(data[20:header])
            if malformed:
                errors.append("opções IPv4 malformadas")
        return Dissection(
            fields, f"{fields['src']} > {fields['dst']}", header,
            total - header if total else None, next=(Binding("ip.proto", protocol),),
            fragment=Fragment((data[12:20], ident, protocol), offset, more)
            if more or offset else None, errors=tuple(errors))


class IPv6(Dissector):
    protocol = "ipv6"
    title = "Internet Protocol versão 6"
    bindings = (Binding("ethertype", 0x86DD), Binding("ip.proto", 41))
    fields = {"src": "origem", "dst": "destino", "protocol": "protocolo final",
              "protocol_name": "nome do protocolo", "hop_limit": "limite de saltos",
              "traffic_class": "classe de tráfego", "flow_label": "rótulo de fluxo",
              "payload_length": "comprimento do payload", "extensions": "cabeçalhos de extensão",
              "fragment_offset": "deslocamento em bytes", "more_fragments": "há mais fragmentos",
              "identification": "identificação do fragmento"}
    validations = ("comprimento do payload", "cadeia de cabeçalhos de extensão")
    limitations = ("Jumbogramas (RFC 2675) não são interpretados.",)

    def dissect(self, data: bytes, context: Context) -> Dissection:
        need(data, 40, "cabeçalho IPv6")
        first, payload, following, hops = struct.unpack_from(">IHBB", data)
        if first >> 28 != 6:
            raise DecodeError(f"versão {first >> 28} em pacote IPv6")
        errors = []
        if payload + 40 > context.wire_length:
            errors.append(f"payload declarado ({payload}) excede o quadro")
        fields: dict = {"src": ipv6(data[8:24]), "dst": ipv6(data[24:40]), "hop_limit": hops,
                        "traffic_class": first >> 20 & 0xFF, "flow_label": first & 0xFFFFF,
                        "payload_length": payload}
        position, extensions, fragment = 40, [], None
        while following in _EXTENSIONS:
            need(data, position + 8, "extensão IPv6")
            kind, following = following, data[position]
            extensions.append(_EXTENSIONS[kind])
            if kind == 44:
                word, ident = struct.unpack_from(">HI", data, position + 2)
                position += 8
                fields.update(fragment_offset=word & 0xFFF8, more_fragments=bool(word & 1),
                              identification=ident)
                if word & 0xFFF9:  # do contrário é um "fragmento atômico"
                    fragment = Fragment((data[8:40], ident, following), word & 0xFFF8,
                                        bool(word & 1))
                    break
            else:
                position += ((data[position + 1] + 2) * 4 if kind == 51
                             else (data[position + 1] + 1) * 8)
        fields.update(protocol=following, protocol_name=IP_PROTOCOLS.get(following),
                      extensions=extensions)
        if payload and position > 40 + payload:
            raise DecodeError("extensões IPv6 ultrapassam o payload")
        need(data, position, "extensões IPv6")
        return Dissection(fields, f"{fields['src']} > {fields['dst']}", position,
                          40 + payload - position if payload else None,
                          next=(Binding("ip.proto", following),), fragment=fragment,
                          errors=tuple(errors))


def _quoted(data: bytes) -> dict | None:
    """Cabeçalhos do pacote original citados em um erro ICMP."""
    if len(data) >= 20 and data[0] >> 4 == 4 and len(data) >= (data[0] & 15) * 4 >= 20:
        start, protocol = (data[0] & 15) * 4, data[9]
        quoted: dict = {"src": ipv4(data[12:16]), "dst": ipv4(data[16:20])}
    elif len(data) >= 40 and data[0] >> 4 == 6:
        start, protocol = 40, data[6]
        quoted = {"src": ipv6(data[8:24]), "dst": ipv6(data[24:40])}
    else:
        return None
    quoted.update(protocol=protocol, protocol_name=IP_PROTOCOLS.get(protocol))
    if protocol in (6, 17, 132) and len(data) >= start + 4:
        quoted["src_port"], quoted["dst_port"] = struct.unpack_from(">HH", data, start)
    return quoted


def _quoted_text(quoted: dict | None) -> str:
    if not quoted:
        return ""
    port = f":{quoted['dst_port']}" if "dst_port" in quoted else ""
    return f" ({quoted['protocol_name'] or quoted['protocol']} para {quoted['dst']}{port})"


class Icmp(Dissector):
    protocol = "icmp"
    title = "Internet Control Message Protocol"
    bindings = (Binding("ip.proto", 1),)
    requires = ("ipv4",)
    fields = {"type": "tipo", "code": "código", "name": "nome do tipo", "reason": "nome do código",
              "checksum": "ok, bad ou unverified", "identifier": "identificador do echo",
              "sequence": "sequência do echo", "mtu": "MTU do próximo salto",
              "gateway": "gateway do redirect", "original": "pacote que causou o erro"}
    validations = ("checksum",)
    _TYPES = {0: "echo_reply", 3: "destination_unreachable", 4: "source_quench", 5: "redirect",
              8: "echo_request", 9: "router_advertisement", 10: "router_solicitation",
              11: "time_exceeded", 12: "parameter_problem", 13: "timestamp_request",
              14: "timestamp_reply"}
    _CODES = {3: {0: "network", 1: "host", 2: "protocol", 3: "port", 4: "fragmentation_needed",
                  5: "source_route_failed", 6: "network_unknown", 7: "host_unknown",
                  9: "network_prohibited", 10: "host_prohibited", 13: "admin_prohibited"},
              11: {0: "ttl_in_transit", 1: "fragment_reassembly"},
              5: {0: "network", 1: "host"}}

    def dissect(self, data: bytes, context: Context) -> Dissection:
        need(data, 8, "cabeçalho ICMP")
        kind, code = data[0], data[1]
        name = self._TYPES.get(kind, f"type_{kind}")
        reason = self._CODES.get(kind, {}).get(code)
        fields: dict = {
            "type": kind, "code": code, "name": name, "reason": reason,
            "checksum": "unverified" if len(data) < context.wire_length
            else "ok" if ones_complement_ok(data) else "bad",
        }
        summary = f"ICMP {name}" + (f"/{reason}" if reason else "")
        if kind in (0, 8, 13, 14):
            fields["identifier"], fields["sequence"] = struct.unpack_from(">HH", data, 4)
            summary += f" id={fields['identifier']} seq={fields['sequence']}"
        elif kind in (3, 4, 5, 11, 12):
            if kind == 3 and code == 4:
                fields["mtu"] = int.from_bytes(data[6:8], "big")
            if kind == 5:
                fields["gateway"] = ipv4(data[4:8])
            fields["original"] = _quoted(data[8:])
            summary += _quoted_text(fields["original"])
        return Dissection(fields, summary, len(data), 0)


class Icmpv6(Dissector):
    protocol = "icmpv6"
    title = "ICMPv6 e Neighbor Discovery"
    bindings = (Binding("ip.proto", 58),)
    requires = ("ipv6",)
    fields = {"type": "tipo", "code": "código", "name": "nome do tipo", "reason": "nome do código",
              "checksum": "ok, bad ou unverified", "identifier": "identificador do echo",
              "sequence": "sequência do echo", "mtu": "MTU do Packet Too Big",
              "original": "pacote que causou o erro", "target": "endereço alvo (NDP)",
              "destination": "destino do redirect", "options": "opções NDP",
              "router": "R do anúncio", "solicited": "S do anúncio", "override": "O do anúncio",
              "hop_limit": "limite sugerido (RA)", "managed": "M (RA)", "other": "O (RA)",
              "router_lifetime": "validade do roteador em segundos (RA)"}
    validations = ("checksum", "comprimento das opções NDP")
    limitations = ("MLD é identificado, sem decodificar registros.",)
    _TYPES = {1: "destination_unreachable", 2: "packet_too_big", 3: "time_exceeded",
              4: "parameter_problem", 128: "echo_request", 129: "echo_reply",
              130: "mld_query", 131: "mld_report", 132: "mld_done",
              133: "router_solicitation", 134: "router_advertisement",
              135: "neighbor_solicitation", 136: "neighbor_advertisement", 137: "redirect",
              143: "mldv2_report"}
    _CODES = {1: {0: "no_route", 1: "admin_prohibited", 2: "beyond_scope", 3: "address",
                  4: "port", 5: "source_policy", 6: "reject_route"},
              3: {0: "hop_limit_in_transit", 1: "fragment_reassembly"}}
    _FIXED = {133: 8, 134: 16, 135: 24, 136: 24, 137: 40}

    @staticmethod
    def _options(data: bytes) -> list[dict]:
        options, position = [], 0
        while position + 2 <= len(data):
            kind, length = data[position], data[position + 1] * 8
            if not length or position + length > len(data):
                raise DecodeError("opção NDP com comprimento inválido")
            value = data[position + 2 : position + length]
            option: dict = {"type": kind}
            if kind in (1, 2):
                option.update(name="source_link" if kind == 1 else "target_link",
                              address=mac(value[:6]))
            elif kind == 3 and length == 32:
                option.update(name="prefix", prefix=f"{ipv6(value[14:30])}/{value[0]}",
                              on_link=bool(value[1] & 0x80), autonomous=bool(value[1] & 0x40),
                              valid_lifetime=int.from_bytes(value[2:6], "big"))
            elif kind == 5 and length == 8:
                option.update(name="mtu", mtu=int.from_bytes(value[2:6], "big"))
            elif kind == 25 and length >= 24:
                option.update(name="rdnss", servers=[
                    ipv6(value[at : at + 16]) for at in range(6, len(value) - 15, 16)])
            else:
                option["data"] = value.hex()
            options.append(option)
            position += length
        return options

    def dissect(self, data: bytes, context: Context) -> Dissection:
        need(data, 8, "cabeçalho ICMPv6")
        kind, code = data[0], data[1]
        name = self._TYPES.get(kind, f"type_{kind}")
        reason = self._CODES.get(kind, {}).get(code)
        fields: dict = {"type": kind, "code": code, "name": name, "reason": reason,
                        "checksum": checksum_status(data, context, 58)}
        summary, errors = f"ICMPv6 {name}" + (f"/{reason}" if reason else ""), []
        if kind in (128, 129):
            fields["identifier"], fields["sequence"] = struct.unpack_from(">HH", data, 4)
            summary += f" id={fields['identifier']} seq={fields['sequence']}"
        elif kind in (1, 2, 3, 4):
            if kind == 2:
                fields["mtu"] = int.from_bytes(data[4:8], "big")
            fields["original"] = _quoted(data[8:])
            summary += _quoted_text(fields["original"])
        elif kind in self._FIXED:
            fixed = self._FIXED[kind]
            need(data, fixed, name)
            if kind == 134:
                fields.update(hop_limit=data[4], managed=bool(data[5] & 0x80),
                              other=bool(data[5] & 0x40),
                              router_lifetime=int.from_bytes(data[6:8], "big"))
            elif kind != 133:
                fields["target"] = ipv6(data[8:24])
                summary += f" {fields['target']}"
            if kind == 136:
                fields.update(router=bool(data[4] & 0x80), solicited=bool(data[4] & 0x40),
                              override=bool(data[4] & 0x20))
            if kind == 137:
                fields["destination"] = ipv6(data[24:40])
            try:
                fields["options"] = self._options(data[fixed:])
            except DecodeError as exc:
                errors.append(str(exc))
        return Dissection(fields, summary, len(data), 0, errors=tuple(errors))


class Udp(Dissector):
    protocol = "udp"
    title = "User Datagram Protocol"
    bindings = (Binding("ip.proto", 17),)
    requires = ("ipv4", "ipv6")
    fields = {"src_port": "porta de origem", "dst_port": "porta de destino",
              "length": "comprimento declarado", "payload_length": "bytes de dados",
              "checksum": "ok, bad, absent ou unverified"}
    validations = ("comprimento", "checksum")

    def dissect(self, data: bytes, context: Context) -> Dissection:
        need(data, 8, "cabeçalho UDP")
        source, target, length, checksum = struct.unpack_from(">HHHH", data)
        errors = []
        if length and length < 8:
            raise DecodeError(f"comprimento UDP inválido: {length}")
        if length > context.wire_length:
            errors.append(f"comprimento UDP {length} excede o datagrama ({context.wire_length})")
        size = (length or context.wire_length) - 8
        return Dissection(
            {"src_port": source, "dst_port": target, "length": length, "payload_length": size,
             "checksum": checksum_status(data[: length or None], context, 17)
             if checksum else "absent"},
            f"UDP {source} > {target} len={size}", 8, size,
            next=(Binding("udp.port", target), Binding("udp.port", source)),
            heuristics="udp.port", errors=tuple(errors))


class Tcp(Dissector):
    protocol = "tcp"
    title = "Transmission Control Protocol"
    bindings = (Binding("ip.proto", 6),)
    requires = ("ipv4", "ipv6")
    fields = {"src_port": "porta de origem", "dst_port": "porta de destino", "seq": "sequência",
              "ack": "confirmação", "header_length": "cabeçalho em bytes", "flags": "flags ativas",
              "window": "janela sem escala", "urgent": "ponteiro urgente",
              "payload_length": "bytes de dados no fio", "checksum": "ok, bad ou unverified",
              "options": "MSS, escala, SACK e timestamps"}
    validations = ("data offset", "opções", "checksum")
    limitations = ("O conteúdo é decodificado sobre o stream remontado, não por pacote.",)
    _FLAGS = ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR")

    def dissect(self, data: bytes, context: Context) -> Dissection:
        need(data, 20, "cabeçalho TCP")
        source, target, seq, ack, offset, flags, window, _, urgent = struct.unpack_from(
            ">HHIIBBHHH", data)
        header = (offset >> 4) * 4
        if header < 20:
            raise DecodeError(f"data offset inválido: {header} bytes")
        need(data, header, "cabeçalho TCP com opções")
        options = parse_tcp_options(data[20:header])
        names = [name for bit, name in enumerate(self._FLAGS) if flags >> bit & 1]
        size = context.wire_length - header
        fields: dict = {"src_port": source, "dst_port": target, "seq": seq, "ack": ack,
                        "header_length": header, "flags": names, "window": window,
                        "urgent": urgent, "payload_length": size,
                        "checksum": checksum_status(data, context, 6)}
        if header > 20:
            fields["options"] = {
                key: value for key, value in (
                    ("mss", options.mss), ("window_scale", options.window_scale),
                    ("sack_permitted", options.sack_permitted or None),
                    ("sack_blocks", [list(block) for block in options.sack_blocks] or None),
                    ("timestamp", list(options.timestamp) if options.timestamp else None),
                ) if value is not None}
        return Dissection(fields, f"TCP {source} > {target} [{','.join(names)}] seq={seq} "
                          f"ack={ack} win={window} len={size}", header, size,
                          errors=("opções TCP malformadas",) if options.malformed else ())


class Sctp(Dissector):
    protocol = "sctp"
    title = "Stream Control Transmission Protocol"
    bindings = (Binding("ip.proto", 132),)
    requires = ("ipv4", "ipv6")
    fields = {"src_port": "porta de origem", "dst_port": "porta de destino",
              "verification_tag": "tag de verificação", "chunks": "chunks e seus campos"}
    validations = ("comprimento dos chunks",)
    limitations = ("CRC32c não é verificado.", "Associações e mensagens não são remontadas.")
    _CHUNKS = {0: "DATA", 1: "INIT", 2: "INIT_ACK", 3: "SACK", 4: "HEARTBEAT",
               5: "HEARTBEAT_ACK", 6: "ABORT", 7: "SHUTDOWN", 8: "SHUTDOWN_ACK", 9: "ERROR",
               10: "COOKIE_ECHO", 11: "COOKIE_ACK", 14: "SHUTDOWN_COMPLETE", 192: "FORWARD_TSN"}

    def dissect(self, data: bytes, context: Context) -> Dissection:
        need(data, 12, "cabeçalho SCTP")
        source, target, tag = struct.unpack_from(">HHI", data)
        chunks, errors, position = [], [], 12
        while position + 4 <= len(data):
            kind, flags, length = struct.unpack_from(">BBH", data, position)
            if length < 4 or position + length > len(data):
                if position + length <= context.wire_length and length >= 4:
                    errors.append("chunk SCTP cortado pela captura")
                else:
                    errors.append("chunk SCTP com comprimento inválido")
                break
            chunk: dict = {"type": kind, "name": self._CHUNKS.get(kind), "flags": flags,
                           "length": length}
            body = data[position + 4 : position + length]
            if kind == 0 and len(body) >= 12:
                tsn, stream, number, ppid = struct.unpack_from(">IHHI", body)
                chunk.update(tsn=tsn, stream=stream, stream_sequence=number,
                             payload_protocol=ppid, data_length=len(body) - 12)
            elif kind in (1, 2) and len(body) >= 16:
                itag, window, out, inbound, tsn = struct.unpack_from(">IIHHI", body)
                chunk.update(initiate_tag=itag, window=window, outbound_streams=out,
                             inbound_streams=inbound, initial_tsn=tsn)
            elif kind == 3 and len(body) >= 12:
                tsn, window, gaps, duplicates = struct.unpack_from(">IIHH", body)
                chunk.update(cumulative_tsn=tsn, window=window, gap_blocks=gaps,
                             duplicate_tsns=duplicates)
            chunks.append(chunk)
            position += length + (-length % 4)
        names = ",".join(str(chunk["name"] or chunk["type"]) for chunk in chunks)
        return Dissection({"src_port": source, "dst_port": target, "verification_tag": tag,
                           "chunks": chunks}, f"SCTP {source} > {target} [{names}]",
                          len(data), 0, errors=tuple(errors))


CORE = (Ethernet, Vlan, LinuxCooked, Loopback, RawIp, Arp, IPv4, IPv6, Icmp, Icmpv6, Udp, Tcp, Sctp)
