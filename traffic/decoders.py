"""Decodificadores de protocolo de rede para pacotes PCAP.

Decodifica Ethernet, IPv4, TCP, UDP, DNS e HTTP a partir de bytes brutos.
Toda decodificação é passiva: apenas lê bytes, não envia nada à rede.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass


# ---------------------------------------------------------------------------
# Modelos de dados
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EthernetFrame:
    dst_mac: str
    src_mac: str
    ethertype: int
    payload: bytes

    @property
    def is_ipv4(self) -> bool:
        return self.ethertype == 0x0800


@dataclass(frozen=True)
class IPv4Packet:
    version: int
    ihl: int
    dscp: int
    ecn: int
    total_length: int
    identification: int
    flags: int
    fragment_offset: int
    ttl: int
    protocol: int
    checksum: int
    src_ip: str
    dst_ip: str
    payload: bytes

    @property
    def is_tcp(self) -> bool:
        return self.protocol == 6

    @property
    def is_udp(self) -> bool:
        return self.protocol == 17


@dataclass(frozen=True)
class TCPSegment:
    src_port: int
    dst_port: int
    seq: int
    ack: int
    data_offset: int
    flags: int
    window: int
    checksum: int
    urgent_ptr: int
    payload: bytes

    @property
    def is_syn(self) -> bool:
        return bool(self.flags & 0x02)

    @property
    def is_ack(self) -> bool:
        return bool(self.flags & 0x10)

    @property
    def is_fin(self) -> bool:
        return bool(self.flags & 0x01)

    @property
    def is_rst(self) -> bool:
        return bool(self.flags & 0x04)

    @property
    def is_psh(self) -> bool:
        return bool(self.flags & 0x08)

    @property
    def is_urg(self) -> bool:
        return bool(self.flags & 0x20)


@dataclass(frozen=True)
class UDPDatagram:
    src_port: int
    dst_port: int
    length: int
    checksum: int
    payload: bytes


@dataclass(frozen=True)
class DNSQuery:
    transaction_id: int
    flags: int
    questions: int
    answers: int
    authority: int
    additional: int
    queries: tuple[tuple[str, int, int], ...]  # (name, qtype, qclass)


@dataclass(frozen=True)
class HTTPMessage:
    method: str | None
    path: str | None
    version: str | None
    status_code: int | None
    reason: str | None
    headers: tuple[tuple[str, str], ...]
    body: bytes


# ---------------------------------------------------------------------------
# Utilitários
# ---------------------------------------------------------------------------


def _mac_str(mac: bytes) -> str:
    return ":".join(f"{b:02x}" for b in mac)


def _read_dns_name(data: bytes, offset: int) -> tuple[str, int]:
    """Lê um nome DNS (com suporte a ponteiros de compressão)."""
    labels: list[str] = []
    jumped = False
    original_offset = offset
    visited_pointers: set[int] = set()

    while True:
        if offset >= len(data):
            break
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            # Ponteiro de compressão
            if not jumped:
                original_offset = offset + 2
                jumped = True
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if pointer in visited_pointers:
                break  # evita loop infinito
            visited_pointers.add(pointer)
            offset = pointer
            continue
        offset += 1
        labels.append(data[offset : offset + length].decode("ascii", errors="replace"))
        offset += length

    name = ".".join(labels) if labels else ""
    end_offset = original_offset if jumped else offset
    return name, end_offset


# ---------------------------------------------------------------------------
# Decodificadores
# ---------------------------------------------------------------------------


def decode_ethernet(data: bytes) -> EthernetFrame:
    """Decodifica um quadro Ethernet (14 bytes de cabeçalho)."""
    if len(data) < 14:
        raise ValueError("quadro Ethernet muito pequeno")
    dst = data[0:6]
    src = data[6:12]
    ethertype = struct.unpack_from(">H", data, 12)[0]
    return EthernetFrame(
        dst_mac=_mac_str(dst),
        src_mac=_mac_str(src),
        ethertype=ethertype,
        payload=data[14:],
    )


_VLAN_ETHERTYPES = frozenset({0x8100, 0x88A8, 0x9100})
_NULL_IPV6_FAMILIES = frozenset({10, 24, 28, 30})


def locate_network_layer(data: bytes, linktype: int = 1) -> tuple[int, int] | None:
    """Localiza a camada de rede: ``(ethertype, offset)`` ou ``None``.

    Linktypes: Ethernet (com VLAN/QinQ), raw IP, BSD null/loop e Linux cooked
    v1/v2. Os demais retornam ``None`` em vez de uma interpretação errada.
    """
    size = len(data)
    if linktype == 1:
        if size < 14:
            return None
        ethertype, offset = (data[12] << 8) | data[13], 14
    elif linktype in (12, 14, 101, 228, 229):
        if not size:
            return None
        version = data[0] >> 4
        return (0x0800, 0) if version == 4 else (0x86DD, 0) if version == 6 else None
    elif linktype == 113:
        if size < 16:
            return None
        ethertype, offset = (data[14] << 8) | data[15], 16
    elif linktype == 276:
        if size < 20:
            return None
        ethertype, offset = (data[0] << 8) | data[1], 20
    elif linktype in (0, 108):
        if size < 4:
            return None
        # NULL usa a ordem de bytes da máquina que capturou; aceita ambas.
        families = {int.from_bytes(data[:4], "big"), int.from_bytes(data[:4], "little")}
        if 2 in families:
            return 0x0800, 4
        return (0x86DD, 4) if families & _NULL_IPV6_FAMILIES else None
    else:
        return None
    while ethertype in _VLAN_ETHERTYPES:
        if size < offset + 4:
            return None
        ethertype = (data[offset + 2] << 8) | data[offset + 3]
        offset += 4
    return ethertype, offset


def decode_link_ipv4(data: bytes, linktype: int = 1) -> IPv4Packet | None:
    """Decodifica o IPv4 de um quadro; ``None`` quando não há IPv4."""
    located = locate_network_layer(data, linktype)
    if located is None or located[0] != 0x0800:
        return None
    return decode_ipv4(data[located[1]:])


@dataclass(frozen=True)
class IPPacket:
    """Visão comum de IPv4 e IPv6, depois dos cabeçalhos de extensão."""

    version: int
    src_ip: str
    dst_ip: str
    protocol: int
    payload: bytes
    fragment_offset: int = 0
    more_fragments: bool = False

    @property
    def has_transport_header(self) -> bool:
        """Só o primeiro fragmento carrega as portas."""
        return self.fragment_offset == 0


_IPV6_EXTENSIONS = frozenset({0, 43, 44, 51, 60, 135})


def decode_link_ip(data: bytes, linktype: int = 1) -> IPPacket | None:
    """Decodifica IPv4 ou IPv6 de um quadro; ``None`` quando não há IP."""
    located = locate_network_layer(data, linktype)
    if located is None:
        return None
    ethertype, offset = located
    if ethertype == 0x0800:
        ip = decode_ipv4(data[offset:])
        return IPPacket(4, ip.src_ip, ip.dst_ip, ip.protocol, ip.payload,
                        ip.fragment_offset * 8, bool(ip.flags & 1))
    if ethertype != 0x86DD:
        return None
    data = data[offset:]
    if len(data) < 40 or data[0] >> 4 != 6:
        raise ValueError("cabeçalho IPv6 inválido")
    length = struct.unpack_from(">H", data, 4)[0]
    protocol, position = data[6], 40
    end = 40 + length if length else len(data)
    fragment_offset, more = 0, False
    while protocol in _IPV6_EXTENSIONS:
        if len(data) < position + 8:
            raise ValueError("extensão IPv6 incompleta")
        kind, protocol = protocol, data[position]
        if kind == 44:
            field = struct.unpack_from(">H", data, position + 2)[0]
            fragment_offset, more = field & 0xFFF8, bool(field & 1)
            position += 8
            if fragment_offset:
                break
        else:
            position += (data[position + 1] + 2) * 4 if kind == 51 else (data[position + 1] + 1) * 8
    return IPPacket(6, socket.inet_ntop(socket.AF_INET6, data[8:24]),
                    socket.inet_ntop(socket.AF_INET6, data[24:40]), protocol,
                    data[position:end], fragment_offset, more)


def decode_ipv4(data: bytes) -> IPv4Packet:
    """Decodifica um pacote IPv4 (cabeçalho de 20 a 60 bytes)."""
    if len(data) < 20:
        raise ValueError("pacote IPv4 muito pequeno")
    version_ihl = data[0]
    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4
    if version != 4:
        raise ValueError(f"não é IPv4: versão {version}")
    if len(data) < ihl:
        raise ValueError("cabeçalho IPv4 incompleto")

    dscp_ecn = data[1]
    dscp = dscp_ecn >> 2
    ecn = dscp_ecn & 0x03
    total_length = struct.unpack_from(">H", data, 2)[0]
    identification = struct.unpack_from(">H", data, 4)[0]
    flags_fragment = struct.unpack_from(">H", data, 6)[0]
    flags = flags_fragment >> 13
    fragment_offset = flags_fragment & 0x1FFF
    ttl = data[8]
    protocol = data[9]
    checksum = struct.unpack_from(">H", data, 10)[0]
    src_ip = socket.inet_ntoa(data[12:16])
    dst_ip = socket.inet_ntoa(data[16:20])
    if ihl < 20:
        raise ValueError("IHL IPv4 inválido")
    # O total_length delimita o datagrama: bytes além dele são padding do enlace.
    # Valor menor que o cabeçalho (ex.: 0 em capturas com TSO) não delimita nada.
    payload = data[ihl:total_length] if total_length >= ihl else data[ihl:]

    return IPv4Packet(
        version=version,
        ihl=ihl,
        dscp=dscp,
        ecn=ecn,
        total_length=total_length,
        identification=identification,
        flags=flags,
        fragment_offset=fragment_offset,
        ttl=ttl,
        protocol=protocol,
        checksum=checksum,
        src_ip=src_ip,
        dst_ip=dst_ip,
        payload=payload,
    )


def decode_tcp(data: bytes) -> TCPSegment:
    """Decodifica um segmento TCP (cabeçalho de 20 a 60 bytes)."""
    if len(data) < 20:
        raise ValueError("segmento TCP muito pequeno")
    src_port, dst_port = struct.unpack_from(">HH", data, 0)
    seq, ack = struct.unpack_from(">II", data, 4)
    data_offset_reserved = data[12]
    data_offset = (data_offset_reserved >> 4) * 4
    flags = data[13]
    window, checksum, urgent_ptr = struct.unpack_from(">HHH", data, 14)
    if data_offset < 20:
        raise ValueError("data offset TCP inválido")
    if len(data) < data_offset:
        raise ValueError("cabeçalho TCP incompleto")
    payload = data[data_offset:]

    return TCPSegment(
        src_port=src_port,
        dst_port=dst_port,
        seq=seq,
        ack=ack,
        data_offset=data_offset,
        flags=flags,
        window=window,
        checksum=checksum,
        urgent_ptr=urgent_ptr,
        payload=payload,
    )


def decode_udp(data: bytes) -> UDPDatagram:
    """Decodifica um datagrama UDP (cabeçalho de 8 bytes)."""
    if len(data) < 8:
        raise ValueError("datagrama UDP muito pequeno")
    src_port, dst_port, length, checksum = struct.unpack_from(">HHHH", data, 0)
    return UDPDatagram(
        src_port=src_port,
        dst_port=dst_port,
        length=length,
        checksum=checksum,
        payload=data[8:],
    )


def decode_dns(data: bytes) -> DNSQuery:
    """Decodifica uma mensagem DNS."""
    if len(data) < 12:
        raise ValueError("mensagem DNS muito pequena")
    transaction_id, flags, questions, answers, authority, additional = (
        struct.unpack_from(">HHHHHH", data, 0)
    )
    offset = 12
    queries: list[tuple[str, int, int]] = []
    for _ in range(questions):
        name, offset = _read_dns_name(data, offset)
        if offset + 4 > len(data):
            break
        qtype, qclass = struct.unpack_from(">HH", data, offset)
        offset += 4
        queries.append((name, qtype, qclass))
    return DNSQuery(
        transaction_id=transaction_id,
        flags=flags,
        questions=questions,
        answers=answers,
        authority=authority,
        additional=additional,
        queries=tuple(queries),
    )


@dataclass(frozen=True)
class TLSMetadata:
    record_type: int
    version: str | None
    handshake_type: int | None
    sni: str | None
    alpn: tuple[str, ...]
    cipher_suites_count: int | None


def _tls_version_name(value: int) -> str | None:
    names = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
    return names.get(value)


def decode_tls(data: bytes) -> TLSMetadata | None:
    """Decodifica metadados TLS (sem decriptacao).

    Suporta identificacao de record/handshake e extrai SNI/ALPN do ClientHello
    quando presente. Retorna None se nao parecer TLS.
    """
    if len(data) < 5:
        return None
    content_type = data[0]
    rec_version = struct.unpack_from(">H", data, 1)[0]
    rec_len = struct.unpack_from(">H", data, 3)[0]
    if content_type not in {20, 21, 22, 23} or rec_len <= 0:
        return None
    # Handshake
    if content_type != 22 or len(data) < 9:
        return TLSMetadata(content_type, _tls_version_name(rec_version), None, None, (), None)
    hs_type = data[5]
    hs_len = int.from_bytes(data[6:9], "big")
    if hs_type not in {1, 2}:
        return TLSMetadata(content_type, _tls_version_name(rec_version), hs_type, None, (), None)
    body = data[9:9 + hs_len]
    if hs_type == 2:  # ServerHello
        return TLSMetadata(content_type, _tls_version_name(rec_version), hs_type, None, (), None)
    # ClientHello
    if len(body) < 34:
        return TLSMetadata(content_type, _tls_version_name(rec_version), hs_type, None, (), None)
    off = 2 + 32  # legacy_version + random
    if off >= len(body):
        return TLSMetadata(content_type, _tls_version_name(rec_version), hs_type, None, (), None)
    sid_len = body[off]
    off += 1 + sid_len
    if off + 2 > len(body):
        return TLSMetadata(content_type, _tls_version_name(rec_version), hs_type, None, (), None)
    cs_len = struct.unpack_from(">H", body, off)[0]
    off += 2
    cipher_count = cs_len // 2 if cs_len % 2 == 0 else None
    off += cs_len
    if off + 1 > len(body):
        return TLSMetadata(content_type, _tls_version_name(rec_version), hs_type, None, (), cipher_count)
    comp_len = body[off]
    off += 1 + comp_len
    if off + 2 > len(body):
        return TLSMetadata(content_type, _tls_version_name(rec_version), hs_type, None, (), cipher_count)
    ext_total = struct.unpack_from(">H", body, off)[0]
    off += 2
    end = min(len(body), off + ext_total)
    sni = None
    alpn: list[str] = []
    while off + 4 <= end:
        etype, elen = struct.unpack_from(">HH", body, off)
        off += 4
        edata = body[off:off + elen]
        off += elen
        if etype == 0x0000 and len(edata) >= 5:  # server_name
            try:
                list_len = struct.unpack_from(">H", edata, 0)[0]
                p = 2
                list_end = min(len(edata), 2 + list_len)
                while p + 3 <= list_end:
                    ntype = edata[p]
                    nlen = struct.unpack_from(">H", edata, p + 1)[0]
                    p += 3
                    name = edata[p:p+nlen]
                    p += nlen
                    if ntype == 0 and sni is None:
                        sni = name.decode("utf-8", errors="replace")
                        break
            except Exception:
                pass
        elif etype == 0x0010 and len(edata) >= 2:  # ALPN
            try:
                p = 2
                while p < len(edata):
                    ln = edata[p]
                    p += 1
                    alpn.append(edata[p:p+ln].decode("utf-8", errors="replace"))
                    p += ln
            except Exception:
                pass
    return TLSMetadata(content_type, _tls_version_name(rec_version), hs_type, sni, tuple(alpn), cipher_count)


def decode_http(data: bytes) -> HTTPMessage:
    """Decodifica uma mensagem HTTP (request ou response)."""
    try:
        text = data.decode("ascii", errors="replace")
    except UnicodeDecodeError:
        text = data.decode("latin-1", errors="replace")

    header_end = text.find("\r\n\r\n")
    if header_end == -1:
        return HTTPMessage(
            method=None,
            path=None,
            version=None,
            status_code=None,
            reason=None,
            headers=(),
            body=data,
        )

    header_section = text[:header_end]
    body_start = header_end + 4
    body = data[body_start:]

    lines = header_section.split("\r\n")
    first_line = lines[0] if lines else ""

    # Detecta se é request ou response
    if first_line.startswith("HTTP/"):
        parts = first_line.split(" ", 2)
        status_code = None
        reason = None
        if len(parts) >= 2:
            try:
                status_code = int(parts[1])
            except ValueError:
                pass
        if len(parts) >= 3:
            reason = parts[2]
        method = None
        path = None
        version = parts[0] if len(parts) >= 1 else None
    else:
        parts = first_line.split(" ", 2)
        method = parts[0] if len(parts) >= 1 else None
        path = parts[1] if len(parts) >= 2 else None
        version = parts[2] if len(parts) >= 3 else None
        status_code = None
        reason = None

    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers.append((name.strip(), value.strip()))

    return HTTPMessage(
        method=method,
        path=path,
        version=version,
        status_code=status_code,
        reason=reason,
        headers=tuple(headers),
        body=body,
    )


# ---------------------------------------------------------------------------
# Decodificação em camadas
# ---------------------------------------------------------------------------


def decode_packet(data: bytes, linktype: int = 1) -> dict:
    """Decodifica um pacote bruto em camadas.

    Retorna um dicionário com as camadas decodificadas (ethernet, ipv4,
    tcp/udp, dns, http) conforme disponível.
    """
    result: dict = {}

    if linktype == 1:  # Ethernet
        if len(data) < 14:
            result["error"] = "quadro Ethernet muito pequeno"
            return result
        eth = decode_ethernet(data)
        result["ethernet"] = {
            "dst_mac": eth.dst_mac,
            "src_mac": eth.src_mac,
            "ethertype": f"0x{eth.ethertype:04x}",
        }
        if eth.is_ipv4:
            try:
                ip = decode_ipv4(eth.payload)
                result["ipv4"] = {
                    "src": ip.src_ip,
                    "dst": ip.dst_ip,
                    "protocol": ip.protocol,
                    "ttl": ip.ttl,
                }
                if ip.is_tcp:
                    try:
                        tcp = decode_tcp(ip.payload)
                        result["tcp"] = {
                            "src_port": tcp.src_port,
                            "dst_port": tcp.dst_port,
                            "flags": {
                                "syn": tcp.is_syn,
                                "ack": tcp.is_ack,
                                "fin": tcp.is_fin,
                                "rst": tcp.is_rst,
                                "psh": tcp.is_psh,
                                "urg": tcp.is_urg,
                            },
                            "payload_len": len(tcp.payload),
                        }
                        # Tenta decodificar HTTP/TLS na carga TCP
                        if tcp.payload:
                            try:
                                http = decode_http(tcp.payload)
                                if http.method or http.status_code or http.version:
                                    result["http"] = {
                                        "method": http.method,
                                        "path": http.path,
                                        "version": http.version,
                                        "status_code": http.status_code,
                                        "reason": http.reason,
                                        "headers": list(http.headers),
                                    }
                            except Exception:
                                pass
                            try:
                                tls = decode_tls(tcp.payload)
                                if tls is not None:
                                    result["tls"] = {
                                        "record_type": tls.record_type,
                                        "version": tls.version,
                                        "handshake_type": tls.handshake_type,
                                        "sni": tls.sni,
                                        "alpn": list(tls.alpn),
                                        "cipher_suites_count": tls.cipher_suites_count,
                                    }
                            except Exception:
                                pass
                    except Exception:
                        result["tcp"] = {"error": "falha na decodificação TCP"}
                elif ip.is_udp:
                    try:
                        udp = decode_udp(ip.payload)
                        result["udp"] = {
                            "src_port": udp.src_port,
                            "dst_port": udp.dst_port,
                            "length": udp.length,
                            "payload_len": len(udp.payload),
                        }
                        # Tenta decodificar DNS na porta 53
                        if udp.payload and (udp.src_port == 53 or udp.dst_port == 53):
                            try:
                                dns = decode_dns(udp.payload)
                                result["dns"] = {
                                    "transaction_id": dns.transaction_id,
                                    "queries": [
                                        {"name": q[0], "type": q[1], "class": q[2]}
                                        for q in dns.queries
                                    ],
                                }
                            except Exception:
                                pass
                    except Exception:
                        result["udp"] = {"error": "falha na decodificação UDP"}
            except Exception:
                result["ipv4"] = {"error": "falha na decodificação IPv4"}
    elif linktype == 101:  # Raw IP
        try:
            ip = decode_ipv4(data)
            result["ipv4"] = {
                "src": ip.src_ip,
                "dst": ip.dst_ip,
                "protocol": ip.protocol,
            }
        except Exception:
            result["error"] = "falha na decodificação IP raw"
    else:
        result["linktype"] = linktype
        result["raw_len"] = len(data)

    return result
