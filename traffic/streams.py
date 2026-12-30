"""Reconstrucao heuristica de streams TCP para debugging/analise passiva.

Nao implementa reassembly TCP completo (sem tratamento total de retransmissao,
SACK, janela, MSS, out-of-order complexo ou reassembly IP fragmentado).
Fornece uma visao rastreavel e reproduzivel dos payloads observados por fluxo.
"""

from __future__ import annotations

from dataclasses import dataclass

from traffic.decoders import decode_ethernet, decode_ipv4, decode_tcp
from traffic.pcap import PcapPacket


@dataclass(frozen=True)
class StreamSegment:
    packet_index: int
    timestamp: float
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    seq: int
    payload_len: int


def _iter_tcp_packets(packets: list[PcapPacket], *, linktype: int) -> list[dict]:
    rows: list[dict] = []
    for pkt in packets:
        try:
            if linktype == 1:
                eth = decode_ethernet(pkt.data)
                if not eth.is_ipv4:
                    continue
                ip = decode_ipv4(eth.payload)
            elif linktype == 101:
                ip = decode_ipv4(pkt.data)
            else:
                continue
            if not ip.is_tcp:
                continue
            tcp = decode_tcp(ip.payload)
        except Exception:
            continue
        rows.append({
            "packet_index": pkt.index,
            "timestamp": pkt.timestamp,
            "src_ip": ip.src_ip,
            "dst_ip": ip.dst_ip,
            "src_port": tcp.src_port,
            "dst_port": tcp.dst_port,
            "seq": tcp.seq,
            "flags": tcp.flags,
            "payload": tcp.payload,
        })
    return rows


def reconstruct_tcp_streams(packets: list[PcapPacket], *, linktype: int = 1) -> list[dict]:
    """Reconstrui payloads TCP por fluxo bidirecional de forma heuristica.

    Retorna fluxos com segmentos por direcao e bytes concatenados (best effort).
    Cada segmento preserva packet_index para rastreabilidade.
    """
    rows = _iter_tcp_packets(packets, linktype=linktype)
    grouped: dict[tuple, dict] = {}
    for row in rows:
        a = (row["src_ip"], row["src_port"])
        b = (row["dst_ip"], row["dst_port"])
        if a <= b:
            key = ("tcp", a[0], a[1], b[0], b[1])
            direction = "a_to_b"
        else:
            key = ("tcp", b[0], b[1], a[0], a[1])
            direction = "b_to_a"
        flow = grouped.setdefault(key, {
            "key": f"tcp:{key[1]}:{key[2]}->{key[3]}:{key[4]}",
            "protocol": "tcp",
            "src_ip": key[1],
            "src_port": key[2],
            "dst_ip": key[3],
            "dst_port": key[4],
            "directions": {
                "a_to_b": {"segments": [], "payload_len": 0, "bytes_hex_preview": "", "text_preview": ""},
                "b_to_a": {"segments": [], "payload_len": 0, "bytes_hex_preview": "", "text_preview": ""},
            },
            "packet_indexes": [],
        })
        flow["packet_indexes"].append(row["packet_index"])
        payload = row["payload"] or b""
        if not payload:
            continue
        flow["directions"][direction]["segments"].append({
            "packet_index": row["packet_index"],
            "timestamp": row["timestamp"],
            "src_ip": row["src_ip"],
            "src_port": row["src_port"],
            "dst_ip": row["dst_ip"],
            "dst_port": row["dst_port"],
            "seq": row["seq"],
            "payload_len": len(payload),
            "_payload": payload,
        })

    result = []
    for key in sorted(grouped):
        flow = grouped[key]
        for direction_name in ("a_to_b", "b_to_a"):
            segs = flow["directions"][direction_name]["segments"]
            segs.sort(key=lambda item: (item["seq"], item["packet_index"]))
            deduped = []
            seen = set()
            chunks = []
            next_expected = None
            gaps = 0
            overlaps = 0
            for seg in segs:
                marker = (seg["seq"], seg["payload_len"], seg["_payload"])
                if marker in seen:
                    continue
                seen.add(marker)
                seq = int(seg["seq"])
                plen = int(seg["payload_len"])
                if next_expected is not None:
                    if seq > next_expected:
                        gaps += 1
                    elif seq < next_expected:
                        overlaps += 1
                chunks.append(seg["_payload"])
                cleaned = {k: v for k, v in seg.items() if k != "_payload"}
                cleaned["gap_before"] = max(0, seq - next_expected) if next_expected is not None and seq > next_expected else 0
                cleaned["overlap_before"] = max(0, next_expected - seq) if next_expected is not None and seq < next_expected else 0
                deduped.append(cleaned)
                end = seq + plen
                next_expected = end if next_expected is None else max(next_expected, end)
            data = b"".join(chunks)
            flow["directions"][direction_name]["segments"] = deduped
            flow["directions"][direction_name]["bytes_hex_preview"] = data[:256].hex()
            flow["directions"][direction_name]["text_preview"] = data[:256].decode("latin-1", errors="replace")
            flow["directions"][direction_name]["payload_len"] = len(data)
            flow["directions"][direction_name]["gaps"] = gaps
            flow["directions"][direction_name]["overlaps"] = overlaps
        flow["packet_indexes"] = sorted(set(flow["packet_indexes"]))
        result.append(flow)
    return result
