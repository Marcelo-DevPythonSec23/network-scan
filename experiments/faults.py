"""Entradas defeituosas e cenários de regra, definidos pela semântica dos formatos."""

from __future__ import annotations

import json
import os
import struct
from pathlib import Path

from experiments import fixtures as fx
from experiments.fixtures import (
    ACK, CLIENT, FIN, PSH, RST, SERVER, SYN, Conversation, arp_frame, dns, ethernet, ip, udp,
)

# -- cenários de regra: (regra) -> (quadros com a condição, quadros de controle) -----


def _talk(port: int = 80, step: float = 0.01) -> Conversation:
    return Conversation(dport=port, step=step)


def _done(talk: Conversation) -> list:
    return fx.rows(talk.packets)


def _dns(code: int = 0, delay: float = 0.01, reply_id: int = 1, reply: bool = True) -> list:
    out = [(1000.0, udp(dns(1), 40000, 53))]
    if reply:
        out.append((1000.0 + delay, udp(dns(reply_id, response=True, code=code), 53, 40000, SERVER, CLIENT)))
    # tráfego alheio 10 s depois: a captura continuou além do timeout de DNS (5 s)
    out.append((1010.0, udp(b"z", 5000, 5001)))
    return out


def _http(response: bytes | None, delay: float = 0.01) -> list:
    talk = _talk().open().client(fx.http_request())
    if response is not None:
        talk.time += delay - 2 * talk.step
        talk.server(response)
    return _done(talk.close())


def _tls(server: bytes | None = None, tail: bytes = b"") -> list:
    talk = _talk(443).open().client(fx.client_hello())
    if server:
        talk.server(server)
    if tail:
        talk.client(tail)
    return _done(talk.close())


def _arps(*frames: bytes) -> list:
    out = [(1000.0 + i, frame) for i, frame in enumerate(frames)]
    return out + [(1020.0, udp(b"z", 5000, 5001))]


def _duplicates(count: int) -> list:
    # .client(b"a") já fecha o primeiro ACK na borda da lacuna (1002); cada
    # volta do laço repete esse mesmo ack, logo as ``count`` voltas produzem
    # ``count`` duplicatas (não ``count - 1``: não há uma repetição "de graça").
    talk = _talk().open().client(b"a")
    talk.add("c", PSH | ACK, b"b", lost=True)
    for _ in range(count):  # o receptor repete o ACK anterior à lacuna
        talk.add("c", PSH | ACK, b"c").add("s", ACK, ack=1002)
    return _done(talk)


def _lacuna(acked: bool) -> list:
    talk = _talk().open().add("c", PSH | ACK, b"abc", lost=True).add("c", PSH | ACK, b"def")
    return _done(talk.add("s", ACK, ack=None if acked else 1001))


def _handshake(rtt: float) -> list:
    # o RTT do handshake é medido do SYN ao ACK final (não ao SYN-ACK), então
    # o ``step`` até esse terceiro pacote precisa ser descontado aqui.
    talk = Conversation().add("c", SYN)
    talk.time = 1000.0 + rtt - talk.step
    return _done(talk.add("s", SYN | ACK).add("c", ACK))


def rule_frames(rule: str) -> tuple[list, list]:
    healthy = _done(_talk(9000).open().client(b"a").close())  # porta sem protocolo associado
    ok = fx.http_response()
    answered = fx.server_hello()
    table = {
        "tcp.no_syn_ack": lambda: (_done(Conversation().add("c", SYN).add("c", SYN, seq=1000)), healthy),
        "tcp.handshake_unfinished": lambda: (_done(Conversation().add("c", SYN).add("s", SYN | ACK)), healthy),
        "tcp.connection_refused": lambda: (_done(Conversation().add("c", SYN).add("s", RST | ACK, seq=0)),
                                           _done(_talk().open().add("s", RST | ACK))),
        "tcp.reset": lambda: (_done(_talk().open().client(b"a").add("s", RST | ACK)), healthy),
        "tcp.overlap_conflict": lambda: (
            _done(_talk().open().client(b"abc").add("c", PSH | ACK, b"aXc", seq=1001)),
            _done(_talk().open().client(b"abc").add("c", PSH | ACK, b"abc", seq=1001))),
        "tcp.missing_segments": lambda: (_lacuna(False), _lacuna(True)),
        "tcp.capture_loss": lambda: (_lacuna(True), _lacuna(False)),
        "tcp.retransmission": lambda: (
            _done(_talk().open().client(b"abc").add("c", PSH | ACK, b"abc", seq=1001).add("s", ACK).close()),
            _done(_talk().open().client(b"abc").close())),
        "tcp.duplicate_acks": lambda: (_duplicates(3), _duplicates(2)),  # limiar 3: 3 ou 2 duplicatas
        "tcp.zero_window": lambda: (_done(_talk().open().client(b"a").add("s", ACK, window=0)),
                                    _done(_talk().open().client(b"a").add("s", ACK))),
        "tcp.slow_handshake": lambda: (_handshake(1.001), _handshake(0.999)),
        "tcp.one_way": lambda: (_done(Conversation().add("c", ACK, b"a").add("c", ACK, b"b")), healthy),
        "http.slow": lambda: (_http(ok, 2.001), _http(ok, 1.999)),
        "dns.no_response": lambda: (_dns(reply=False), _dns()),
        "dns.slow": lambda: (_dns(delay=1.001), _dns(delay=0.999)),
        "dns.nxdomain": lambda: (_dns(3), _dns(0)),
        "dns.servfail": lambda: (_dns(2), _dns(3)),
        "dns.refused": lambda: (_dns(5), _dns(2)),
        "dns.id_mismatch": lambda: (_dns(reply_id=2), _dns()),
        "dns.repeated": lambda: ([(1000.0 + i, udp(dns(1))) for i in range(3)],
                                 [(1000.0 + i, udp(dns(1))) for i in range(2)]),
        "dns.malformed": lambda: ([(1000.0, udp(dns(1)[:-3]))], [(1000.0, udp(dns(1)))]),
        "tls.incomplete_handshake": lambda: (_tls(), _tls(answered, fx.sealed(53))),
        "tls.probable_rejection": lambda: (_tls(answered, fx.sealed(19)), _tls(answered, fx.sealed(53))),
        "tls.certificate_rejected": lambda: (_tls(answered, fx.alert(48)), _tls(answered, fx.alert(70))),
        "tls.obsolete_version": lambda: (_tls(fx.server_hello("1.0", 0xC02F)),
                                         _tls(fx.server_hello("1.2", 0xC02F))),
        "tls.unoffered_selection": lambda: (_tls(fx.server_hello(cipher=0x1302)), _tls(answered)),
        "http.client_error": lambda: (_http(fx.http_response(404)), _http(ok)),
        "http.server_error": lambda: (_http(fx.http_response(500)), _http(fx.http_response(404))),
        "http.no_response": lambda: (_http(None), _http(ok)),
        "http.incomplete": lambda: (_http(fx.http_response(declared=3)), _http(ok)),
        "icmp.unreachable": lambda: ([(1000.0, fx.icmp_frame(3, 3))], [(1000.0, fx.icmp_frame(11, 0))]),
        "icmp.packet_too_big": lambda: ([(1000.0, fx.icmp_frame(3, 4))], [(1000.0, fx.icmp_frame(3, 3))]),
        "arp.address_conflict": lambda: (
            _arps(arp_frame(2, 1, 2), arp_frame(2, 1, 2, b"\2\0\0\0\0\7")),
            _arps(arp_frame(2, 1, 2), arp_frame(2, 1, 2))),
        "arp.no_reply": lambda: (_arps(*[arp_frame(1, 1, 9)] * 3), _arps(*[arp_frame(1, 1, 9)] * 2)),
        "app.port_mismatch": lambda: (_done(_talk().open().client(b"\0\1\2\3" * 9)), _http(ok)),
    }
    return table[rule]()


def rule_scenario(folder: Path, p: dict) -> dict:
    positive, negative = rule_frames(p["rule"])
    fx.write_pcap(folder / "positive.pcap", positive)
    fx.write_pcap(folder / "negative.pcap", negative)
    return {"expected_rule": p["rule"]}


# -- capturas com defeito estrutural -------------------------------------------------

def _frames(count: int = 4) -> list:
    return list(fx.udp_rows(count, 20, 1))


def broken_capture(folder: Path, p: dict) -> dict:
    fault, fmt = p["fault"], p["format"]
    frames = _frames()
    head = fx.pcap_header(snaplen=50 if fault == "exceeds_snaplen" else 262144)
    body = b"".join(fx.record(data, stamp) for stamp, data in frames)
    stamp, data = frames[0]
    valid = 4
    if fmt == "pcap":
        content = {
            "empty_file": b"", "short_global_header": fx.pcap_header()[:23],
            "bad_magic": b"\xde\xad\xbe\xef" + fx.pcap_header()[4:],
            "header_only": fx.pcap_header(),
            "truncated_record_header": head + body + fx.record(data, stamp)[:7],
            "truncated_record_data": head + body + fx.record(data, stamp)[:-5],
            "implausible_length": head + body + struct.pack("<IIII", 1, 0, 65 * 1024 * 1024, 10),
            "exceeds_snaplen": head + body,
            "exceeds_original": head + b"".join(
                fx.record(d, t, original=len(d) - 1) for t, d in frames),
        }[fault]
        if fault == "header_only":
            valid = 0
    else:
        start = fx.shb() + fx.idb()
        blocks = b"".join(fx.epb(d, t) for t, d in frames)
        last = fx.epb(data, stamp)
        content = {
            "empty_file": lambda: b"", "section_only": lambda: fx.shb(),
            "short_shb": lambda: struct.pack("<III", 0x0A0D0D0A, 16, 0x1A2B3C4D) + struct.pack("<I", 16),
            "bad_byte_order": lambda: fx.shb()[:8] + b"\0\0\0\0" + fx.shb()[12:],
            "bad_block_length": lambda: start + blocks + struct.pack("<II", 6, 33) + b"\0" * 25,
            "truncated_block": lambda: start + blocks + last[:-9],
            "trailer_mismatch": lambda: start + blocks + last[:-4] + struct.pack("<I", 999 * 4),
            "unknown_interface": lambda: start + blocks + fx.epb(data, stamp, interface=7),
            "epb_overflow": lambda: start + blocks + fx.epb(data, stamp, captured=5000),
            "short_idb": lambda: fx.shb() + fx.block(1, b"\1\0") + blocks,
            "unknown_block": lambda: start + blocks + fx.block(0x7777, b"data"),
        }[fault]()
        if fault == "section_only":
            valid = 0
        if fault == "trailer_mismatch":
            valid = 5  # o bloco é entregue, com aviso
    (folder / "capture.bin").write_bytes(content)
    return {"valid_packets": valid}


def broken_packet(folder: Path, p: dict) -> dict:
    fault = p["fault"]
    good = [data for _, data in fx.rows(_talk(9000).open().client(b"ab").close().packets)]
    v4, v6 = good[0][14:], ip(6, b"\0" * 20, "2001:db8::1", "2001:db8::2")[14:]
    segment = v4[20:]
    linktype = 1
    bad = {
        "short_ethernet": b"\0" * 10,
        "ipv4_short": ethernet(0x0800, v4[:12]),
        "ipv4_bad_ihl": ethernet(0x0800, b"\x44" + v4[1:]),
        "ipv4_bad_version": ethernet(0x0800, b"\x65" + v4[1:]),
        "ipv6_short": ethernet(0x86DD, v6[:24]),
        "ipv6_bad_extension": ip(0, b"\x06\x00\x00", "2001:db8::1", "2001:db8::2"),
        "tcp_short": ip(6, segment[:12]),
        "tcp_bad_offset": ip(6, segment[:12] + b"\x10" + segment[13:]),
        "udp_bad_length": ip(17, struct.pack(">HHHH", 1, 2, 3, 0) + b"abc"),
        "dns_compression_loop": udp(struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0)
                                    + b"\xc0\x0c" + struct.pack(">HH", 1, 1)),
        "http_conflicting_length": None,
        "tls_truncated_hello": None,
    }
    frames = list(good)
    if fault == "http_conflicting_length":
        talk = _talk().open().client(b"GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab")
        frames += [d for _, d in fx.rows(talk.close().packets)]
    elif fault == "tls_truncated_hello":
        talk = _talk(443).open().client(fx.client_hello()[:30])
        frames += [d for _, d in fx.rows(talk.close().packets)]
    elif fault == "unsupported_linktype":
        linktype = 147  # LINKTYPE_USER0
    else:
        frames.insert(3, bad[fault])
    count = fx.write_pcap(folder / "capture.pcap",
                          ((1000.0 + i * 0.001, d) for i, d in enumerate(frames)), linktype)
    return {"packets": count}


# -- defeitos com localizador conhecido ------------------------------------------------

SPEC = {"id": "exp", "schema": "traffic.flow/1",
        "groups": [{"fields": ["bytes_total"], "steps": [{"algorithm": "standard"}]}]}


def _pipeline_document() -> dict:
    from preprocessing.pipeline import Pipeline  # só para partir de um documento válido

    return Pipeline(SPEC).fit([{"bytes_total": v} for v in (1, 2, 3, 4)]).to_dict()


def fault_input(folder: Path, p: dict) -> dict:
    fault = p["fault"]

    def save(name: str, value: object) -> None:
        text = value if isinstance(value, str) else json.dumps(value)
        (folder / name).write_text(text, encoding="utf-8")

    locator = {
        "config_unknown_key": "limiar_inexistente",
        "config_threshold_wrong_type": "diagnostics.thresholds.dns_slow",
        "config_unknown_rule": "regra.que_nao_existe",
        "spec_unknown_field": "campo_inexistente",
        "spec_identifier_field": "src_ip",
        "params_incoherent_scale": "standard",
        "params_fingerprint_mismatch": "fingerprint",
        "params_missing_key": "params",
        "plugin_without_register": "register",
        "plugin_raises": "RuntimeError",
        "plugin_world_writable": "plugin.py",
        "jsonl_invalid_line": "linha 3",
        "dissector_raises": "RuntimeError",
        "capture_truncated_record": "pacote 4",
        "capture_bad_magic": "0xefbeadde",
    }[fault]
    if fault.startswith("config_"):
        save("config.json", {
            "config_unknown_key": {"diagnostics": {"limiar_inexistente": 1}},
            "config_threshold_wrong_type": {"diagnostics": {"thresholds": {"dns_slow": "um"}}},
            "config_unknown_rule": {"diagnostics": {"disabled": ["regra.que_nao_existe"]}},
        }[fault])
    elif fault.startswith("spec_"):
        field = "campo_inexistente" if fault == "spec_unknown_field" else "src_ip"
        save("spec.json", {**SPEC, "groups": [{"fields": [field], "steps": [{"algorithm": "standard"}]}]})
    elif fault.startswith("params_"):
        document = _pipeline_document()
        if fault == "params_incoherent_scale":
            document["params"]["bytes_total"][0]["params"]["scale"] = -1.0
        elif fault == "params_fingerprint_mismatch":
            document["params"]["bytes_total"][0]["params"]["mean"] += 1
        else:
            del document["params"]
        save("pipeline.json", document)
    elif fault.startswith("plugin_"):
        save("plugin.py", "x = 1\n" if fault == "plugin_without_register" else
             "def register(registry):\n    raise RuntimeError('falha proposital')\n")
        os.chmod(folder / "plugin.py", 0o666 if fault == "plugin_world_writable" else 0o600)
    elif fault == "jsonl_invalid_line":
        save("records.jsonl", '{"a": 1}\n{"a": 2}\n{isto não é json}\n')
    elif fault == "dissector_raises":
        fx.write_pcap(folder / "capture.pcap", [(1000.0, udp(dns(1)))])
    elif fault == "capture_truncated_record":
        frames = _frames(5)
        content = fx.pcap_header() + b"".join(fx.record(d, t) for t, d in frames)
        (folder / "capture.bin").write_bytes(content[:-5])
    else:
        (folder / "capture.bin").write_bytes(b"\xde\xad\xbe\xef" + fx.pcap_header()[4:])
    return {"locator": locator}


GENERATORS = {"rule_scenario": rule_scenario, "broken_capture": broken_capture,
              "broken_packet": broken_packet, "fault_input": fault_input}
