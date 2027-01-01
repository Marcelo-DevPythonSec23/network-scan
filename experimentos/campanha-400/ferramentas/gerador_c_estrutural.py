"""Gera as capturas de C07 (VLAN/ARP/ICMP/fragmentação), C09 (truncada por
snaplen) e C10 (pacotes malformados). Sintético, sem rede real — reaproveita
``tests/tools/packets.py`` (``ethernet``, ``ip``, ``udp``) e
``experiments/fixtures.py`` (``arp_frame``, ``icmp_frame``, ``icmp6_frame``,
``vlan``).

    python3 gerador_c_estrutural.py FAMILIA SEMENTE SAIDA.pcap
"""

from __future__ import annotations

import json
import random
import socket
import struct
import sys
from pathlib import Path

RAIZ_REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(RAIZ_REPO))
sys.path.insert(0, str(RAIZ_REPO / "tests" / "tools"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from packets import ip, udp  # noqa: E402

from experiments.fixtures import arp_frame, icmp6_frame, icmp_frame, vlan  # noqa: E402

from comum import escrever_pcap  # noqa: E402


def gerar_c07(semente: int, saida: Path) -> dict:
    gerador = random.Random(semente)
    total = gerador.randint(40, 200)
    quadros = []
    verdade = {"vlan": 0, "arp": 0, "icmp": 0, "icmpv6": 0, "fragmentado": 0}
    for indice in range(total):
        tipo = gerador.choice(["vlan", "arp", "icmp", "icmpv6", "fragmento_inicial",
                               "fragmento_final", "udp_normal"])
        if tipo == "vlan":
            quadros.append(vlan(udp(b"x" * gerador.randint(10, 200))))
            verdade["vlan"] += 1
        elif tipo == "arp":
            quadros.append(arp_frame(gerador.choice([1, 2]), indice % 250 + 1, (indice + 1) % 250 + 1))
            verdade["arp"] += 1
        elif tipo == "icmp":
            quadros.append(icmp_frame(gerador.choice([0, 3, 8, 11]), gerador.choice([0, 1, 3, 4])))
            verdade["icmp"] += 1
        elif tipo == "icmpv6":
            quadros.append(icmp6_frame())
            verdade["icmpv6"] += 1
        elif tipo == "fragmento_inicial":
            quadros.append(ip(17, b"X" * 400, fragment=0x2000))  # MF=1, offset=0
            verdade["fragmentado"] += 1
        elif tipo == "fragmento_final":
            quadros.append(ip(17, b"Y" * 200, fragment=50))  # MF=0, offset=50*8
            verdade["fragmentado"] += 1
        else:
            quadros.append(udp(b"z" * gerador.randint(10, 200)))
    resultado = escrever_pcap(saida, quadros)
    saida.with_suffix(saida.suffix + ".json").write_text(json.dumps(verdade, indent=1),
                                                          encoding="utf-8")
    return {**resultado, "verdade": verdade}


def gerar_c09(semente: int, saida: Path) -> dict:
    """Captura truncada por snaplen: alguns quadros têm incl_len < orig_len."""
    gerador = random.Random(semente)
    total = gerador.randint(30, 100)
    snaplen = gerador.choice([64, 96, 128])
    quadros = [udp(gerador.randbytes(gerador.randint(100, 1000))) for _ in range(total)]
    truncados = sum(1 for q in quadros if len(q) > snaplen)

    saida.parent.mkdir(parents=True, exist_ok=True)
    with open(saida, "wb") as arquivo:
        arquivo.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, 1))
        for indice, quadro in enumerate(quadros):
            gravado = quadro[:snaplen]
            arquivo.write(struct.pack("<IIII", 1_700_000_000 + indice // 100_000,
                                      indice % 100_000 * 10, len(gravado), len(quadro)))
            arquivo.write(gravado)
    verdade = {"packets": total, "snaplen": snaplen, "truncados": truncados}
    saida.with_suffix(saida.suffix + ".json").write_text(json.dumps(verdade, indent=1),
                                                          encoding="utf-8")
    return verdade


def _corromper(quadro: bytes, gerador: random.Random, tipo: str) -> bytes:
    quadro = bytearray(quadro)
    if tipo == "ihl_invalido" and len(quadro) > 15:
        quadro[14] = (quadro[14] & 0xF0) | 0x0  # IHL = 0 (inválido, mínimo é 5)
    elif tipo == "versao_invalida" and len(quadro) > 15:
        quadro[14] = (0x7 << 4) | (quadro[14] & 0x0F)  # versão IP = 7 (inválida)
    elif tipo == "comprimento_impossivel" and len(quadro) > 17:
        quadro[16:18] = struct.pack(">H", 0xFFFF)  # ip.len maior que o quadro inteiro
    elif tipo == "truncado_no_meio":
        quadro = quadro[: max(1, len(quadro) // 2)]
    elif tipo == "byte_aleatorio_alterado" and quadro:
        posicao = gerador.randrange(len(quadro))
        quadro[posicao] ^= 0xFF
    return bytes(quadro)


def gerar_c10(semente: int, saida: Path) -> dict:
    gerador = random.Random(semente)
    total = gerador.randint(40, 120)
    tipos = ["ihl_invalido", "versao_invalida", "comprimento_impossivel", "truncado_no_meio",
            "byte_aleatorio_alterado"]
    quadros = []
    verdade: dict[str, int] = {tipo: 0 for tipo in tipos}
    for _ in range(total):
        base = udp(gerador.randbytes(gerador.randint(20, 300)))
        tipo = gerador.choice(tipos)
        quadros.append(_corromper(base, gerador, tipo))
        verdade[tipo] += 1
    resultado = escrever_pcap(saida, quadros)
    saida.with_suffix(saida.suffix + ".json").write_text(json.dumps(verdade, indent=1),
                                                          encoding="utf-8")
    return {**resultado, "verdade": verdade}


def _bloco(tipo: int, corpo: bytes) -> bytes:
    corpo += b"\0" * (-len(corpo) % 4)
    total = len(corpo) + 12
    return struct.pack("<II", tipo, total) + corpo + struct.pack("<I", total)


def _opcao(codigo: int, valor: bytes) -> bytes:
    preenchido = valor + b"\0" * (-len(valor) % 4)
    return struct.pack("<HH", codigo, len(valor)) + preenchido


def _shb() -> bytes:
    return _bloco(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))


def _idb_nanossegundos(nome: str, linktype: int = 1) -> bytes:
    opcoes = _opcao(2, nome.encode()) + _opcao(9, bytes([9])) + _opcao(0, b"")  # if_name, if_tsresol=1e-9
    return _bloco(1, struct.pack("<HHI", linktype, 0, 262144) + opcoes)


def _epb_ns(dados: bytes, instante_ns: int, indice_interface: int) -> bytes:
    return _bloco(6, struct.pack("<IIIII", indice_interface, instante_ns >> 32,
                                 instante_ns & 0xFFFFFFFF, len(dados), len(dados)) + dados)


def gerar_c08(semente: int, saida: Path) -> dict:
    """PCAPNG com 3 interfaces (IDBs) e resolução de nanossegundos (if_tsresol=1e-9)."""
    gerador = random.Random(semente)
    n_interfaces = gerador.randint(2, 4)
    total = gerador.randint(40, 150)
    saida.parent.mkdir(parents=True, exist_ok=True)
    contagem_por_interface = [0] * n_interfaces
    instante_ns = 1_700_000_000_000_000_000
    with open(saida, "wb") as arquivo:
        arquivo.write(_shb())
        for indice in range(n_interfaces):
            arquivo.write(_idb_nanossegundos(f"iface{indice}"))
        for _ in range(total):
            interface = gerador.randrange(n_interfaces)
            dados = udp(gerador.randbytes(gerador.randint(20, 300)))
            instante_ns += gerador.randint(100, 5_000_000)  # passo sub-microssegundo às vezes
            arquivo.write(_epb_ns(dados, instante_ns, interface))
            contagem_por_interface[interface] += 1
    verdade = {"packets": total, "interfaces": n_interfaces,
              "packets_por_interface": contagem_por_interface, "if_tsresol": "1e-9"}
    saida.with_suffix(saida.suffix + ".json").write_text(json.dumps(verdade, indent=1),
                                                          encoding="utf-8")
    return verdade


GERADORES = {"C07": gerar_c07, "C08": gerar_c08, "C09": gerar_c09, "C10": gerar_c10}


if __name__ == "__main__":
    familia_arg, semente_arg, saida_arg = sys.argv[1:4]
    resultado = GERADORES[familia_arg](int(semente_arg), Path(saida_arg))
    print(json.dumps(resultado, default=str))
