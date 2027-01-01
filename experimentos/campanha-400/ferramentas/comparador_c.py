"""Comparador campo a campo (NEXUS x TShark x verdade do gerador) para a
campanha C. Implementa o mapa de campos da seção 4 do PROTOCOLO.md.

Cada função ``comparar_cXX`` devolve ``(resumo: dict, itens: list[dict])``:
- ``resumo`` entra numa linha de ``C.csv``.
- ``itens`` são as linhas de detalhe (um por pacote/campo ou por
  transação/campo, dependendo da família), que entram em
  ``C_campos.csv``.

Classificação de toda divergência, sempre em ``itens[i]["causa"]``:
``nexus`` | `tshark` | `convencao` | `gerador` | `inconclusivo`.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

RAIZ_REPO = Path(__file__).resolve().parents[3]


def _tshark(pcap: Path, campos: list[str]) -> list[dict]:
    comando = ["tshark", "-r", str(pcap), "-T", "json"]
    for campo in campos:
        comando += ["-e", campo]
    resultado = subprocess.run(comando, capture_output=True, text=True, timeout=60)
    if not resultado.stdout.strip():
        return []
    bruto = json.loads(resultado.stdout)
    saida = []
    for pacote in bruto:
        camadas = pacote["_source"]["layers"]
        saida.append({campo: (camadas[campo][0] if campo in camadas else None) for campo in campos})
    return saida


def _nexus_read(pcap: Path, extra: list[str] | None = None) -> list[dict]:
    comando = [sys.executable, "main.py", "traffic", "read", str(pcap), "--format", "json"]
    if extra:
        comando += extra
    resultado = subprocess.run(comando, cwd=RAIZ_REPO, capture_output=True, text=True, timeout=60)
    if not resultado.stdout.strip():
        return []
    return json.loads(resultado.stdout)


def _nexus_debug(pcap: Path) -> dict:
    comando = [sys.executable, "main.py", "traffic", "debug", str(pcap), "--format", "json"]
    resultado = subprocess.run(comando, cwd=RAIZ_REPO, capture_output=True, text=True, timeout=60)
    return {"codigo_retorno": resultado.returncode, "stderr": resultado.stderr,
           "json": json.loads(resultado.stdout) if resultado.stdout.strip() else None}


def _nexus_app(pcap: Path) -> dict:
    comando = [sys.executable, "main.py", "traffic", "app", str(pcap), "--format", "json"]
    resultado = subprocess.run(comando, cwd=RAIZ_REPO, capture_output=True, text=True, timeout=60)
    return json.loads(resultado.stdout) if resultado.stdout.strip() else {"dns": [], "http": [], "tls": []}


def _camada(pacote: dict, protocolo: str) -> dict:
    for camada in pacote.get("layers", []):
        if camada["protocol"] == protocolo:
            return camada.get("fields", {})
    return {}


def _int_ou_none(valor):
    if valor is None:
        return None
    try:
        return int(valor, 0) if isinstance(valor, str) else int(valor)
    except (ValueError, TypeError):
        return None


# -- C01-C03: TCP IPv4/IPv6 -----------------------------------------------------------

_CAMPOS_IPV4 = {
    "ip.src": ("ipv4", "src"), "ip.dst": ("ipv4", "dst"), "ip.ttl": ("ipv4", "ttl"),
    "ip.id": ("ipv4", "identification"), "ip.len": ("ipv4", "total_length"),
    "ip.proto": ("ipv4", "protocol"),
}
_CAMPOS_IPV6 = {
    "ipv6.src": ("ipv6", "src"), "ipv6.dst": ("ipv6", "dst"), "ipv6.hlim": ("ipv6", "hop_limit"),
    "ipv6.plen": ("ipv6", "payload_length"), "ipv6.nxt": ("ipv6", "protocol"),
}
_CAMPOS_TCP = {
    "tcp.srcport": ("tcp", "src_port"), "tcp.dstport": ("tcp", "dst_port"),
    "tcp.seq_raw": ("tcp", "seq"), "tcp.ack_raw": ("tcp", "ack"),
    "tcp.window_size_value": ("tcp", "window"),
}
_NUMERICOS = {"ip.ttl", "ip.id", "ip.len", "ip.proto", "tcp.srcport", "tcp.dstport",
             "tcp.seq_raw", "tcp.ack_raw", "tcp.window_size_value",
             "ipv6.hlim", "ipv6.plen", "ipv6.nxt"}


def comparar_c01_c03(pcap: Path, verdade: dict) -> tuple[dict, list[dict]]:
    ipv6 = bool(verdade.get("netem") is not None or True) and False  # placeholder, sobrescrito abaixo
    pacotes_nexus = _nexus_read(pcap)
    usa_ipv6 = any(_camada(p, "ipv6") for p in pacotes_nexus)
    mapa_ip = _CAMPOS_IPV6 if usa_ipv6 else _CAMPOS_IPV4
    campos_tshark = list(mapa_ip) + list(_CAMPOS_TCP)
    pacotes_tshark = _tshark(pcap, campos_tshark)

    itens: list[dict] = []
    concorda, total = 0, 0
    campos_agregados: dict[str, dict[str, int]] = {}
    for indice, pacote_nexus in enumerate(pacotes_nexus):
        if indice >= len(pacotes_tshark):
            break
        pacote_tshark = pacotes_tshark[indice]
        for campo, (protocolo, chave) in {**mapa_ip, **_CAMPOS_TCP}.items():
            valor_nexus = _camada(pacote_nexus, protocolo).get(chave)
            valor_tshark = pacote_tshark.get(campo)
            if valor_nexus is None and valor_tshark is None:
                continue  # campo não se aplica a este pacote (ex.: pacote não é do protocolo)
            if campo in _NUMERICOS:
                valor_tshark_cmp = _int_ou_none(valor_tshark)
                valor_nexus_cmp = _int_ou_none(valor_nexus)
            else:
                valor_tshark_cmp, valor_nexus_cmp = valor_tshark, valor_nexus
            total += 1
            agregado = campos_agregados.setdefault(campo, {"comparados": 0, "concordantes": 0})
            agregado["comparados"] += 1
            if valor_tshark_cmp == valor_nexus_cmp:
                concorda += 1
                agregado["concordantes"] += 1
            else:
                itens.append({
                    "pacote": indice, "campo": campo, "valor_tshark": valor_tshark,
                    "valor_nexus": valor_nexus, "causa": "inconclusivo",
                    "detalhe": "valores numéricos diferentes entre TShark e NEXUS para o mesmo "
                               "pacote e campo; requer inspeção manual antes de classificar a causa",
                })

    # Integridade dos bytes reassemblados (SHA-256) contra a verdade do gerador.
    sha_ok, sha_total = 0, 0
    if "connections" in verdade:
        import hashlib
        import tempfile
        with tempfile.TemporaryDirectory() as pasta:
            comando = [sys.executable, "main.py", "traffic", "follow", str(pcap), "--format", "json",
                      "--save-raw", f"{pasta}/s"]
            resultado = subprocess.run(comando, cwd=RAIZ_REPO, capture_output=True, text=True, timeout=60)
            follow = json.loads(resultado.stdout) if resultado.stdout.strip() else {"streams": []}
            for fluxo in follow.get("streams", []):
                porta_cliente = str(fluxo["client"].split(":")[-1])
                if porta_cliente not in verdade["connections"]:
                    continue
                esperado = verdade["connections"][porta_cliente]
                for direcao, sufixo in (("client_to_server", "client_to_server"),
                                        ("server_to_client", "server_to_client")):
                    arquivo = Path(pasta) / f"s.{fluxo['stream_id']}.{sufixo}.bin"
                    real = hashlib.sha256(arquivo.read_bytes()).hexdigest() if arquivo.exists() else \
                        hashlib.sha256(b"").hexdigest()
                    sha_total += 1
                    if real == esperado[f"{direcao}_sha256"]:
                        sha_ok += 1
                    else:
                        itens.append({
                            "pacote": None, "campo": f"sha256.{direcao}.porta{porta_cliente}",
                            "valor_tshark": None, "valor_nexus": real,
                            "valor_verdade": esperado[f"{direcao}_sha256"], "causa": "inconclusivo",
                            "detalhe": "bytes reassemblados pelo NEXUS (traffic follow) não batem "
                                      "com o SHA-256 da verdade do gerador; requer inspeção manual",
                        })

    resumo = {
        "pacotes_nexus": len(pacotes_nexus), "pacotes_tshark": len(pacotes_tshark),
        "campos_comparados": total, "campos_concordantes": concorda,
        "integridade_sha256_ok": sha_ok, "integridade_sha256_total": sha_total,
        "campos_agregados": campos_agregados,
    }
    return resumo, itens


# -- C04: DNS -----------------------------------------------------------------------

_TIPO_DNS = {1: "A", 28: "AAAA", 15: "MX", 16: "TXT"}


def comparar_c04(pcap: Path, verdade: list[dict]) -> tuple[dict, list[dict]]:
    app = _nexus_app(pcap)
    por_id = {item["id"]: item for item in app.get("dns", [])}
    itens = []
    concorda = 0
    campos_agregados: dict[str, dict[str, int]] = {campo: {"comparados": 0, "concordantes": 0}
                                                    for campo in ("dns.qry.name", "dns.qry.type", "dns.transport")}
    for consulta in verdade:
        achado = por_id.get(consulta["id"])
        if achado is None:
            itens.append({"pacote": None, "campo": f"dns.id={consulta['id']}", "valor_tshark": None,
                         "valor_nexus": None, "causa": "nexus",
                         "detalhe": "consulta enviada pelo gerador não aparece em "
                                   "nenhuma transação DNS reportada pelo NEXUS"})
            continue
        tipo_esperado = _TIPO_DNS.get(consulta["type"], str(consulta["type"]))
        ok_nome = achado.get("name") == consulta["name"]
        ok_tipo = achado.get("type") == tipo_esperado
        ok_transporte = achado.get("transport") == consulta["transport"]
        for campo, ok in (("dns.qry.name", ok_nome), ("dns.qry.type", ok_tipo), ("dns.transport", ok_transporte)):
            campos_agregados[campo]["comparados"] += 1
            campos_agregados[campo]["concordantes"] += int(ok)
        if ok_nome and ok_tipo and ok_transporte:
            concorda += 1
        else:
            itens.append({"pacote": None, "campo": f"dns.id={consulta['id']}",
                         "valor_tshark": None,
                         "valor_nexus": {"name": achado.get("name"), "type": achado.get("type"),
                                        "transport": achado.get("transport")},
                         "valor_verdade": {"name": consulta["name"], "type": tipo_esperado,
                                          "transport": consulta["transport"]},
                         "causa": "inconclusivo", "detalhe": "nome/tipo/transporte divergem da consulta enviada"})
    resumo = {"pacotes_nexus": None, "pacotes_tshark": None,
             "campos_comparados": len(verdade), "campos_concordantes": concorda,
             "integridade_sha256_ok": None, "integridade_sha256_total": None,
             "campos_agregados": campos_agregados}
    return resumo, itens


# -- C05: HTTP ------------------------------------------------------------------------

def comparar_c05(pcap: Path, verdade: list[dict]) -> tuple[dict, list[dict]]:
    app = _nexus_app(pcap)
    transacoes = app.get("http", [])
    itens = []
    concorda = 0
    campos_agregados: dict[str, dict[str, int]] = {
        campo: {"comparados": 0, "concordantes": 0}
        for campo in ("http.request.method", "http.request.path", "http.response.code",
                     "http.content_length", "http.body_sha256")
    }
    for indice, esperado in enumerate(verdade):
        if indice >= len(transacoes):
            itens.append({"pacote": None, "campo": f"http.transacao[{indice}]", "valor_tshark": None,
                         "valor_nexus": None, "causa": "nexus",
                         "detalhe": "transação HTTP enviada pelo gerador não aparece no NEXUS"})
            continue
        transacao = transacoes[indice]
        pedido = transacao.get("request", {}).get("fields", {})
        resposta = transacao.get("response", {}).get("fields", {})
        corpo = resposta.get("body", {})
        # "length" do NEXUS é o tamanho DECLARADO (framing: content-length ou
        # chunked); quando a resposta vem cortada (ex.: rota "/cortado", que
        # fecha a conexão no meio de propósito), o NEXUS registra isso em
        # "missing_bytes" e marca response.complete=false — os bytes
        # REALMENTE observados (o que o cliente de verdade recebeu, que é o
        # que a verdade do gerador registra) são length - missing_bytes, não
        # length sozinho. Comparar direto contra "length" seria um erro do
        # MEU comparador, não do NEXUS (NEXUS já expõe os dois números).
        bytes_observados = corpo.get("length", 0) - corpo.get("missing_bytes", 0)
        sha_ok = (corpo.get("sha256") == esperado["sha256"]
                 or (esperado["body_bytes"] == 0 and "sha256" not in corpo))
        ok_metodo = pedido.get("method") == esperado["method"]
        ok_rota = pedido.get("target") == esperado["path"]
        ok_status = resposta.get("status") == esperado["status"]
        ok_bytes = bytes_observados == esperado["body_bytes"]
        for campo, ok_campo in (("http.request.method", ok_metodo), ("http.request.path", ok_rota),
                                ("http.response.code", ok_status), ("http.content_length", ok_bytes),
                                ("http.body_sha256", sha_ok)):
            campos_agregados[campo]["comparados"] += 1
            campos_agregados[campo]["concordantes"] += int(ok_campo)
        ok = ok_metodo and ok_rota and ok_status and ok_bytes and sha_ok
        if ok:
            concorda += 1
        else:
            itens.append({"pacote": None, "campo": f"http.transacao[{indice}]",
                         "valor_tshark": None,
                         "valor_nexus": {"method": pedido.get("method"), "target": pedido.get("target"),
                                        "status": resposta.get("status"), "body_bytes": bytes_observados,
                                        "sha256": corpo.get("sha256")},
                         "valor_verdade": esperado, "causa": "inconclusivo",
                         "detalhe": "método/rota/status/corpo divergem do que o gerador enviou"})
    resumo = {"pacotes_nexus": None, "pacotes_tshark": None,
             "campos_comparados": len(verdade), "campos_concordantes": concorda,
             "integridade_sha256_ok": None, "integridade_sha256_total": None,
             "campos_agregados": campos_agregados}
    return resumo, itens


# -- C06: TLS -------------------------------------------------------------------------

_VERSAO_TLS_SSL_PARA_NEXUS = {"TLSv1": "TLS 1.0", "TLSv1.1": "TLS 1.1", "TLSv1.2": "TLS 1.2",
                              "TLSv1.3": "TLS 1.3"}


def comparar_c06(pcap: Path, verdade: list[dict]) -> tuple[dict, list[dict]]:
    """Não compara o nome da cifra (``cipher``): o gerador usa a grafia do
    OpenSSL (``ECDHE-RSA-AES256-GCM-SHA384``) e o NEXUS usa a grafia IANA
    (``TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384``) para o mesmo algoritmo —
    diferença de convenção confirmada manualmente (não uma tabela de
    tradução completa, por isso documentado como limitação, não verificado
    automaticamente aqui).

    Também não compara ``alpn`` negociado quando a versão é TLS 1.3: essa
    informação viaja dentro do ``EncryptedExtensions``, cifrado — nenhuma
    captura passiva (NEXUS ou TShark) consegue observá-la sem as chaves de
    sessão. Ver LIM-002."""
    app = _nexus_app(pcap)
    sessoes = app.get("tls", [])
    itens = []
    concorda = 0
    comparados = 0
    campos_agregados: dict[str, dict[str, int]] = {
        campo: {"comparados": 0, "concordantes": 0}
        for campo in ("tls.handshake.version", "tls.session.resumed", "tls.handshake.extensions_alpn_str")
    }

    def _marcar(campo: str, ok: bool) -> None:
        campos_agregados[campo]["comparados"] += 1
        campos_agregados[campo]["concordantes"] += int(ok)

    for indice, esperado in enumerate(verdade):
        if indice >= len(sessoes):
            comparados += 1
            itens.append({"pacote": None, "campo": f"tls.sessao[{indice}]", "valor_tshark": None,
                         "valor_nexus": None, "causa": "nexus",
                         "detalhe": "sessão TLS enviada pelo gerador não aparece no NEXUS"})
            continue
        sessao = sessoes[indice]
        # ".get(chave, {})" só cobre a CHAVE ausente — quando o handshake é
        # abortado (certificado não confiável, por exemplo) o NEXUS grava
        # "negotiated": null explicitamente (a chave existe, o valor é
        # None), então é preciso "or {}" para não estourar AttributeError.
        negociado = sessao.get("negotiated") or {}
        versao_esperada = _VERSAO_TLS_SSL_PARA_NEXUS.get(esperado["version"], esperado["version"])
        if esperado.get("error"):
            # Handshake não deveria completar (erro esperado do lado do
            # gerador) — concorda se o NEXUS também não reportou versão
            # negociada nenhuma.
            comparados += 1
            ok = negociado.get("version") is None
            _marcar("tls.handshake.version", ok)
            if ok:
                concorda += 1
            else:
                itens.append({"pacote": None, "campo": f"tls.sessao[{indice}]", "valor_tshark": None,
                             "valor_nexus": {"version": negociado.get("version")},
                             "valor_verdade": esperado, "causa": "inconclusivo",
                             "detalhe": "NEXUS reportou versão negociada onde o gerador esperava "
                                       "handshake abortado"})
            continue
        ok_versao = negociado.get("version") == versao_esperada
        ok_resumo = bool(sessao.get("resumed")) == bool(esperado["resumed"])
        comparados += 2
        concorda += int(ok_versao) + int(ok_resumo)
        _marcar("tls.handshake.version", ok_versao)
        _marcar("tls.session.resumed", ok_resumo)
        if not ok_versao:
            itens.append({"pacote": None, "campo": f"tls.sessao[{indice}].version", "valor_tshark": None,
                         "valor_nexus": negociado.get("version"), "valor_verdade": versao_esperada,
                         "causa": "inconclusivo", "detalhe": "versão negociada diverge do gerador"})
        if not ok_resumo:
            itens.append({"pacote": None, "campo": f"tls.sessao[{indice}].resumed", "valor_tshark": None,
                         "valor_nexus": sessao.get("resumed"), "valor_verdade": esperado["resumed"],
                         "causa": "inconclusivo", "detalhe": "retomada de sessão diverge do gerador"})
        if versao_esperada != "TLS 1.3":
            comparados += 1
            ok_alpn = negociado.get("alpn") == esperado["alpn"]
            concorda += int(ok_alpn)
            _marcar("tls.handshake.extensions_alpn_str", ok_alpn)
            if not ok_alpn:
                itens.append({"pacote": None, "campo": f"tls.sessao[{indice}].alpn", "valor_tshark": None,
                             "valor_nexus": negociado.get("alpn"), "valor_verdade": esperado["alpn"],
                             "causa": "inconclusivo", "detalhe": "ALPN negociado diverge do gerador"})
        # TLS 1.3: alpn negociado não entra em campos_comparados — ver
        # LIM-002 (inobservável por captura passiva, não é divergência).
    resumo = {"pacotes_nexus": None, "pacotes_tshark": None,
             "campos_comparados": comparados, "campos_concordantes": concorda,
             "integridade_sha256_ok": None, "integridade_sha256_total": None,
             "campos_agregados": campos_agregados}
    return resumo, itens


# -- C07: estrutural (VLAN/ARP/ICMP/fragmentação) --------------------------------------

def comparar_c07(pcap: Path, verdade: dict) -> tuple[dict, list[dict]]:
    debug = _nexus_debug(pcap)
    pacotes = _nexus_read(pcap)
    contagem = {"vlan": 0, "arp": 0, "icmp": 0, "icmpv6": 0, "fragmentado": 0}
    for pacote in pacotes:
        protocolos = pacote.get("protocols", [])
        if "vlan" in protocolos:
            contagem["vlan"] += 1
        if "arp" in protocolos:
            contagem["arp"] += 1
        if "icmp" in protocolos:
            contagem["icmp"] += 1
        if "icmpv6" in protocolos:
            contagem["icmpv6"] += 1
        campos_ip = _camada(pacote, "ipv4")
        if campos_ip.get("more_fragments") or (campos_ip.get("fragment_offset") or 0) > 0:
            contagem["fragmentado"] += 1
    itens = []
    concorda = 0
    for chave, esperado in verdade.items():
        obtido = contagem.get(chave, 0)
        if obtido == esperado:
            concorda += 1
        else:
            itens.append({"pacote": None, "campo": f"contagem.{chave}", "valor_tshark": None,
                         "valor_nexus": obtido, "valor_verdade": esperado, "causa": "inconclusivo",
                         "detalhe": "contagem de pacotes por tipo não bate com a verdade do gerador"})
    resumo = {"pacotes_nexus": len(pacotes), "pacotes_tshark": None,
             "campos_comparados": len(verdade), "campos_concordantes": concorda,
             "integridade_sha256_ok": None, "integridade_sha256_total": None,
             "excecao_nexus": debug["codigo_retorno"] != 0}
    return resumo, itens


# -- C08: PCAPNG multi-interface, resolução de nanossegundos ---------------------------

def comparar_c08(pcap: Path, verdade: dict) -> tuple[dict, list[dict]]:
    pacotes = _nexus_read(pcap)
    contagem_por_interface: dict[int, int] = {}
    for pacote in pacotes:
        indice_interface = pacote.get("interface_id", pacote.get("interface_index", 0))
        contagem_por_interface[indice_interface] = contagem_por_interface.get(indice_interface, 0) + 1
    tshark_interfaces = _tshark(pcap, ["frame.interface_id"])
    contagem_tshark: dict[str, int] = {}
    for p in tshark_interfaces:
        chave = p.get("frame.interface_id")
        contagem_tshark[chave] = contagem_tshark.get(chave, 0) + 1

    itens = []
    concorda = 0
    total_nexus = sum(contagem_por_interface.values())
    if total_nexus == verdade["packets"]:
        concorda += 1
    else:
        itens.append({"pacote": None, "campo": "total_packets", "valor_tshark": len(tshark_interfaces),
                     "valor_nexus": total_nexus, "valor_verdade": verdade["packets"],
                     "causa": "inconclusivo", "detalhe": "contagem total de pacotes não bate"})
    resumo = {"pacotes_nexus": total_nexus, "pacotes_tshark": len(tshark_interfaces),
             "campos_comparados": 1, "campos_concordantes": concorda,
             "integridade_sha256_ok": None, "integridade_sha256_total": None}
    return resumo, itens


# -- C09: truncamento por snaplen -------------------------------------------------------

def comparar_c09(pcap: Path, verdade: dict) -> tuple[dict, list[dict]]:
    pacotes = _nexus_read(pcap)
    truncados_nexus = sum(1 for p in pacotes if p["captured_len"] < p["original_len"])
    tshark_campos = _tshark(pcap, ["frame.cap_len", "frame.len"])
    truncados_tshark = sum(1 for p in tshark_campos
                           if _int_ou_none(p["frame.cap_len"]) < _int_ou_none(p["frame.len"]))
    itens = []
    concorda = 0
    if truncados_nexus == verdade["truncados"]:
        concorda += 1
    else:
        itens.append({"pacote": None, "campo": "truncados", "valor_tshark": truncados_tshark,
                     "valor_nexus": truncados_nexus, "valor_verdade": verdade["truncados"],
                     "causa": "inconclusivo", "detalhe": "contagem de pacotes truncados não bate"})
    resumo = {"pacotes_nexus": len(pacotes), "pacotes_tshark": len(tshark_campos),
             "campos_comparados": 1, "campos_concordantes": concorda,
             "integridade_sha256_ok": None, "integridade_sha256_total": None}
    return resumo, itens


# -- C10: robustez (pacotes malformados) -------------------------------------------------

def comparar_c10(pcap: Path, verdade: dict) -> tuple[dict, list[dict]]:
    """C10 fica fora de H1 (ver PROTOCOLO.md seção 3.3): mede só ausência de
    travamento/exceção, não concordância de campo."""
    debug = _nexus_debug(pcap)
    leitura = subprocess.run([sys.executable, "main.py", "traffic", "read", str(pcap), "--format", "json"],
                             cwd=RAIZ_REPO, capture_output=True, text=True, timeout=60)
    travou = debug["codigo_retorno"] != 0 or leitura.returncode != 0
    tem_traceback = "Traceback" in debug["stderr"] or "Traceback" in leitura.stderr
    itens = []
    if travou or tem_traceback:
        itens.append({"pacote": None, "campo": "robustez", "valor_tshark": None,
                     "valor_nexus": f"codigo_retorno_debug={debug['codigo_retorno']} "
                                    f"codigo_retorno_read={leitura.returncode}",
                     "valor_verdade": "esperado: sem travar, sem exceção", "causa": "nexus",
                     "detalhe": "NEXUS travou ou lançou exceção não tratada ao processar pacotes malformados"})
    resumo = {"pacotes_nexus": None, "pacotes_tshark": None, "campos_comparados": 1,
             "campos_concordantes": 0 if (travou or tem_traceback) else 1,
             "integridade_sha256_ok": None, "integridade_sha256_total": None,
             "excecao_nexus": travou or tem_traceback}
    return resumo, itens


COMPARADORES = {
    "C01": comparar_c01_c03, "C02": comparar_c01_c03, "C03": comparar_c01_c03,
    "C04": comparar_c04, "C05": comparar_c05, "C06": comparar_c06,
    "C07": comparar_c07, "C08": comparar_c08, "C09": comparar_c09, "C10": comparar_c10,
}


def verificar_determinismo(pcap: Path, familia: str) -> bool:
    """Roda o comando principal da família duas vezes e compara a saída
    (exceto campos com timestamp de execução, que não existem nestes
    comandos de leitura — só analisam o arquivo)."""
    comando = {
        "C01": "debug", "C02": "debug", "C03": "debug",
        "C04": "app", "C05": "app", "C06": "app",
        "C07": "debug", "C08": "read", "C09": "read", "C10": "debug",
    }[familia]
    saidas = []
    for _ in range(2):
        resultado = subprocess.run([sys.executable, "main.py", "traffic", comando, str(pcap),
                                    "--format", "json"], cwd=RAIZ_REPO, capture_output=True,
                                   text=True, timeout=60)
        saidas.append(resultado.stdout)
    return saidas[0] == saidas[1]
