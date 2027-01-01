"""Grupo C: diagnóstico.

35 regras (amostra estratificada por categoria das 50) com cenário positivo e
controle negativo, mais 15 defeitos injetados em que a mensagem precisa
localizar o problema. Latência automática não é tempo humano de depuração.
"""

from experiments.cases import OK, Group

G = Group("DBG", 60)

# regra: (condição presente, controle sem a condição)
RULE_SCENARIOS = {
    # tcp (6 de 8)
    "tcp.no_syn_ack": ("SYN repetido sem resposta", "handshake completo"),
    "tcp.handshake_unfinished": ("SYN e SYN-ACK sem ACK final", "handshake completo"),
    "tcp.connection_refused": ("SYN respondido com RST", "RST após handshake completo"),
    "tcp.reset": ("conexão encerrada por RST", "encerramento por FIN"),
    "tcp.overlap_conflict": ("mesma sequência com bytes diferentes", "reenvio com bytes idênticos"),
    "tcp.missing_segments": ("lacuna nunca confirmada", "lacuna confirmada pelo receptor"),
    # performance (5 de 8)
    "tcp.retransmission": ("1 reenvio (limiar mínimo 1)", "nenhum reenvio"),
    "tcp.duplicate_acks": ("3 ACKs duplicados (limiar 3)", "2 ACKs duplicados"),
    "tcp.zero_window": ("janela anunciada 0", "janela 65000"),
    "tcp.slow_handshake": ("RTT de 1,001 s (limiar 1,0 s)", "RTT de 0,999 s"),
    "http.slow": ("resposta após 2,001 s (limiar 2,0 s)", "resposta após 1,999 s"),
    # dns (8 de 11)
    "dns.no_response": ("consulta sem resposta e 10 s de captura depois", "consulta respondida"),
    "dns.slow": ("resposta após 1,001 s (limiar 1,0 s)", "resposta após 0,999 s"),
    "dns.nxdomain": ("rcode 3", "rcode 0"),
    "dns.servfail": ("rcode 2", "rcode 3"),
    "dns.refused": ("rcode 5", "rcode 2"),
    "dns.id_mismatch": ("resposta com identificador diferente", "identificador igual"),
    "dns.repeated": ("3 consultas iguais (limiar 3)", "2 consultas iguais"),
    "dns.malformed": ("mensagem cortada em 3 bytes", "mensagem íntegra"),
    # tls (5 de 8)
    "tls.incomplete_handshake": ("ClientHello sem resposta", "handshake completo"),
    "tls.probable_rejection": ("registro cifrado de 19 bytes e encerramento",
                               "registro cifrado de 53 bytes e encerramento"),
    "tls.certificate_rejected": ("alerta de certificado (código 48)", "alerta sem relação (código 70)"),
    "tls.obsolete_version": ("servidor seleciona TLS 1.0", "servidor seleciona TLS 1.2"),
    "tls.unoffered_selection": ("suíte ausente do ClientHello", "suíte oferecida"),
    # http (4 de 6)
    "http.client_error": ("status 404", "status 200"),
    "http.server_error": ("status 500", "status 404"),
    "http.no_response": ("requisição sem resposta e conexão encerrada", "requisição respondida"),
    "http.incomplete": ("corpo 1 byte menor que Content-Length", "corpo completo"),
    # rede, enlace, captura, protocolo
    "icmp.unreachable": ("ICMP tipo 3 código 3", "ICMP tipo 11 código 0"),
    "icmp.packet_too_big": ("ICMP tipo 3 código 4", "ICMP tipo 3 código 3"),
    "arp.address_conflict": ("um IP anunciado por dois MACs", "um IP sempre no mesmo MAC"),
    "arp.no_reply": ("3 pedidos sem resposta (limiar 3)", "2 pedidos sem resposta"),
    "tcp.capture_loss": ("ACK cobre bytes ausentes da captura", "ACK não cobre os bytes ausentes"),
    "tcp.one_way": ("dados em um só sentido", "dados e ACKs nos dois sentidos"),
    "app.port_mismatch": ("bytes não HTTP na porta 80", "HTTP na porta 80"),
}
for rule, (positive, negative) in RULE_SCENARIOS.items():
    G.add(f"regra {rule}: {positive} × controle: {negative}", operation="analyze.capture",
          fixture="rule_scenario", params={"rule": rule, "positive": positive, "negative": negative},
          independent={"rule": rule},
          objective="medir detecção e falso positivo da regra com gabarito por construção",
          hypothesis="a regra dispara na condição e não dispara no controle",
          expected=f"{rule} presente no positivo e ausente no controle",
          accept=[OK, ("diagnostic.detected_positive", "==", True),
                  ("diagnostic.fired_negative", "==", False),
                  ("diagnostic.evidence_complete", "==", True)],
          measure="time.wall_seconds diagnostic.latency_seconds")

# defeito: (operação, classe esperada ou None quando o sinal é um aviso)
FAULTS = {
    "capture_truncated_record": ("pcap.read", None),
    "capture_bad_magic": ("pcap.read", "PcapReadError"),
    "config_unknown_key": ("config.parse", "ConfigError"),
    "config_threshold_wrong_type": ("config.parse", "ConfigError"),
    "config_unknown_rule": ("config.parse", "ConfigError"),
    "spec_unknown_field": ("pre.fit", "PreprocessingError"),
    "spec_identifier_field": ("pre.fit", "PreprocessingError"),
    "params_incoherent_scale": ("pre.serialize", "PreprocessingError"),
    "params_fingerprint_mismatch": ("pre.serialize", "PreprocessingError"),
    "params_missing_key": ("pre.serialize", "PreprocessingError"),
    "plugin_without_register": ("plugin.load", "PluginError"),
    "plugin_raises": ("plugin.load", "PluginError"),
    "plugin_world_writable": ("plugin.load", "PluginError"),
    "jsonl_invalid_line": ("pre.records", "PreprocessingError"),
    "dissector_raises": ("dissect.packets", None),
}
for fault, (operation, error) in FAULTS.items():
    accept = [("error.message", "contains", "fixture.locator")]
    accept.insert(0, ("error.class", "==", error) if error else OK)
    G.add(f"defeito injetado: {fault}", operation=operation, fixture="fault_input",
          params={"fault": fault}, independent={"fault": fault},
          objective="verificar se a saída localiza um defeito conhecido",
          expected=("exceção " + error if error else "aviso, sem exceção")
          + " cuja mensagem contém o localizador do defeito",
          accept=accept, measure="time.wall_seconds diagnostic.latency_seconds")
CASES = G.cases
