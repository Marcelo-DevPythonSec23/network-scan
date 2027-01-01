"""Grupo G: robustez e validação de entrada. Gabarito tirado do contrato do leitor."""

from experiments.cases import OK, Group, same

G = Group("ROB", 60)
MEASURE = "time.wall_seconds memory.rss_peak_bytes"
WARNED = ("output.warnings", ">", 0)
CLEAN = ("output.warnings", "==", 0)
KEPT = same("output.packets", "valid_packets")


def add(text, operation, fixture, params, expected, accept, *, requires=""):
    G.add(text, operation=operation, fixture=fixture, params=params, expected=expected,
          accept=accept, measure=MEASURE, requires=requires,
          independent={"fault": params.get("fault") or params.get("case")},
          objective="verificar falha segura e classificada diante de entrada ou condição adversa")


def raises(error):
    return [("error.class", "==", error)]


def capture(fault, fmt, text, error=None, warned=True):
    expected = f"{error}" if error else "pacotes íntegros preservados" + (" com aviso" if warned else "")
    accept = raises(error) if error else [OK, KEPT, WARNED if warned else CLEAN]
    add(f"{fmt.upper()}: {text}", "pcap.read", "broken_capture", {"fault": fault, "format": fmt},
        expected, accept)


capture("empty_file", "pcap", "arquivo vazio", "PcapReadError")
capture("short_global_header", "pcap", "cabeçalho global de 23 bytes", "PcapReadError")
capture("bad_magic", "pcap", "magic inválido", "PcapReadError")
capture("header_only", "pcap", "somente cabeçalho global", warned=False)
capture("truncated_record_header", "pcap", "cabeçalho de registro cortado")
capture("truncated_record_data", "pcap", "dados do último registro cortados")
capture("implausible_length", "pcap", "incl_len acima de MAX_RECORD")
capture("exceeds_snaplen", "pcap", "incl_len maior que snaplen")
capture("exceeds_original", "pcap", "incl_len maior que orig_len")
capture("empty_file", "pcapng", "arquivo vazio", "PcapReadError")
capture("section_only", "pcapng", "somente SHB", warned=False)
capture("short_shb", "pcapng", "SHB menor que 28 bytes", "PcapReadError")
capture("bad_byte_order", "pcapng", "byte-order magic inválido", "PcapReadError")
capture("bad_block_length", "pcapng", "tamanho de bloco não múltiplo de 4", "PcapReadError")
capture("truncated_block", "pcapng", "último bloco cortado")
capture("trailer_mismatch", "pcapng", "tamanho final inconsistente")
capture("unknown_interface", "pcapng", "EPB de interface inexistente")
capture("epb_overflow", "pcapng", "captured_len maior que o bloco")
capture("short_idb", "pcapng", "IDB incompleto")
capture("unknown_block", "pcapng", "bloco de tipo desconhecido", warned=False)

for fault, text, malformed in (
        ("unsupported_linktype", "linktype não suportado", False),
        ("short_ethernet", "quadro Ethernet de 10 bytes", False),
        ("ipv4_short", "cabeçalho IPv4 cortado", True),
        ("ipv4_bad_ihl", "IPv4 com IHL menor que 5", True),
        ("ipv4_bad_version", "IPv4 com versão errada", True),
        ("ipv6_short", "cabeçalho IPv6 cortado", True),
        ("ipv6_bad_extension", "cadeia de extensão IPv6 cortada", True),
        ("tcp_short", "segmento TCP menor que 20 bytes", True),
        ("tcp_bad_offset", "data offset TCP inválido", True),
        ("udp_bad_length", "comprimento UDP impossível", False),
        ("dns_compression_loop", "DNS com laço de compressão", False),
        ("http_conflicting_length", "HTTP com Content-Length contraditório", False),
        ("tls_truncated_hello", "ClientHello TLS incompleto", False)):
    accept = [OK, same("output.packets", "packets")]
    if malformed:
        accept.append(("output.malformed", ">", 0))
    add(f"quadro adverso: {text}", "analyze.capture", "broken_packet", {"fault": fault},
        "análise concluída; os demais pacotes são preservados", accept)


def env(fault, operation, text, accept, *, requires=""):
    add(text, operation, "environment_fault", {"fault": fault}, text + ": falha segura", accept,
        requires=requires)


env("invalid_json_config", "config.parse", "configuração com JSON inválido", raises("ConfigError"))
env("nan_threshold", "config.parse", "limiar NaN na configuração", raises("ConfigError"))
env("negative_threshold", "config.parse", "limiar negativo", raises("ConfigError"))
env("zero_queue", "config.parse", "queue_packets igual a zero", raises("ConfigError"))
env("missing_config_file", "config.parse", "arquivo de configuração inexistente", raises("ConfigError"))
env("huge_jsonl_line", "pre.records", "linha JSONL acima de 1 MiB", raises("PreprocessingError"))
env("duplicate_json_keys", "pre.records", "chave repetida em JSONL", raises("PreprocessingError"))
env("deeply_nested_json", "pre.records", "JSON com aninhamento extremo", raises("PreprocessingError"))
env("csv_formula_injection", "csv.render", "célula iniciada por fórmula é neutralizada",
    [OK, ("output.matches_expected", "==", True)])
env("repeated_malformed", "analyze.capture", "100 mil quadros malformados repetidos", [OK])
env("warning_flood", "pcap.read", "excesso de avisos fica limitado",
    [OK, ("output.warnings", "<=", 201)])
env("max_flows_overflow", "pipeline.replay", "excesso de fluxos provoca descarte contado",
    [OK, ("live.evicted_flows", ">", 0)])
env("stop_midway", "pipeline.replay", "interrupção por stop() analisa o que já foi capturado",
    [OK, ("live.end_reason", "==", "stopped"), ("live.unaccounted", "==", 0),
     ("data.leaked_threads", "==", 0)])
env("source_raises_midway", "pipeline.replay", "origem que levanta exceção no meio",
    [OK, ("live.end_reason", "==", "error"), ("data.leaked_threads", "==", 0)])
env("unreadable_file", "pcap.read", "arquivo sem permissão de leitura", raises("PermissionError"),
    requires="non_root")
env("existing_output", "capture.write", "saída existente não é sobrescrita",
    [("error.class", "==", "FileExistsError"), ("data.preserved", "==", True)])
env("output_write_oserror", "pipeline.replay", "erro de E/S ao gravar saída",
    [("error.class", "==", "OSError"), ("data.leaked_threads", "==", 0), ("data.preserved", "==", True)])
CASES = G.cases
