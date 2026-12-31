"""Regras de diagnóstico: cada achado declara evidência, confiança e limites.

Categorias epistemológicas:

* ``OBSERVATION``: fato lido diretamente na captura.
* ``INFERENCE``: conclusão derivada de observações.
* ``HYPOTHESIS``: explicação possível, não confirmada.
* ``CONFIRMED``: conclusão que o próprio protocolo garante.

Nenhuma regra afirma causa quando só a consequência foi capturada, nem trata um
evento como ameaça.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING

from traffic.reassembly import CLIENT_TO_SERVER, TcpStream

if TYPE_CHECKING:
    from traffic.config import DiagnosticSettings
    from traffic.dissect import ApplicationData, DissectedPacket
    from traffic.transactions import DnsTransaction, HttpTransaction, TlsSession

_CAPTURE = "O ponto de captura pode não ver todos os pacotes (perda, filtro ou rota assimétrica)."
_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
_MAX_PACKETS = 50


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: str
    status: str
    title: str
    description: str
    limitations: tuple[str, ...] = ()
    alternatives: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {key: list(value) if isinstance(value, tuple) else value
                for key, value in vars(self).items()}


def _rules(*rules: Rule) -> dict[str, Rule]:
    return {rule.id: rule for rule in rules}


RULES = _rules(
    # TCP
    Rule("tcp.no_syn_ack", "tcp", "medium", "OBSERVATION", "Handshake TCP incompleto",
         "Houve SYN, mas nenhum SYN-ACK foi observado.", (_CAPTURE,),
         ("filtro descartando em silêncio", "servidor inativo ou sobrecarregado",
          "resposta por caminho não capturado")),
    Rule("tcp.handshake_unfinished", "tcp", "medium", "OBSERVATION", "Handshake TCP incompleto",
         "Houve SYN e SYN-ACK, mas não o ACK final do cliente.", (_CAPTURE,),
         ("SYN-ACK perdido no caminho até o cliente", "cliente que só testa portas")),
    Rule("tcp.connection_refused", "tcp", "medium", "CONFIRMED", "Conexão TCP recusada",
         "O SYN foi respondido com RST: algo no caminho recusou a conexão.",
         ("O RST pode vir do host ou de um equipamento intermediário.",),
         ("porta fechada", "firewall que rejeita com RST")),
    Rule("tcp.reset", "tcp", "low", "OBSERVATION", "Conexão TCP com RST",
         "A conexão foi encerrada por RST em vez da troca de FIN.",
         ("RST pode ser uso normal: alguns clientes fecham assim.",),
         ("aplicação encerrada ou com dados não lidos", "timeout de equipamento intermediário")),
    Rule("tcp.retransmission", "performance", "low", "INFERENCE",
         "Retransmissões TCP observadas", "Segmentos já vistos, ou já ultrapassados, foram reenviados.",
         ("Duplicação na captura é indistinguível de reenvio.",),
         ("perda na rede", "receptor lento", "RTT variável", "captura duplicada")),
    Rule("tcp.out_of_order", "performance", "info", "INFERENCE", "Possível fora de ordem TCP",
         "Segmentos chegaram ao ponto de captura fora da ordem de sequência.", (),
         ("caminhos paralelos", "reordenação pela própria captura")),
    Rule("tcp.duplicate_acks", "performance", "low", "OBSERVATION", "ACKs duplicados",
         "O receptor repetiu o mesmo ACK, sinal de que recebeu dados após uma lacuna.", (),
         ("segmento perdido", "segmento reordenado")),
    Rule("tcp.zero_window", "performance", "medium", "CONFIRMED", "Janela TCP zerada",
         "O receptor anunciou janela zero: o emissor foi obrigado a parar.",
         ("Mostra o receptor sem espaço, não o motivo.",),
         ("aplicação receptora lenta", "buffer de recepção pequeno")),
    Rule("tcp.window_exhausted", "performance", "low", "INFERENCE", "Janela TCP esgotada",
         "O emissor preencheu toda a janela anunciada; a vazão ficou limitada por ela.", (),
         ("janela pequena para o produto banda × atraso", "receptor lento")),
    Rule("tcp.out_of_window", "tcp", "low", "OBSERVATION", "Sequência TCP inesperada",
         "Dados além da janela anunciada pelo receptor.",
         ("Um anúncio de janela não capturado produz o mesmo sinal.",),
         ("captura incompleta", "pilha TCP não conforme", "segmento forjado")),
    Rule("tcp.capture_loss", "capture", "info", "INFERENCE", "Perda na própria captura",
         "O receptor confirmou bytes que não estão no arquivo: a captura os perdeu, não a rede.",
         (), ("descarte no kernel ou no buffer de captura", "parte do tráfego por outra interface")),
    Rule("tcp.missing_segments", "tcp", "low", "OBSERVATION", "Segmentos TCP ausentes",
         "Há bytes não capturados cuja entrega não foi confirmada.",
         ("Não é possível dizer se a perda foi da rede ou da captura.",)),
    Rule("tcp.overlap_conflict", "tcp", "high", "OBSERVATION", "Sobreposição TCP divergente",
         "A mesma faixa de sequência foi transmitida com conteúdos diferentes.",
         ("A captura não determina qual versão a aplicação recebeu.",),
         ("tentativa de evasão de inspeção", "equipamento que altera payload", "pilha defeituosa")),
    Rule("tcp.incomplete_termination", "tcp", "info", "OBSERVATION",
         "Encerramento TCP incompleto", "Só parte da troca de FIN/ACK foi observada.", (_CAPTURE,),
         ("half-close intencional", "captura interrompida antes do fim")),
    Rule("tcp.one_way", "capture", "low", "OBSERVATION", "Comunicação TCP em um só sentido",
         "Há dados de um lado e nenhum pacote do outro.", (_CAPTURE,),
         ("roteamento assimétrico", "espelhamento de porta parcial")),
    Rule("tcp.slow_handshake", "performance", "low", "OBSERVATION", "Handshake TCP lento",
         "O estabelecimento da conexão excedeu o limiar configurado.", (),
         ("latência de rede", "servidor sobrecarregado")),
    # DNS
    Rule("dns.no_response", "dns", "medium", "OBSERVATION",
         "Consultas DNS sem respostas observadas", "A consulta não teve resposta na captura.",
         (_CAPTURE,), ("servidor inacessível", "resposta bloqueada", "captura encerrada antes")),
    Rule("dns.slow", "dns", "low", "OBSERVATION", "Latência DNS elevada",
         "O tempo entre consulta e resposta excedeu o limiar configurado.", (),
         ("recursão até servidores distantes", "servidor sobrecarregado")),
    Rule("dns.nxdomain", "dns", "low", "CONFIRMED", "DNS NXDOMAIN",
         "O servidor afirmou que o nome não existe.", (),
         ("nome digitado errado", "sufixo de busca aplicado", "registro removido")),
    Rule("dns.servfail", "dns", "medium", "CONFIRMED", "DNS SERVFAIL",
         "O servidor declarou falha ao resolver a consulta.", (),
         ("falha no servidor autoritativo", "validação DNSSEC malsucedida")),
    Rule("dns.refused", "dns", "medium", "CONFIRMED", "DNS REFUSED",
         "O servidor recusou a consulta por política.", (),
         ("cliente fora da lista permitida", "servidor sem recursão")),
    Rule("dns.id_mismatch", "dns", "medium", "OBSERVATION", "Identificador DNS divergente",
         "Chegou resposta à pergunta pendente com outro identificador.", (),
         ("resposta tardia de consulta não capturada", "tentativa de envenenamento de cache")),
    Rule("dns.repeated", "dns", "low", "OBSERVATION", "Consulta DNS repetida",
         "A mesma consulta foi enviada várias vezes.", (),
         ("resposta perdida", "cliente com timeout curto")),
    Rule("dns.inconsistent", "dns", "info", "OBSERVATION", "Respostas DNS diferentes",
         "A mesma pergunta teve conjuntos de endereços sem nenhum item em comum.",
         ("Balanceamento por DNS produz isso normalmente.",),
         ("CDN ou balanceamento", "visões diferentes por servidor", "resposta adulterada")),
    Rule("dns.truncated", "dns", "info", "CONFIRMED", "Resposta DNS truncada",
         "A resposta UDP veio com o bit TC: o cliente deve repetir por TCP."),
    Rule("dns.tcp_fallback", "dns", "info", "INFERENCE", "DNS refeito por TCP",
         "Após uma resposta truncada, a consulta foi repetida por TCP."),
    Rule("dns.malformed", "dns", "medium", "OBSERVATION", "Mensagem DNS malformada",
         "A mensagem não obedece ao formato DNS.", (),
         ("outro protocolo na porta 53", "túnel", "implementação defeituosa")),
    # HTTP
    Rule("http.client_error", "http", "low", "CONFIRMED", "Resposta HTTP 4xx",
         "O servidor respondeu com erro atribuído à requisição."),
    Rule("http.server_error", "http", "medium", "CONFIRMED", "Resposta HTTP 5xx",
         "O servidor declarou falha própria.", (),
         ("erro da aplicação", "servidor de origem inacessível atrás de proxy")),
    Rule("http.no_response", "http", "medium", "OBSERVATION", "Requisição HTTP sem resposta",
         "A requisição não teve resposta observada na conexão.", (_CAPTURE,),
         ("servidor encerrou sem responder", "captura terminou antes")),
    Rule("http.incomplete", "http", "medium", "OBSERVATION", "Mensagem HTTP incompleta",
         "A mensagem tem menos bytes do que o próprio enquadramento anuncia.", (_CAPTURE,),
         ("conexão interrompida", "Content-Length errado")),
    Rule("http.malformed", "http", "low", "OBSERVATION", "Inconsistência em mensagem HTTP",
         "Os cabeçalhos violam a sintaxe ou se contradizem.",
         ("Contradições de tamanho podem ser interpretadas de modo diferente por cada servidor.",),
         ("cliente ou servidor defeituoso", "tentativa de request smuggling")),
    Rule("http.slow", "performance", "low", "OBSERVATION", "Resposta HTTP lenta",
         "O tempo até o primeiro byte excedeu o limiar configurado.",
         ("Inclui a rede e o processamento, sem separá-los.",)),
    Rule("http.protocol_switch", "http", "info", "CONFIRMED", "Mudança de protocolo",
         "A conexão HTTP passou a transportar outro protocolo."),
    # TLS
    Rule("tls.incomplete_handshake", "tls", "medium", "OBSERVATION", "Handshake TLS incompleto",
         "O handshake começou e não chegou à troca de dados cifrados.", (_CAPTURE,),
         ("cliente recusou o certificado", "sem versão ou suíte em comum",
          "equipamento intermediário interrompeu")),
    Rule("tls.alert", "tls", "medium", "OBSERVATION", "Alerta TLS",
         "Um dos lados enviou alerta em texto claro.",
         ("Alertas após a cifragem não são legíveis.",)),
    Rule("tls.certificate_rejected", "tls", "medium", "CONFIRMED", "Certificado TLS rejeitado",
         "Um alerta declara problema com o certificado."),
    Rule("tls.probable_rejection", "tls", "medium", "HYPOTHESIS",
         "Provável recusa cifrada no handshake TLS",
         "O cliente enviou um único registro cifrado do tamanho de um alerta e encerrou.",
         ("O conteúdo é cifrado; só o tamanho sustenta a hipótese.",),
         ("certificado não confiável", "cancelamento pelo cliente")),
    Rule("tls.obsolete_version", "tls", "medium", "CONFIRMED", "Versão TLS obsoleta selecionada",
         "O servidor selecionou versão anterior ao TLS 1.2 (RFC 8996)."),
    Rule("tls.unoffered_selection", "tls", "high", "CONFIRMED",
         "Seleção TLS não anunciada pelo cliente",
         "O servidor escolheu versão ou suíte ausente da lista do cliente.", (),
         ("implementação defeituosa", "adulteração no caminho")),
    Rule("tls.certificate_expired", "tls", "medium", "CONFIRMED",
         "Certificado fora da validade no instante da captura",
         "O instante da captura está fora do intervalo do certificado.",
         ("Depende do relógio da máquina que capturou.",)),
    Rule("tls.name_mismatch", "tls", "low", "INFERENCE", "Certificado não cobre o nome pedido",
         "O SNI não consta entre os nomes do certificado apresentado.",
         ("Só nomes alternativos (SAN) são comparados.",),
         ("certificado padrão do servidor", "configuração de host virtual", "interceptação")),
    Rule("tls.slow_handshake", "performance", "low", "OBSERVATION", "Handshake TLS lento",
         "O handshake TLS excedeu o limiar configurado."),
    Rule("app.port_mismatch", "protocol", "low", "OBSERVATION",
         "Conteúdo não corresponde à porta",
         "Os bytes não são do protocolo convencional dessa porta.", (),
         ("serviço em porta não convencional", "protocolo encapsulado")),
    # Rede e enlace
    Rule("icmp.unreachable", "network", "medium", "CONFIRMED", "Destino inalcançável (ICMP)",
         "Um host ou roteador informou que não entregou o pacote.",
         ("ICMP pode ser forjado.",)),
    Rule("icmp.time_exceeded", "network", "low", "CONFIRMED", "Limite de saltos excedido (ICMP)",
         "Um pacote foi descartado por TTL ou por timeout de remontagem.", (),
         ("traceroute em uso", "laço de roteamento")),
    Rule("icmp.packet_too_big", "network", "medium", "CONFIRMED", "Pacote maior que a MTU (ICMP)",
         "Um roteador recusou o pacote e informou a MTU do próximo salto."),
    Rule("arp.address_conflict", "link", "high", "OBSERVATION", "Um IP com mais de um MAC",
         "O mesmo endereço IPv4 foi anunciado por endereços MAC diferentes.",
         ("Failover legítimo (VRRP, cluster) produz o mesmo sinal.",),
         ("IP duplicado", "failover", "ARP spoofing")),
    Rule("arp.no_reply", "link", "low", "OBSERVATION", "ARP sem resposta",
         "Pedidos repetidos por um endereço não tiveram resposta observada.", (_CAPTURE,),
         ("host desligado", "resposta unicast fora do ponto de captura")),
    Rule("ndp.address_conflict", "link", "high", "OBSERVATION", "Um IPv6 com mais de um MAC",
         "O mesmo endereço IPv6 foi anunciado por endereços de enlace diferentes.",
         ("Proxy NDP e failover produzem o mesmo sinal.",),
         ("endereço duplicado", "failover", "NDP spoofing")),
)


@dataclass
class Finding:
    """Achado agregado: ocorrências iguais somam em ``count``."""

    rule: Rule
    severity: str
    confidence: str  # high | medium | low
    detail: str
    evidence: dict
    packets: list[int]
    flow: str | None
    first_seen: float
    last_seen: float
    count: int = 1
    group: str = ""
    notes: list[str] = field(default_factory=list)
    packet_total: int = 0

    @property
    def id(self) -> str:
        text = f"{self.rule.id}|{self.group}"
        return f"{self.rule.id}-{hashlib.sha256(text.encode()).hexdigest()[:10]}"

    def to_dict(self) -> dict:
        return {
            "id": self.id, "rule": self.rule.id, "severity": self.severity,
            "category": self.rule.category, "status": self.rule.status,
            "confidence": self.confidence, "title": self.rule.title,
            "description": f"{self.rule.description} {self.detail}".strip(),
            "count": self.count, "flow": self.flow, "packets": self.packets,
            "packet_total": self.packet_total,
            "first_seen": self.first_seen, "last_seen": self.last_seen,
            "evidence": self.evidence,
            "limitations": [*self.rule.limitations, *self.notes],
            "alternatives": list(self.rule.alternatives),
        }


class Diagnostics:
    """Aplica as regras e agrega os achados, respeitando a configuração."""

    def __init__(self, settings: "DiagnosticSettings | None" = None) -> None:
        if settings is None:
            from traffic.config import DiagnosticSettings
            settings = DiagnosticSettings()
        self._settings = settings
        self.limits = settings.thresholds
        self._disabled = frozenset(settings.disabled)
        self._found: dict[tuple[str, str], Finding] = {}
        self._answers: dict[tuple[str, str], frozenset[str]] = {}
        self._arp: dict[str, str] = {}
        self._ndp: dict[str, str] = {}
        self._arp_pending: dict[str, list[tuple[int, float]]] = {}

    # -- coleta ----------------------------------------------------------------

    def add(self, rule_id: str, group: object, *, detail: str = "", evidence: dict,
            packets: list[int], flow: str | None = None, first: float, last: float | None = None,
            confidence: str = "high", severity: str | None = None,
            notes: tuple[str, ...] = ()) -> Finding | None:
        rule = RULES[rule_id]
        severity = self._settings.severity.get(rule_id, severity or rule.severity)
        if rule_id in self._disabled \
                or _RANK[severity] < _RANK[self._settings.minimum_severity]:
            return None
        last = first if last is None else last
        packets = sorted(set(packets))
        known = self._found.get((rule_id, str(group)))
        if known is None:
            known = self._found[(rule_id, str(group))] = Finding(
                rule, severity, confidence, detail, evidence, packets[:_MAX_PACKETS], flow,
                first, last, group=str(group), notes=list(notes), packet_total=len(packets))
            return known
        known.count += 1
        known.packet_total += len(packets)
        known.packets = sorted({*known.packets, *packets})[:_MAX_PACKETS]
        known.first_seen, known.last_seen = min(known.first_seen, first), max(known.last_seen, last)
        if _RANK[severity] > _RANK[known.severity]:
            known.severity = severity
        return known

    def findings(self) -> list[Finding]:
        return sorted(self._found.values(), key=lambda item: (
            -_RANK[item.severity], item.rule.category, item.rule.id, item.first_seen, item.group))

    def drain(self) -> list[Finding]:
        """Entrega e esquece os achados; usado na captura contínua."""
        found = self.findings()
        self._found.clear()
        return found

    # -- TCP -------------------------------------------------------------------

    def stream(self, stream: TcpStream, application: "ApplicationData") -> None:
        limits, key = self.limits, stream.key
        group = f"{key}#{stream.stream_id}"
        shake, packets = stream.handshake, stream.packet_indexes
        notes = ("A conexão foi concluída por limite de memória, não pelo seu fim.",) \
            if stream.closed_by == "memory_limit" else ()

        def add(rule: str, evidence: dict, where: list[int], *, detail: str = "",
                confidence: str = "high", severity: str | None = None) -> None:
            self.add(rule, group, detail=detail, evidence={"flow": key, **evidence},
                     packets=where, flow=key, first=stream.first_seen, last=stream.last_seen,
                     confidence="low" if notes else confidence, severity=severity, notes=notes)

        resets = stream.termination["resets"]
        reset_packets = [item["packet_index"] for item in resets]
        client = f"{stream.client[0]}:{stream.client[1]}"
        opened = shake["syn_packet"] is not None
        both = all(side.packet_count for side in stream.directions.values())
        if opened and shake["synack_packet"] is None and not shake["complete"]:
            refused = [item for item in resets if item["src"] != client]
            evidence = {"syn_packet": shake["syn_packet"], "packet_indexes": packets[:20]}
            if refused:
                add("tcp.connection_refused", {**evidence, "reset_packet":
                                               refused[0]["packet_index"]}, packets)
            else:
                add("tcp.no_syn_ack", evidence, packets,
                    confidence="high" if len(packets) > 1 else "medium")
        elif opened and not shake["complete"]:
            add("tcp.handshake_unfinished", {**shake, "packet_indexes": packets[:20]}, packets)
        if resets:
            add("tcp.reset", {"rst_count": len(resets), "resets": resets[:10],
                              "state": stream.state, "packet_indexes": packets[:20]},
                reset_packets, severity="info" if stream.state == "closed" else None)

        by_kind: dict[str, list[int]] = {}
        for event in stream.events:
            by_kind.setdefault(event["kind"], []).append(event["packet_index"])
        resent = [index for kind, where in by_kind.items()
                  if kind.endswith("retransmission") for index in where]
        if len(resent) >= max(limits.tcp_retransmissions_min, 1):
            add("tcp.retransmission", {
                "retransmissions": len(resent), "packet_count": len(packets),
                "kinds": {kind: len(where) for kind, where in by_kind.items()
                          if kind.endswith("retransmission")},
                "packet_indexes": sorted(resent)[:20]}, resent,
                severity="medium" if len(resent) >= limits.tcp_retransmissions_medium else None)
        for kind, rule, minimum in (
                ("out_of_order", "tcp.out_of_order", limits.tcp_out_of_order_min),
                ("duplicate_ack", "tcp.duplicate_acks", limits.tcp_duplicate_acks_min),
                ("zero_window", "tcp.zero_window", 1), ("window_full", "tcp.window_exhausted", 1),
                ("out_of_window", "tcp.out_of_window", 1)):
            where = by_kind.get(kind, [])
            if len(where) >= max(minimum, 1):
                add(rule, {kind: len(where), "packet_indexes": where[:20]}, where,
                    confidence="medium" if kind == "out_of_window" else "high")
        for name, side in stream.directions.items():
            for conflict in side.conflicts:
                add("tcp.overlap_conflict", {"direction": name, **conflict},
                    [conflict["kept_packet"], conflict["discarded_packet"]])
            for cause, rule in (("acked_not_captured", "tcp.capture_loss"),
                                ("not_observed", "tcp.missing_segments")):
                gaps = [gap for gap in side.gaps if gap.cause == cause]
                if gaps:
                    add(rule, {"direction": name, "missing_bytes": sum(g.length for g in gaps),
                               "gaps": [gap.to_dict() for gap in gaps[:10]]}, packets[:1])
        if not both and any(side.captured_bytes for side in stream.directions.values()):
            add("tcp.one_way", {"packets": {name: side.packet_count for name, side
                                            in stream.directions.items()}}, packets)
        if stream.state in ("half_closed", "closing") and not resets:
            add("tcp.incomplete_termination", {"state": stream.state,
                                               "fins": stream.termination["fins"]},
                [item["packet_index"] for item in stream.termination["fins"]])
        rtt = shake["rtt_seconds"]
        if rtt is not None and rtt >= limits.tcp_handshake_slow:
            add("tcp.slow_handshake", {"rtt_seconds": rtt, "ambiguous": shake["rtt_ambiguous"],
                                       "threshold_seconds": limits.tcp_handshake_slow}, packets[:3])
        if application.source == "port_mismatch":
            add("app.port_mismatch", {"expected": application.expected,
                                      "server_port": stream.server[1]}, packets[:5])

    # -- DNS -------------------------------------------------------------------

    def dns(self, item: "DnsTransaction", *, now: float) -> None:
        limits = self.limits
        question = {"name": item.name, "type": item.type, "txid": item.ident,
                    "client": item.client[0], "server": item.server[0],
                    "transport": item.transport}
        group = (item.server[0], item.name.lower(), item.type)
        first = item.query_time if item.query_time is not None else item.response_time or 0.0
        last = item.response_time or item.last_query_time or first

        def add(rule: str, evidence: dict, *, confidence: str = "high",
                notes: tuple[str, ...] = ()) -> None:
            self.add(rule, group, detail=f"{item.type} {item.name} em {item.server[0]}.",
                     evidence={**question, **evidence}, packets=item.packets, first=first,
                     last=last, confidence=confidence, notes=notes)

        if item.response_time is None:
            waited = now - (item.last_query_time or first)
            early = waited < limits.dns_timeout
            add("dns.no_response", {"packet_indexes": item.query_packets,
                                    "waited_seconds": waited},
                confidence="low" if early else "high",
                notes=(f"A captura terminou {waited:.3f} s após a consulta.",) if early else ())
        else:
            answer = {"packet_index": item.response_packet, "rtt_seconds": item.latency}
            if item.latency is not None and item.latency >= limits.dns_slow:
                add("dns.slow", {**answer, "threshold_seconds": limits.dns_slow})
            rule = {"NXDOMAIN": "dns.nxdomain", "SERVFAIL": "dns.servfail",
                    "REFUSED": "dns.refused"}.get(item.rcode or "")
            if rule:
                add(rule, answer)
            if item.truncated:
                add("dns.truncated", answer)
            self._compare_answers(item, add)
        if len(item.query_packets) >= max(limits.dns_repeats, 2):
            add("dns.repeated", {"queries": len(item.query_packets)})
        if item.mismatched_ids:
            add("dns.id_mismatch", {"received_ids": item.mismatched_ids[:20]},
                confidence="medium")
        if item.fallback:
            add("dns.tcp_fallback", {"packet_indexes": item.query_packets})

    def _compare_answers(self, item: "DnsTransaction", add) -> None:
        if item.type not in ("A", "AAAA"):
            return
        current = frozenset(str(row["data"]) for row in item.answers if row["type"] == item.type)
        if not current:
            return
        key = (item.name.lower(), item.type)
        previous = self._answers.get(key)
        if previous is not None and previous.isdisjoint(current):
            add("dns.inconsistent", {"previous": sorted(previous), "current": sorted(current)})
        if len(self._answers) < 100_000 or key in self._answers:
            self._answers[key] = current

    # -- HTTP ------------------------------------------------------------------

    def http(self, item: "HttpTransaction") -> None:
        request, response = item.request, item.response
        anchor = request or response
        assert anchor is not None
        group = f"{item.flow}#{item.stream_id}"
        base: dict = {"flow": item.flow}
        if request is not None:
            base.update(method=request.fields["method"], path=request.fields["target"],
                        host=request.fields.get("host"))

        def add(rule: str, extra: object, evidence: dict, *, severity: str | None = None) -> None:
            self.add(rule, f"{group}|{extra}", evidence={**base, **evidence},
                     packets=item.packets, flow=item.flow, first=anchor.start_time,
                     last=(response or anchor).end_time, severity=severity)

        if response is None:
            add("http.no_response", "", {"packet_index": anchor.packets[-1]})
        else:
            status = response.fields["status"]
            if status >= 400:
                add("http.client_error" if status < 500 else "http.server_error", status,
                    {"packet_index": response.packets[0], "status_code": status,
                     "reason": response.fields["reason"]})
            if item.latency is not None and item.latency >= self.limits.http_slow:
                add("http.slow", "", {"latency_seconds": item.latency,
                                      "threshold_seconds": self.limits.http_slow})
            if response.fields.get("upgrade"):
                add("http.protocol_switch", "", {"protocol": response.fields["upgrade"]})
        for message in (request, response):
            if message is None or not message.errors:
                continue
            add("http.incomplete" if not message.complete else "http.malformed", message.kind,
                {"message": message.kind, "errors": message.errors[:10],
                 "packet_index": message.packets[0]})

    # -- TLS -------------------------------------------------------------------

    def tls(self, item: "TlsSession", stream: TcpStream) -> None:
        from traffic.dissect.tls import CERTIFICATE_ALERTS

        if item.state in ("no_handshake", "midstream") and not item.alerts:
            return
        start = item.start_time if item.start_time is not None else stream.first_seen
        base = {"flow": item.flow, "server_name": item.server_name}
        gaps = any(side.gaps for side in stream.directions.values())

        def add(rule: str, extra: object, evidence: dict, *, packets: list[int] | None = None,
                confidence: str = "high", severity: str | None = None) -> None:
            self.add(rule, f"{item.flow}#{item.stream_id}|{extra}",
                     evidence={**base, **evidence}, packets=packets or item.packets,
                     flow=item.flow, first=start, last=stream.last_seen,
                     confidence=confidence, severity=severity)

        readable = [alert for alert in item.alerts if not alert.fields["encrypted"]]
        for alert in readable:
            name = alert.fields["description"]
            sender = "client" if alert.direction == CLIENT_TO_SERVER else "server"
            rule = ("tls.certificate_rejected" if alert.fields["code"] in CERTIFICATE_ALERTS
                    else "tls.alert")
            add(rule, name, {"alert": name, "level": alert.fields["level"], "sender": sender,
                             "packet_index": alert.packets[0]}, packets=list(alert.packets),
                severity="info" if name in ("close_notify", "user_canceled") else None)
        if item.probable_encrypted_alert is not None and stream.state in ("closed", "reset",
                                                                         "closing", "half_closed"):
            add("tls.probable_rejection", "", {
                "encrypted_bytes": item.probable_encrypted_alert.fields["bytes"],
                "packet_index": item.probable_encrypted_alert.packets[0]}, confidence="medium")
        elif item.state in ("client_hello_only", "server_hello_received"):
            add("tls.incomplete_handshake", "", {
                "state": item.state, "offered_versions": item.offered["versions"],
                "selected": item.selected, "connection_state": stream.state},
                confidence="low" if gaps or stream.state == "established" else "high")
        selected = item.selected
        if selected is not None and item.client_hello is not None:
            offered = item.offered
            if selected["version"] in ("SSL 3.0", "TLS 1.0", "TLS 1.1"):
                add("tls.obsolete_version", "", {"selected": selected})
            wrong = {}
            # Sem supported_versions, o cliente anuncia só a versão máxima.
            explicit = 43 in item.client_hello.fields.get("extensions", [])
            if explicit and selected["version"] not in offered["versions"]:
                wrong["version"] = selected["version"]
            if offered["ciphers"] and selected["cipher"] not in offered["ciphers"]:
                wrong["cipher"] = selected["cipher"]
            if selected["alpn"] and selected["alpn"] not in offered["alpn"]:
                wrong["alpn"] = selected["alpn"]
            if wrong:
                add("tls.unoffered_selection", "", {"selected": wrong, "offered": offered})
        leaf = item.certificates[0] if item.certificates else {}
        if "not_after" in leaf:
            begin, end = (datetime.fromisoformat(leaf[key]).timestamp()
                          for key in ("not_before", "not_after"))
            if not begin <= start <= end:
                add("tls.certificate_expired", "", {
                    "subject": leaf["subject"], "not_before": leaf["not_before"],
                    "not_after": leaf["not_after"], "capture_time": start})
        if item.certificate_covers_name() is False:
            add("tls.name_mismatch", "", {"certificate_names": leaf["dns_names"][:20],
                                          "subject": leaf["subject"]})
        elapsed = item.handshake_seconds
        if elapsed is not None and elapsed >= self.limits.tls_handshake_slow:
            add("tls.slow_handshake", "", {"handshake_seconds": elapsed,
                                           "threshold_seconds": self.limits.tls_handshake_slow})

    # -- pacotes sem TCP ---------------------------------------------------------

    def packet(self, packet: "DissectedPacket") -> None:
        layer = packet.layers[-1] if packet.layers else None
        if layer is None:
            return
        fields, stamp, index = layer.fields, packet.timestamp, packet.index
        if layer.protocol == "dns" and layer.errors:
            source, target = packet.endpoints()
            self.add("dns.malformed", (source, target), evidence={
                "packet_index": index, "src": source, "dst": target,
                "errors": list(layer.errors)[:10]}, packets=[index], first=stamp)
        elif layer.protocol in ("icmp", "icmpv6") and fields:
            rule = {"destination_unreachable": "icmp.unreachable",
                    "time_exceeded": "icmp.time_exceeded",
                    "packet_too_big": "icmp.packet_too_big"}.get(fields["name"])
            if fields.get("reason") == "fragmentation_needed":
                rule = "icmp.packet_too_big"
            if rule:
                original = fields.get("original") or {}
                source = packet.endpoints()[0]
                self.add(rule, (source, fields["reason"], original.get("dst"),
                                original.get("dst_port")), evidence={
                    "packet_index": index, "reporter": source, "reason": fields["reason"],
                    "mtu": fields.get("mtu"), "original": original},
                    detail=layer.summary + ".", packets=[index], first=stamp)
            elif fields["name"] == "neighbor_advertisement":
                address = next((option["address"] for option in fields.get("options", [])
                                if option.get("name") == "target_link"), None)
                if address:
                    self._binding(self._ndp, "ndp.address_conflict", fields["target"], address,
                                  index, stamp)
        elif layer.protocol == "arp" and "sender_ip" in fields:
            if not fields["probe"]:
                self._binding(self._arp, "arp.address_conflict", fields["sender_ip"],
                              fields["sender_mac"], index, stamp)
                self._arp_pending.pop(fields["sender_ip"], None)
            if fields["operation"] == "request" and not fields["gratuitous"] \
                    and not fields["probe"] and len(self._arp_pending) < 65536:
                self._arp_pending.setdefault(fields["target_ip"], []).append((index, stamp))

    def _binding(self, table: dict[str, str], rule: str, address: str, mac: str, index: int,
                 stamp: float) -> None:
        known = table.get(address)
        if known is not None and known != mac:
            self.add(rule, address, detail=f"{address}: {known} e {mac}.",
                     evidence={"address": address, "macs": [known, mac], "packet_index": index},
                     packets=[index], first=stamp)
        if known is not None or len(table) < 65536:
            table[address] = mac

    def arp_pending(self, now: float, *, final: bool = False) -> None:
        """Relata pedidos ARP sem resposta; os recentes esperam, salvo no fim."""
        for address, requests in list(self._arp_pending.items()):
            if not final and now - requests[-1][1] < 5:
                continue
            del self._arp_pending[address]
            if len(requests) >= max(self.limits.arp_unanswered_min, 1):
                self.add("arp.no_reply", address, detail=f"{address}.", evidence={
                    "address": address, "requests": len(requests)},
                    packets=[index for index, _ in requests], first=requests[0][1],
                    last=requests[-1][1])
