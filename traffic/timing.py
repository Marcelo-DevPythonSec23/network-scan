"""Métricas temporais das transações e dos fluxos.

Os tempos são instantes de captura no ponto observado, não o momento exato em
que cada evento ocorreu nos extremos.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Iterable

if TYPE_CHECKING:
    from traffic.analysis import AnalysisResult


def distribution(values: Iterable[float | None]) -> dict | None:
    """Mínimo, percentis (posto mais próximo), máximo e média."""
    ordered = sorted(value for value in values if value is not None)
    if not ordered:
        return None

    def percentile(share: int) -> float:
        # Teto inteiro: evita que 0.95 * 20 vire 19.000000000000004.
        return ordered[(len(ordered) * share + 99) // 100 - 1]

    return {"count": len(ordered), "min": ordered[0], "p50": percentile(50),
            "p95": percentile(95), "p99": percentile(99), "max": ordered[-1],
            "mean": sum(ordered) / len(ordered)}


def timing_report(result: "AnalysisResult") -> dict:
    """Latências por etapa, períodos ociosos e rajadas."""
    retransmission_delays = []
    for stream in result.streams:
        for side in stream.directions.values():
            seen = {chunk.offset: chunk.timestamp for chunk in side.chunks}
            events = {event["packet_index"]: event["timestamp"] for event in stream.events
                      if event["kind"].endswith("retransmission")}
            for item in side.retransmitted_ranges:
                first, again = seen.get(item["offset"]), events.get(item["packet_index"])
                if first is not None and again is not None and again >= first:
                    retransmission_delays.append(again - first)
    return {
        "unit": "seconds",
        "tcp_handshake": distribution(
            item.handshake["rtt_seconds"] for item in result.streams
            if not item.handshake["rtt_ambiguous"]),
        "tls_handshake": distribution(item.handshake_seconds for item in result.tls),
        "dns_response": distribution(item.latency for item in result.dns),
        "http_first_byte": distribution(item.latency for item in result.http),
        "retransmission_delay": distribution(retransmission_delays),
        "flow_duration": distribution(item.duration_seconds for item in result.flows),
        "idle_periods": [{"flow": flow.key, **item} for flow in result.flows
                         for item in flow.idle_periods],
        "bursts": [{"flow": flow.key, **item} for flow in result.flows for item in flow.bursts],
    }
