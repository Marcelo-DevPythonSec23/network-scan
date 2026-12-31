"""Configuração da análise de tráfego em JSON, com validação estrita.

Chaves desconhecidas e tipos errados são erros: um limiar escrito errado não
pode ser ignorado em silêncio.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field, fields
from typing import Any

from traffic.dissect import PluginError, Registry, default_registry
from traffic.dissect.base import TABLES

SEVERITIES = ("info", "low", "medium", "high")


class ConfigError(Exception):
    """Configuração inválida; a mensagem indica o caminho da chave."""


@dataclass
class DissectorSettings:
    plugins: list[str] = field(default_factory=list)
    disabled: list[str] = field(default_factory=list)
    decode_as: dict[str, dict[str, str]] = field(default_factory=dict)


@dataclass
class Thresholds:
    """Limiares dos diagnósticos; tempos em segundos."""

    tcp_handshake_slow: float = 1.0
    tcp_retransmissions_medium: int = 3
    tcp_retransmissions_min: int = 1
    tcp_duplicate_acks_min: int = 3
    tcp_out_of_order_min: int = 1
    dns_slow: float = 1.0
    dns_timeout: float = 5.0
    dns_repeats: int = 3
    http_slow: float = 2.0
    tls_handshake_slow: float = 2.0
    arp_unanswered_min: int = 3


@dataclass
class DiagnosticSettings:
    disabled: list[str] = field(default_factory=list)
    severity: dict[str, str] = field(default_factory=dict)
    minimum_severity: str = "info"
    thresholds: Thresholds = field(default_factory=Thresholds)


@dataclass
class ReassemblySettings:
    overlap_policy: str = "first"
    verify_checksums: bool = False


@dataclass
class TimingSettings:
    idle_seconds: float = 10.0
    burst_gap_seconds: float = 0.005
    burst_min_packets: int = 50


@dataclass
class ServiceSettings:
    """Nomes de serviço por porta, além dos conhecidos: ``{"tcp/8443": "painel"}``."""

    names: dict[str, str] = field(default_factory=dict)


@dataclass
class PipelineSettings:
    """Limites da captura contínua."""

    queue_packets: int = 20_000
    backpressure: str = "auto"  # auto | block | drop
    stream_idle_seconds: float = 120.0
    stream_linger_seconds: float = 5.0
    max_stream_bytes: int = 256 * 1024 * 1024
    max_flows: int = 50_000
    statistics_interval: float = 5.0
    rotate_bytes: int = 0
    rotate_files: int = 0


@dataclass
class TrafficConfig:
    dissectors: DissectorSettings = field(default_factory=DissectorSettings)
    diagnostics: DiagnosticSettings = field(default_factory=DiagnosticSettings)
    reassembly: ReassemblySettings = field(default_factory=ReassemblySettings)
    timing: TimingSettings = field(default_factory=TimingSettings)
    services: ServiceSettings = field(default_factory=ServiceSettings)
    pipeline: PipelineSettings = field(default_factory=PipelineSettings)
    source: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)

    def registry(self) -> Registry:
        """Registro com plugins, ``decode_as`` e desativações aplicados."""
        registry = default_registry()
        base = os.path.dirname(os.path.abspath(self.source)) if self.source else os.getcwd()
        try:
            for path in self.dissectors.plugins:
                registry.load_plugin(os.path.join(base, os.path.expanduser(path)))
            for table, entries in self.dissectors.decode_as.items():
                for key, protocol in entries.items():
                    registry.decode_as(table, int(key, 0), protocol)
            for protocol in self.dissectors.disabled:
                registry.disable(protocol)
        except PluginError as exc:
            raise ConfigError(f"dissectors: {exc}") from exc
        return registry


def _value(current: Any, value: Any, path: str) -> Any:
    """Converte ``value`` para o tipo do valor padrão ou falha."""
    if isinstance(current, bool):
        if not isinstance(value, bool):
            raise ConfigError(f"{path}: esperado true ou false")
        return value
    if isinstance(current, (int, float)):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ConfigError(f"{path}: esperado um número")
        if isinstance(current, int) and not isinstance(value, int):
            raise ConfigError(f"{path}: esperado um número inteiro")
        if not 0 <= value < float("inf"):
            raise ConfigError(f"{path}: deve ser finito e não negativo")
        return type(current)(value)
    if isinstance(current, list):
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ConfigError(f"{path}: esperada uma lista de textos")
        return value
    if isinstance(current, dict):
        if not isinstance(value, dict):
            raise ConfigError(f"{path}: esperado um objeto")
        return value
    if not isinstance(value, str):
        raise ConfigError(f"{path}: esperado um texto")
    return value


def _merge(target: Any, values: Any, path: str) -> None:
    if not isinstance(values, dict):
        raise ConfigError(f"{path or 'configuração'}: esperado um objeto")
    known = {item.name for item in fields(target)} - {"source"}
    for key, value in values.items():
        where = f"{path}.{key}" if path else key
        if key not in known:
            raise ConfigError(f"{where}: chave desconhecida (aceitas: {', '.join(sorted(known))})")
        current = getattr(target, key)
        if hasattr(current, "__dataclass_fields__"):
            _merge(current, value, where)
        else:
            setattr(target, key, _value(current, value, where))


def _choice(value: str, choices: tuple[str, ...], path: str) -> None:
    if value not in choices:
        raise ConfigError(f"{path}: use um de {', '.join(choices)}")


def _validate(config: TrafficConfig) -> None:
    from traffic.diagnostics import RULES

    for table, entries in config.dissectors.decode_as.items():
        path = f"dissectors.decode_as.{table}"
        _choice(table, TABLES, "dissectors.decode_as")
        if not isinstance(entries, dict):
            raise ConfigError(f"{path}: esperado um objeto")
        for key, protocol in entries.items():
            try:
                int(key, 0)
            except ValueError:
                raise ConfigError(f"{path}: chave {key!r} não é um número") from None
            if not isinstance(protocol, str):
                raise ConfigError(f"{path}.{key}: esperado o nome de um protocolo")
    for rule in (*config.diagnostics.disabled, *config.diagnostics.severity):
        if rule not in RULES:
            raise ConfigError(f"diagnostics: regra desconhecida {rule!r} "
                              "(veja 'traffic rules')")
    for rule, severity in config.diagnostics.severity.items():
        _choice(severity, SEVERITIES, f"diagnostics.severity.{rule}")
    _choice(config.diagnostics.minimum_severity, SEVERITIES, "diagnostics.minimum_severity")
    _choice(config.reassembly.overlap_policy, ("first", "last"), "reassembly.overlap_policy")
    _choice(config.pipeline.backpressure, ("auto", "block", "drop"), "pipeline.backpressure")
    for key, name in config.services.names.items():
        transport, _, port = key.partition("/")
        if transport not in ("tcp", "udp", "sctp") or not port.isdecimal() \
                or int(port) > 65535 or not isinstance(name, str):
            raise ConfigError(f"services.names: use \"tcp/8443\": \"nome\" (recebido {key!r})")
    if not config.pipeline.queue_packets or not config.pipeline.max_flows:
        raise ConfigError("pipeline: queue_packets e max_flows devem ser positivos")


def parse_config(values: Any, *, source: str | None = None) -> TrafficConfig:
    config = TrafficConfig(source=source)
    _merge(config, values, "")
    _validate(config)
    return config


def load_config(path: str | None) -> TrafficConfig:
    """Lê o arquivo indicado; sem caminho, devolve os padrões."""
    if path is None:
        return TrafficConfig()
    try:
        with open(path, encoding="utf-8") as handle:
            values = json.load(handle)
    except OSError as exc:
        raise ConfigError(f"não foi possível ler a configuração: {exc}") from exc
    except ValueError as exc:
        raise ConfigError(f"{path}: JSON inválido: {exc}") from exc
    return parse_config(values, source=path)
