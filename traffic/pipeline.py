"""Captura e análise contínuas, com memória e filas limitadas.

    captura → fila → decodificação → fluxos → análise → eventos

Uma thread captura; quem chama ``run`` consome. Como a libpcap é chamada com o
GIL liberado, a captura prossegue enquanto a análise trabalha. Três perdas são
contadas à parte: no kernel, na interface e na fila interna. Nenhuma delas é
perda da rede, que só a análise TCP pode indicar.
"""

from __future__ import annotations

import os
import queue
import threading
import time
from dataclasses import dataclass, field
from typing import BinaryIO, Callable, Iterator, Protocol

from traffic.analysis import AnalysisResult, TrafficAnalyzer
from traffic.config import TrafficConfig
from traffic.libpcap_backend import LiveCapture
from traffic.pcap import CaptureInterface, CaptureMetadata, CaptureReader, PcapPacket
from traffic.writer import CaptureFormat, make_writer, open_exclusive

try:
    import resource
except ImportError:  # Windows
    resource = None  # type: ignore[assignment]

SCHEMA_VERSION = "1.0"


class PacketSource(Protocol):
    """Origem de pacotes; ``None`` significa "nada por enquanto"."""

    live: bool
    linktype: int

    def packets(self) -> Iterator[PcapPacket | None]: ...
    def counters(self) -> dict[str, int | None]: ...
    def metadata(self) -> CaptureMetadata: ...


class LiveSource:
    live = True

    def __init__(self, capture: LiveCapture, *, bpf_filter: str | None = None) -> None:
        self._capture = capture
        self._filter = bpf_filter
        self.linktype = capture.linktype

    def packets(self) -> Iterator[PcapPacket | None]:
        index = -1  # como nos arquivos, o primeiro pacote é o zero
        while True:
            row = self._capture.poll(0.1)
            if row is None:
                yield None
                continue
            index += 1
            stamp = round(row["timestamp"] * 1_000_000)
            yield PcapPacket(index, stamp // 1_000_000, stamp % 1_000_000, row["captured_len"],
                             row["original_len"], row["data"])

    def counters(self) -> dict[str, int | None]:
        return self._capture.counters()

    def metadata(self) -> CaptureMetadata:
        return CaptureMetadata(interfaces=[CaptureInterface(
            self.linktype, self._capture.snaplen, name=self._capture.interface,
            filter=self._filter)])


class FileSource:
    """Reproduz um arquivo pelo mesmo caminho, sem respeitar os intervalos."""

    live = False

    def __init__(self, reader: CaptureReader) -> None:
        self._reader = reader
        self.linktype = reader.linktype

    def packets(self) -> Iterator[PcapPacket | None]:
        yield from self._reader

    def counters(self) -> dict[str, int | None]:
        return {}

    def metadata(self) -> CaptureMetadata:
        return self._reader.metadata


@dataclass
class Limits:
    """Zero significa sem limite."""

    seconds: float = 0.0
    packets: int = 0
    bytes: int = 0


class LatencyHistogram:
    """Distribuição aproximada em memória constante: faixas em potências de dois."""

    def __init__(self) -> None:
        self._buckets = [0] * 64
        self.count = 0
        self.total = 0.0
        self.maximum = 0.0

    def add(self, seconds: float) -> None:
        self._buckets[min(int(seconds * 1e6).bit_length(), 63)] += 1
        self.count += 1
        self.total += seconds
        self.maximum = max(self.maximum, seconds)

    def percentile(self, share: int) -> float:
        """Limite superior da faixa que contém o percentil."""
        goal, seen = (self.count * share + 99) // 100, 0
        for exponent, count in enumerate(self._buckets):
            seen += count
            if count and seen >= goal:
                return min((1 << exponent) / 1e6, self.maximum)
        return 0.0

    def to_dict(self) -> dict:
        return {"count": self.count, "mean": self.total / self.count if self.count else 0.0,
                "p50_upper": self.percentile(50), "p99_upper": self.percentile(99),
                "max": self.maximum}


class RotatingOutput:
    """Grava os pacotes, trocando de arquivo por tamanho.

    Só remove arquivos que ele próprio criou nesta execução.
    """

    def __init__(self, path: str, kind: CaptureFormat, source: PacketSource, *,
                 rotate_bytes: int = 0, keep: int = 0, overwrite: bool = False) -> None:
        self._path, self._kind, self._source = path, kind, source
        self._rotate, self._keep, self._overwrite = rotate_bytes, keep, overwrite
        self._number = 0
        self.files: list[str] = []
        self.removed = 0
        self.bytes = 0
        self._stream: BinaryIO | None = None
        self._open()

    def _open(self) -> None:
        path = self._path
        if self._rotate:
            self._number += 1
            stem, extension = os.path.splitext(path)
            path = f"{stem}.{self._number:05d}{extension}"
        self._stream = open_exclusive(path, overwrite=self._overwrite)
        self._writer = make_writer(self._stream, self._kind, linktype=self._source.linktype,
                                   metadata=self._source.metadata())
        self.files.append(path)
        if self._keep and len(self.files) > self._keep:
            os.unlink(self.files.pop(0))
            self.removed += 1

    def write(self, packet: PcapPacket) -> None:
        assert self._stream is not None
        if self._rotate and self._writer.packets and self._stream.tell() >= self._rotate:
            self.close()
            self._open()
        self._writer.write(packet)
        self.bytes += len(packet.data)

    def close(self) -> None:
        stream, self._stream = self._stream, None
        if stream is not None:
            with stream:
                self._writer.close()


@dataclass
class PipelineReport:
    reason: str = "source_end"  # source_end | duration | packets | bytes | stopped | error
    error: str | None = None
    statistics: dict = field(default_factory=dict)
    analysis: AnalysisResult | None = None


_END = object()


class CapturePipeline:
    """Executa o pipeline até um limite, o fim da origem ou ``stop``."""

    def __init__(self, source: PacketSource, emit: Callable[[dict], None], *,
                 config: TrafficConfig | None = None, limits: Limits | None = None,
                 output: RotatingOutput | None = None, streams: bool = False) -> None:
        self._source, self._emit = source, emit
        self._config = config or TrafficConfig()
        self._limits = limits or Limits()
        self._output = output
        settings = self._config.pipeline
        self._drop = settings.backpressure == "drop" or (
            settings.backpressure == "auto" and source.live)
        self._queue: queue.Queue = queue.Queue(settings.queue_packets)
        self._stopping = threading.Event()
        self._report = PipelineReport()
        self._captured = self._captured_bytes = self._dropped = self._high_water = 0
        self._queue_latency, self._processing = LatencyHistogram(), LatencyHistogram()
        self._event_latency = LatencyHistogram()
        self._events = 0
        self._analyzer = TrafficAnalyzer(
            self._config, linktype=source.linktype, retain=False, max_flows=settings.max_flows,
            on_stream=self._stream_event if streams else None)

    def stop(self) -> None:
        """Pede o encerramento; o que já foi capturado ainda é analisado."""
        self._stopping.set()

    # -- thread de captura -----------------------------------------------------

    def _put(self, item: object) -> bool:
        while not self._stopping.is_set():
            try:
                self._queue.put(item, timeout=0.1)
                return True
            except queue.Full:
                continue
        return False

    def _capture(self) -> None:
        limits, reason = self._limits, "source_end"
        start = time.monotonic()
        try:
            for packet in self._source.packets():
                now = time.monotonic()
                if self._stopping.is_set():
                    reason = "stopped"
                    break
                if limits.seconds and now - start >= limits.seconds:
                    reason = "duration"
                    break
                if packet is None:
                    continue
                self._captured += 1
                self._captured_bytes += len(packet.data)
                if self._drop:
                    try:
                        self._queue.put_nowait((packet, now))
                    except queue.Full:
                        self._dropped += 1
                elif not self._put((packet, now)):
                    self._dropped += 1
                    reason = "stopped"
                    break
                self._high_water = max(self._high_water, self._queue.qsize())
                if limits.packets and self._captured >= limits.packets:
                    reason = "packets"
                    break
                if limits.bytes and self._captured_bytes >= limits.bytes:
                    reason = "bytes"
                    break
        except Exception as exc:  # a análise do que já chegou deve terminar
            reason, self._report.error = "error", f"captura interrompida: {exc}"
        self._report.reason = reason
        # Sem limite de tempo: o consumidor ainda está esvaziando a fila.
        while True:
            try:
                self._queue.put(_END, timeout=0.1)
                return
            except queue.Full:
                if self._abandoned:
                    return

    # -- consumidor --------------------------------------------------------------

    def _send(self, kind: str, payload: dict) -> None:
        self._events += 1
        self._emit({"schema_version": SCHEMA_VERSION, "event": kind,
                    "capture_time": self._analyzer.now or None, **payload})

    def _stream_event(self, stream, application) -> None:
        self._send("stream", {
            "flow": stream.key, "session": stream.session, "state": stream.state,
            "closed_by": stream.closed_by, "complete": stream.complete,
            "first_seen": stream.first_seen, "last_seen": stream.last_seen,
            "application": application.protocol, "identified_by": application.source,
            "messages": [item.summary for item in application.messages[:50]],
            "message_count": len(application.messages), "events": stream.event_counts()})

    def _flush(self) -> None:
        begin = time.perf_counter()
        self._analyzer.expire(max_bytes=self._config.pipeline.max_stream_bytes or None)
        for finding in self._analyzer.diagnostics.drain():
            self._send("finding", finding.to_dict())
        self._event_latency.add(time.perf_counter() - begin)

    def statistics(self) -> dict:
        elapsed = max(time.monotonic() - self._started, 1e-9)
        analyzed = self._processing.count
        usage: dict = {}
        if resource is not None:
            values = resource.getrusage(resource.RUSAGE_SELF)
            usage = {"cpu_seconds": values.ru_utime + values.ru_stime - self._cpu,
                     "max_rss_kib": values.ru_maxrss}
            usage["cpu_percent"] = 100 * usage["cpu_seconds"] / elapsed
        return {
            "elapsed_seconds": elapsed, "captured_packets": self._captured,
            "captured_bytes": self._captured_bytes, "analyzed_packets": analyzed,
            "packets_per_second": analyzed / elapsed,
            "bits_per_second": 8 * self._captured_bytes / elapsed,
            "loss": {"queue": self._dropped, **self._source.counters()},
            "queue": {"depth": self._queue.qsize(), "capacity": self._queue.maxsize,
                      "high_water": self._high_water,
                      "policy": "drop" if self._drop else "block"},
            "latency_seconds": {"queue": self._queue_latency.to_dict(),
                                "processing": self._processing.to_dict(),
                                "event_flush": self._event_latency.to_dict()},
            "buffered_stream_bytes": self._analyzer.buffered_bytes,
            "evicted_flows": self._analyzer.evicted_flows,
            "events": self._events, "counters": dict(self._analyzer.result.counters), **usage,
        }

    def run(self) -> PipelineReport:
        self._abandoned = False
        self._started = time.monotonic()
        self._cpu = 0.0
        if resource is not None:
            values = resource.getrusage(resource.RUSAGE_SELF)
            self._cpu = values.ru_utime + values.ru_stime
        interval = self._config.pipeline.statistics_interval
        self._send("start", {"live": self._source.live, "linktype": self._source.linktype})
        worker = threading.Thread(target=self._capture, name="traffic-capture", daemon=True)
        worker.start()
        try:
            next_flush = time.monotonic() + 1.0
            next_statistics = time.monotonic() + interval
            last_flush = 0.0
            while True:
                try:
                    item = self._queue.get(timeout=0.2)
                except queue.Empty:
                    item = None
                    if self._source.live:
                        # Sem pacotes o tempo da captura não anda, e conexões já
                        # encerradas nunca seriam concluídas.
                        self._analyzer.now = max(self._analyzer.now, time.time())
                if item is _END:
                    break
                if item is not None:
                    packet, queued = item
                    begin = time.monotonic()
                    self._queue_latency.add(begin - queued)
                    if self._output is not None:
                        self._output.write(packet)
                    self._analyzer.feed(packet)
                    self._processing.add(time.monotonic() - begin)
                now = time.monotonic()
                # Em arquivo, o tempo da captura corre mais rápido que o relógio.
                if now >= next_flush or self._analyzer.now - last_flush >= 10.0:
                    self._flush()
                    next_flush, last_flush = now + 1.0, self._analyzer.now
                if interval and now >= next_statistics:
                    self._send("statistics", self.statistics())
                    next_statistics = now + interval
        finally:
            self._abandoned = True
            self._stopping.set()
            worker.join(timeout=5)
            if self._output is not None:
                self._output.close()
        self._report.analysis = self._analyzer.finish()
        for finding in self._report.analysis.findings:
            self._send("finding", finding.to_dict())
        self._report.statistics = self.statistics()
        self._send("end", {
            "reason": self._report.reason, "error": self._report.error,
            "files": self._output.files if self._output else [],
            "statistics": self._report.statistics})
        return self._report
