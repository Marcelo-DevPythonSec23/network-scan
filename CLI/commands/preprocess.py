"""Handler de ``traffic preprocess``: só entrada e saída; a conta está em ``preprocessing``."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import IO, Iterator

from preprocessing import BUILTIN, DEFAULT_SPECS, Pipeline, PreprocessingError, algorithms
from preprocessing.records import (
    flow_records, host_records, interval_records, jsonl_records, packet_records,
)
from preprocessing.serialization import load_document, load_pipeline, pipeline_json
from reporting.csv_safe import csv_cell, csv_text
from traffic.analysis import analyze_capture
from traffic.pcap import CaptureReader, PcapReadError, read_capture


def _json(value: object) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2))


@contextmanager
def _records(path: str, kind: str, bucket_seconds: int) -> Iterator[Iterator[dict]]:
    """Abre a origem. ``flows`` e ``hosts`` analisam a captura inteira em memória;
    ``packets``, ``intervals`` e ``jsonl`` são lidos sob demanda."""
    if kind in ("flows", "hosts"):
        capture = read_capture(path)
        flows = analyze_capture(capture.packets, linktype=capture.linktype).flows
        yield (flow_records if kind == "flows" else host_records)(flows)
        return
    with open(path, "rb") as handle:
        if kind == "jsonl":
            yield jsonl_records(handle)
            return
        reader = CaptureReader(handle)
        if kind == "packets":
            yield packet_records(reader)
        else:
            yield interval_records(reader, linktype=reader.linktype,
                                   bucket_seconds=bucket_seconds)


def _file_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


@contextmanager
def _destination(path: str | None, overwrite: bool,
                 *inputs: str | None) -> Iterator[IO[str]]:
    """Saída padrão ou arquivo novo, que só aparece se tudo der certo."""
    if path is None:
        yield sys.stdout
        return
    if any(source and os.path.exists(path) and os.path.samefile(path, source)
           for source in inputs):
        raise PreprocessingError(f"{path} é um arquivo de entrada e não será sobrescrito")
    if not overwrite and os.path.lexists(path):
        raise PreprocessingError(f"{path} já existe (use --overwrite)")
    # mkstemp cria o arquivo só para o dono.
    handle, temporary = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)),
                                         prefix=".preprocess-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as stream:
            yield stream
        if overwrite:
            os.replace(temporary, path)
        else:
            os.link(temporary, path)  # falha se o destino surgiu nesse meio-tempo
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def _algorithms(args: argparse.Namespace, output_format: str) -> int:
    rows = [{"name": name, "version": cls.version, "formula": cls.formula,
             "summary": cls.summary, "fitted": cls.stateful, "fit_memory": cls.fit_memory}
            for name, cls in algorithms().items()]
    if output_format == "json":
        _json(rows)
    elif output_format == "csv":
        names = ("name", "version", "formula", "summary", "fitted", "fit_memory")
        print(csv_text(names, [[row[name] for name in names] for row in rows]))
    else:
        for row in rows:
            print(f"{row['name']} (v{row['version']}): {row['summary']}")
            print(f"  {row['formula']}; memória do ajuste: {row['fit_memory']}")
    return 0


def _schemas(args: argparse.Namespace, output_format: str) -> int:
    rows = [schema.to_dict() for schema in BUILTIN.values()]
    if output_format == "json":
        _json(rows)
    elif output_format == "csv":
        print(csv_text(("schema", "field", "kind"),
                       [(row["id"], name, kind) for row in rows
                        for name, kind in row["fields"].items()]))
    else:
        for row in rows:
            print(row["id"])
            for name, kind in row["fields"].items():
                print(f"  {name}: {kind}")
    return 0


def _spec(args: argparse.Namespace, _output_format: str) -> int:
    _json(DEFAULT_SPECS[args.records])
    return 0


def _fit(args: argparse.Namespace, _output_format: str) -> int:
    if args.spec:
        spec = load_document(args.spec)
    elif args.records in DEFAULT_SPECS:
        spec = DEFAULT_SPECS[args.records]
    else:
        raise PreprocessingError("--records jsonl exige --spec")
    pipeline = Pipeline(spec)

    def source() -> Iterator[dict]:
        with _records(args.file, args.records, args.bucket_seconds) as records:
            yield from records

    pipeline.fit(source, reference=args.reference or
                 f"{os.path.basename(args.file)} sha256:{_file_sha256(args.file)}")
    with _destination(args.output, args.overwrite, args.file, args.spec) as stream:
        stream.write(pipeline_json(pipeline) + "\n")
    if args.output:
        print(f"Pipeline ajustado sobre {pipeline.reference['records']} registros: {args.output}",
              file=sys.stderr)
    return 0


def _transform(args: argparse.Namespace, _output_format: str) -> int:
    pipeline = load_pipeline(args.pipeline)
    manifest = {
        "type": "manifest", "pipeline": pipeline.pipeline_id, "version": pipeline.version,
        "fingerprint": pipeline.fingerprint(), "schema": pipeline.schema.schema_id,
        "origin": {"file": os.path.basename(args.file), "records": args.records,
                   "sha256": _file_sha256(args.file)},
        "processed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "parameters": pipeline.to_dict()["params"],
    }
    with _records(args.file, args.records, args.bucket_seconds) as records, \
            _destination(args.output, args.overwrite, args.file, args.pipeline) as stream:
        results = pipeline.transform(records)
        if args.format == "csv":
            fields = pipeline.fields
            header = ["record", "pipeline_fingerprint", *fields,
                      *(f"{name}_transformed" for name in fields), "issues"]
            stream.write(csv_text(header, []) + "\n")
            for index, item in enumerate(results):
                row = [index, manifest["fingerprint"],
                       *(item["original"].get(name) for name in fields),
                       *(item["transformed"][name] for name in fields),
                       ";".join(f"{name}={'+'.join(flags)}"
                                for name, flags in item["issues"].items())]
                stream.write(",".join(_cell(value) for value in row) + "\n")
        else:
            stream.write(json.dumps(manifest, ensure_ascii=False, allow_nan=False) + "\n")
            for index, item in enumerate(results):
                stream.write(json.dumps({"type": "record", "record": index, **item},
                                        ensure_ascii=False, allow_nan=False) + "\n")
    return 0


def _cell(value: object) -> str:
    """Uma célula já neutralizada e entre aspas quando necessário."""
    text = str(csv_cell(value))
    if any(mark in text for mark in ',"\r\n'):
        return '"' + text.replace('"', '""') + '"'
    return text


def _show(args: argparse.Namespace, output_format: str) -> int:
    pipeline = load_pipeline(args.pipeline)
    document = pipeline.to_dict()
    if output_format == "json":
        _json(document)
        return 0
    rows = [(name, position, step["algorithm"], step["version"], key, value)
            for name, chain in document["params"].items()
            for position, step in enumerate(chain)
            for key, value in (step["params"] or {"-": ""}).items()]
    if output_format == "csv":
        print(csv_text(("field", "step", "algorithm", "version", "parameter", "value"), rows))
        return 0
    print(f"Pipeline {pipeline.pipeline_id} v{pipeline.version} ({pipeline.schema.schema_id})")
    print(f"  fingerprint: {document['fingerprint']}")
    print(f"  referência: {pipeline.reference['records']} registros; "
          f"{pipeline.reference['name']}; criado em {pipeline.created_at}")
    for name, chain in document["params"].items():
        print(f"  {name}:")
        for step in chain:
            detail = ", ".join(f"{key}={value}" for key, value in step["params"].items())
            print(f"    {step['algorithm']} v{step['version']} {detail}".rstrip())
    return 0


_ACTIONS = {"algorithms": _algorithms, "schemas": _schemas, "spec": _spec, "fit": _fit,
            "transform": _transform, "show": _show}


def run_preprocess(args: argparse.Namespace, output_format: str) -> int:
    action = _ACTIONS.get(getattr(args, "preprocess_command", None) or "")
    if action is None:
        print(f"error: preprocess action required ({', '.join(_ACTIONS)})", file=sys.stderr)
        return 2
    try:
        return action(args, output_format)
    except BrokenPipeError:
        raise
    except (PreprocessingError, PcapReadError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
