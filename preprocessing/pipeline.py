"""Composição de transformações por campo, sem alterar os dados originais.

A especificação lista grupos de campos e os passos de cada grupo, na ordem em
que são aplicados. Cada campo tem parâmetros próprios e cada passo é ajustado
sobre a saída dos anteriores.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Iterator, Mapping, Union

from preprocessing.base import Transformer, create, expect_keys, positive_int
from preprocessing.errors import NotFittedError, PreprocessingError
from preprocessing.schema import Schema, parse_schema
from preprocessing.validation import number

FORMAT = "preprocessing.pipeline"
FORMAT_VERSION = 1
MAX_GROUPS = 64
MAX_FIELDS = 256
MAX_STEPS = 8

MISSING = "missing"
INVALID = "invalid"

Record = Mapping[str, Any]
Source = Union[Iterable[Record], Callable[[], Iterable[Record]]]


def canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False)


def _text(value: object, what: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 200:
        raise PreprocessingError(f"{what}: esperado um texto de 1 a 200 caracteres")
    return value


class Pipeline:
    """Pipeline configurado a partir de uma especificação.

    ``on_invalid="error"`` interrompe em NaN, infinito, texto ou valor fora do
    domínio; ``"null"`` produz ``None`` e registra o aviso ``invalid``. Valores
    ausentes (campo omitido ou ``None``) produzem ``None`` e o aviso ``missing``.
    """

    def __init__(self, spec: Mapping[str, Any]) -> None:
        if not isinstance(spec, Mapping):
            raise PreprocessingError("especificação: esperado um objeto")
        unknown = set(spec) - {"id", "version", "schema", "on_invalid", "groups"}
        if unknown:
            raise PreprocessingError(
                f"especificação: chaves desconhecidas: {', '.join(sorted(unknown))}")
        self.pipeline_id = _text(spec.get("id"), "id")
        self.version = positive_int(spec.get("version", 1), "version")
        self.schema: Schema = parse_schema(spec.get("schema"))
        self.on_invalid = spec.get("on_invalid", "error")
        if self.on_invalid not in ("error", "null"):
            raise PreprocessingError("on_invalid: use \"error\" ou \"null\"")
        groups = spec.get("groups")
        if not isinstance(groups, list) or not 0 < len(groups) <= MAX_GROUPS:
            raise PreprocessingError(f"groups: esperada uma lista de 1 a {MAX_GROUPS} grupos")
        self._steps: dict[str, list[Transformer]] = {}
        self._groups: list[dict[str, Any]] = []
        for position, group in enumerate(groups):
            self._add_group(group, f"groups[{position}]")
        self.reference: dict[str, Any] = {"name": None, "records": 0, "sha256": None}
        self.created_at: str | None = None
        self._digest: Any = None

    def _add_group(self, group: object, where: str) -> None:
        values = expect_keys(group, ("fields", "steps"), where)
        fields, steps = values["fields"], values["steps"]
        if not isinstance(fields, list) or not fields:
            raise PreprocessingError(f"{where}.fields: lista de campos vazia ou inválida")
        if not isinstance(steps, list) or not 0 < len(steps) <= MAX_STEPS:
            raise PreprocessingError(f"{where}.steps: de 1 a {MAX_STEPS} passos")
        for step in steps:
            if not isinstance(step, dict) or "algorithm" not in step \
                    or set(step) - {"algorithm", "options"} \
                    or not isinstance(step.get("options", {}), dict):
                raise PreprocessingError(f"{where}.steps: use {{\"algorithm\", \"options\"}}")
        chain: list[Transformer] = []
        for name in fields:
            if not isinstance(name, str):
                raise PreprocessingError(f"{where}.fields: nomes devem ser textos")
            self.schema.require_transformable(name)
            if name in self._steps:
                raise PreprocessingError(f"campo {name!r} aparece em mais de um grupo")
            chain = [create(step["algorithm"], step.get("options")) for step in steps]
            self._steps[name] = chain
        if len(self._steps) > MAX_FIELDS:
            raise PreprocessingError(f"mais de {MAX_FIELDS} campos")
        self._groups.append({"fields": list(fields), "steps": [
            {"algorithm": item.name, "options": item.options()} for item in chain]})

    @property
    def fields(self) -> tuple[str, ...]:
        return tuple(self._steps)

    @property
    def stateful_depth(self) -> int:
        """Quantos passos com ajuste há em sequência no campo mais longo."""
        return max(sum(step.stateful for step in chain) for chain in self._steps.values())

    @property
    def fitted(self) -> bool:
        return all(step.fitted for chain in self._steps.values() for step in chain)

    def spec(self) -> dict[str, Any]:
        return {"id": self.pipeline_id, "version": self.version,
                "schema": self.schema.to_dict(), "on_invalid": self.on_invalid,
                "groups": self._groups}

    # -- ajuste -----------------------------------------------------------------

    def _values(self, record: Record, stage: int) -> list[tuple[Transformer, float]]:
        """Entrada de cada campo para o seu ``stage``-ésimo passo com ajuste."""
        if not isinstance(record, Mapping):
            raise PreprocessingError("registro deve ser um objeto")
        found = []
        for name, chain in self._steps.items():
            raw = record.get(name)
            if raw is None:
                continue
            try:
                value = number(raw, name)
                seen = 0
                for step in chain:
                    if step.stateful:
                        if seen == stage:
                            found.append((step, value))
                            break
                        seen += 1
                        value = step.transform(value)
                    else:
                        # Passos sem estado validam o domínio já no ajuste.
                        value = step.transform(value)
            except PreprocessingError as exc:
                if self.on_invalid == "error":
                    raise PreprocessingError(f"campo {name!r}: {exc}") from None
        return found

    def _account(self, record: Record) -> None:
        if self._digest is None:
            self._digest = hashlib.sha256()
        selected = [record.get(name) for name in self._steps]
        # repr distingue valores inválidos que o JSON não representa.
        self._digest.update(repr(selected).encode() + b"\n")
        self.reference["records"] += 1

    def partial_fit(self, record: Record) -> None:
        """Ajuste incremental; exige no máximo um passo com estado por campo."""
        if self.stateful_depth > 1:
            raise PreprocessingError(
                "ajuste incremental exige um único passo com estado por campo; use fit()")
        resumed = self._digest is None and self.reference["records"] > 0
        for step, value in self._values(record, 0):
            step.partial_fit(value)
        self._account(record)
        if resumed:
            self._digest = None  # o hash não pode ser retomado de um arquivo
            self.reference["sha256"] = None
        else:
            self.reference["sha256"] = self._digest.hexdigest()

    def finalize(self) -> None:
        for name, chain in self._steps.items():
            for step in chain:
                try:
                    step.finalize()
                except PreprocessingError as exc:
                    raise PreprocessingError(f"campo {name!r}: {exc}") from None
        if self.created_at is None:
            self.created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    def fit(self, source: Source, *, reference: str | None = None) -> "Pipeline":
        """Ajusta do zero sobre o conjunto de referência.

        Com mais de um passo com estado em sequência são necessários vários
        passes: ``source`` deve ser uma coleção ou uma função que reabra os dados.
        """
        depth = self.stateful_depth
        if depth > 1 and not callable(source) and iter(source) is source:
            raise PreprocessingError(
                f"este pipeline precisa de {depth} passes; passe uma lista ou uma função")
        self._steps = {name: [create(step.name, step.options()) for step in chain]
                       for name, chain in self._steps.items()}
        self.reference = {"name": reference, "records": 0, "sha256": None}
        self.created_at = None
        self._digest = None
        first: str | None = None
        for stage in range(max(depth, 1)):
            digest = hashlib.sha256()
            for record in source() if callable(source) else source:
                for step, value in self._values(record, stage):
                    step.partial_fit(value)
                digest.update(repr([record.get(name) for name in self._steps]).encode() + b"\n")
                if not stage:
                    self._account(record)
            if not stage:
                first = digest.hexdigest()
            elif digest.hexdigest() != first:
                raise PreprocessingError("os dados mudaram entre os passes do ajuste")
            for name, chain in self._steps.items():
                stateful = [step for step in chain if step.stateful]
                if stage < len(stateful):
                    try:
                        stateful[stage].finalize()
                    except PreprocessingError as exc:
                        raise PreprocessingError(f"campo {name!r}: {exc}") from None
        self.reference["sha256"] = first
        self.created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        return self

    # -- aplicação --------------------------------------------------------------

    def _run(self, name: str, raw: object,
             trail: list[dict] | None = None) -> tuple[float | None, list[str]]:
        if raw is None:
            return None, [MISSING]
        flags: list[str] = []
        try:
            value = number(raw, name)
            for step in self._steps[name]:
                result, notes = step.apply(value)
                if trail is not None:
                    trail.append({"algorithm": step.name, "version": step.version,
                                  "params": step.params(), "input": value, "output": result,
                                  "flags": list(notes)})
                value = result
                flags.extend(note for note in notes if note not in flags)
        except NotFittedError:
            raise
        except PreprocessingError as exc:
            if self.on_invalid == "error":
                raise PreprocessingError(f"campo {name!r}: {exc}") from None
            return None, [INVALID]
        return value, flags

    def transform_record(self, record: Record) -> dict[str, Any]:
        """``original``, ``transformed`` e ``issues``; o registro não é modificado.

        ``original`` traz os campos declarados no schema; os demais não são
        copiados para a saída.
        """
        if not isinstance(record, Mapping):
            raise PreprocessingError("registro deve ser um objeto")
        transformed: dict[str, float | None] = {}
        issues: dict[str, list[str]] = {}
        for name in self._steps:
            transformed[name], flags = self._run(name, record.get(name))
            if flags:
                issues[name] = flags
        original = {name: record[name] for name in self.schema.fields if name in record}
        # NaN e infinito não existem em JSON; o texto preserva o que veio.
        for name in issues:
            value = original.get(name)
            if isinstance(value, float) and value - value != 0:
                original[name] = repr(value)
        return {"original": original, "transformed": transformed, "issues": issues}

    def transform(self, records: Iterable[Record]) -> Iterator[dict[str, Any]]:
        """Sob demanda: um registro na memória por vez."""
        for record in records:
            yield self.transform_record(record)

    def inverse_record(self, transformed: Record) -> dict[str, float | None]:
        """Recupera os valores (até a precisão de float; ``clip`` não é reversível)."""
        result: dict[str, float | None] = {}
        for name, value in transformed.items():
            if name not in self._steps:
                raise PreprocessingError(f"campo {name!r} não faz parte do pipeline")
            if value is not None:
                for step in reversed(self._steps[name]):
                    value = step.inverse(value)
            result[name] = value
        return result

    def trace(self, record: Record, name: str) -> dict[str, Any]:
        """Proveniência de um valor, passo a passo."""
        if name not in self._steps:
            raise PreprocessingError(f"campo {name!r} não faz parte do pipeline")
        trail: list[dict] = []
        value, flags = self._run(name, record.get(name), trail)
        return {"field": name, "original": record.get(name), "transformed": value,
                "issues": flags, "steps": trail, "schema": self.schema.schema_id,
                "pipeline": self.pipeline_id, "fingerprint": self.fingerprint()}

    # -- persistência -----------------------------------------------------------

    def _body(self) -> dict[str, Any]:
        if not self.fitted:
            raise NotFittedError("ajuste o pipeline antes de exportar os parâmetros")
        params = {name: [{"algorithm": step.name, "version": step.version,
                          "params": step.params()} for step in chain]
                  for name, chain in self._steps.items()}
        return {"format": FORMAT, "format_version": FORMAT_VERSION, **self.spec(),
                "reference": dict(self.reference), "params": params}

    def fingerprint(self) -> str:
        """SHA-256 de tudo que influencia o resultado (não inclui a data)."""
        return hashlib.sha256(canonical_json(self._body()).encode()).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {**self._body(), "created_at": self.created_at, "fingerprint": self.fingerprint()}

    @classmethod
    def from_dict(cls, document: object) -> "Pipeline":
        """Restaura parâmetros exportados, validando tudo.

        O ``fingerprint`` detecta corrupção e edição acidental; não autentica a
        origem do arquivo.
        """
        values = expect_keys(document, (
            "format", "format_version", "id", "version", "schema", "on_invalid", "groups",
            "reference", "params", "created_at", "fingerprint"), "pipeline")
        if values["format"] != FORMAT or values["format_version"] != FORMAT_VERSION:
            raise PreprocessingError("pipeline: formato ou versão de formato não suportados")
        pipeline = cls({key: values[key]
                        for key in ("id", "version", "schema", "on_invalid", "groups")})
        params = expect_keys(values["params"], pipeline._steps, "params")
        for name, chain in pipeline._steps.items():
            saved = params[name]
            if not isinstance(saved, list) or len(saved) != len(chain):
                raise PreprocessingError(f"params.{name}: número de passos diferente")
            for step, item in zip(chain, saved):
                entry = expect_keys(item, ("algorithm", "version", "params"), f"params.{name}")
                if entry["algorithm"] != step.name:
                    raise PreprocessingError(f"params.{name}: algoritmo diferente da especificação")
                if entry["version"] != step.version:
                    raise PreprocessingError(
                        f"params.{name}: {step.name} versão {entry['version']!r} não suportada")
                step.load(entry["params"])
        reference = expect_keys(values["reference"], ("name", "records", "sha256"), "reference")
        records = reference["records"]
        if isinstance(records, bool) or not isinstance(records, int) or records < 0 \
                or not all(isinstance(reference[key], (str, type(None)))
                           for key in ("name", "sha256")):
            raise PreprocessingError("reference: conteúdo inválido")
        if not isinstance(values["created_at"], (str, type(None))):
            raise PreprocessingError("created_at: esperado um texto")
        pipeline.reference = dict(reference)
        pipeline.created_at = values["created_at"]
        if pipeline.fingerprint() != values["fingerprint"]:
            raise PreprocessingError("pipeline: fingerprint não confere com o conteúdo")
        return pipeline
