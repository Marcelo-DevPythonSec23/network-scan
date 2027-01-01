"""Gera ``schemas/*.schema.json`` e ``docs/DATA_DICTIONARY.md`` de uma única definição."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ID = "^(THR|MEM|DBG|LIV|LAT|SCA|ROB|PRE)-0(0[1-9]|[1-4][0-9]|50)$"


def f(kind, description, **extra):
    return {"type": kind, "description": description, **extra}


def obj(description, fields, *, optional=()):
    return {"$schema": "https://json-schema.org/draft/2020-12/schema", "title": description,
            "type": "object", "additionalProperties": False,
            "required": [name for name in fields if name not in optional], "properties": fields}


S, N, I, B, O, A = "string", "number", "integer", "boolean", "object", "array"
IDS = {
    "campaign_id": f(S, "identificador único da campanha", minLength=1),
    "test_id": f(S, "ID estável do caso", pattern=ID),
    "run_id": f(S, "identificador único da execução", minLength=1),
}

SCHEMAS = {
    "case": obj("Definição de um caso experimental", {
        "id": f(S, "ID estável", pattern=ID),
        "category": f(S, "grupo", enum=["THR", "MEM", "DBG", "LIV", "LAT", "SCA", "ROB", "PRE"]),
        "description": f(S, "o que o caso exercita", minLength=5),
        "objective": f(S, "por que se mede", minLength=5),
        "hypothesis": f([S, "null"], "hipótese falseável, quando houver"),
        "operation": f(S, "operação do vocabulário"),
        "input": f(O, "gerador e parâmetros", required=["fixture", "params"]),
        "controlled": f(O, "variáveis controladas"),
        "independent": f(O, "variáveis independentes"),
        "expected": f(S, "resultado esperado", minLength=5),
        "acceptance": f(A, "triplas [métrica, operador, valor]", minItems=1,
                        items={"type": A, "minItems": 3, "maxItems": 3}),
        "measurements": f(A, "métricas coletadas", minItems=1, items={"type": S}),
        "timeout_seconds": f(I, "limite por execução, s", minimum=1),
        "requires": f(A, "capacidades exigidas; ausência gera SKIPPED", items={"type": S}),
        "failure_classes": f(A, "classes de falha aplicáveis", items={"type": S}),
        "reproducibility": f(O, "semente e hash de entrada"),
    }),
    "run_metadata": obj("metadata.json de uma execução", {
        **IDS,
        "schema_version": f(S, "versão do esquema"),
        "case_sha256": f(S, "hash da definição do caso", pattern="^[0-9a-f]{64}$"),
        "started_utc": f(S, "início, ISO 8601 UTC"),
        "phase": f(S, "aquecimento ou medição", enum=["warmup", "measured"]),
        "repetition": f(I, "índice da repetição", minimum=0),
        "order_index": f(I, "posição na ordem aleatorizada", minimum=0),
        "seed": f(I, "semente"),
        "fixture_sha256": f([S, "null"], "hash da entrada gerada"),
        "arguments": f(A, "linha de comando do runner", items={"type": S}),
        "config_sha256": f([S, "null"], "hash da configuração"),
        "sampling_interval_ms": f([I, "null"], "intervalo do coletor; null se desligado"),
        "git_commit": f([S, "null"], "commit do código medido"),
        "git_branch": f([S, "null"], "branch"),
        "git_dirty_files": f([A, "null"], "saída de git status --porcelain", items={"type": S}),
        "git_diff_sha256": f([S, "null"], "hash do diff não commitado"),
        "framework_version": f(S, "versão do framework"),
        "framework_sha256": f(S, "hash do código do framework que executou", pattern="^[0-9a-f]{64}$"),
        "nexus_version": f([S, "null"], "versão do NEXUS"),
        "dependencies": f(O, "pacote → versão"),
        "python": f(S, "versão do Python"),
        "os": f(S, "sistema e kernel"),
        "cpu_model": f([S, "null"], "modelo da CPU"),
        "cpu_count": f([I, "null"], "CPUs lógicas"),
        "cpu_governor": f([S, "null"], "governor de frequência"),
        "ram_bytes": f([I, "null"], "RAM total"),
        "ram_available_bytes": f([I, "null"], "RAM disponível no início"),
        "disk_free_bytes": f([I, "null"], "disco livre"),
        "load_average": f([A, "null"], "carga 1/5/15 min no início", items={"type": N}),
        "network_interface": f([S, "null"], "interface usada (casos ao vivo)"),
        "background_load_note": f([S, "null"], "o que se sabe sobre outros processos"),
    }),
    "sample": obj("uma linha de samples.jsonl", {
        "run_id": IDS["run_id"],
        "t_monotonic_ns": f(I, "relógio monotônico", minimum=0),
        "metric": f(S, "nome da métrica"),
        "value": f([N, "null"], "valor; null se indisponível"),
        "unit": f(S, "unidade", enum=["s", "bytes", "count", "percent", "packets/s",
                                      "records/s", "bytes/s"]),
        "source": f(S, "origem da medida, p.ex. /proc/self/status"),
    }),
    "event": obj("uma linha de events.jsonl", {
        "run_id": IDS["run_id"],
        "t_monotonic_ns": f(I, "relógio monotônico", minimum=0),
        "level": f(S, "severidade", enum=["info", "warning", "error"]),
        "kind": f(S, "tipo do evento"),
        "message": f(S, "texto"),
        "data": f(O, "dados estruturados"),
    }, optional=("data",)),
    "result": obj("result.json de uma execução", {
        **IDS,
        "status": f(S, "desfecho", enum=["PASSED", "FAILED", "SKIPPED", "ERROR", "TIMEOUT",
                                         "CANCELLED"]),
        "failure_class": f([S, "null"], "classe da falha"),
        "reason": f([S, "null"], "obrigatório quando o status não é PASSED"),
        "assertions": f(A, "resultado de cada critério", items={"type": O}),
        "metrics": f(O, "métricas escalares da execução"),
        "setup_seconds": f([N, "null"], "preparação, fora da medida", minimum=0),
        "finished_utc": f(S, "fim, ISO 8601 UTC"),
    }),
    "test_summary": obj("linha de processed/test_summary.csv", {
        "campaign_id": IDS["campaign_id"], "test_id": IDS["test_id"],
        "metric": f(S, "métrica"), "unit": f(S, "unidade"),
        "n_runs": f(I, "execuções medidas usadas", minimum=0),
        "n_missing": f(I, "execuções sem a métrica", minimum=0),
        "mean": f([N, "null"], "média"), "median": f([N, "null"], "mediana"),
        "min": f([N, "null"], "mínimo"), "max": f([N, "null"], "máximo"),
        "stdev": f([N, "null"], "desvio amostral"), "variance": f([N, "null"], "variância amostral"),
        "p50": f([N, "null"], "posto mais próximo"), "p90": f([N, "null"], "idem"),
        "p95": f([N, "null"], "idem"), "p99": f([N, "null"], "idem"),
        "iqr": f([N, "null"], "Q3 - Q1"), "cv": f([N, "null"], "stdev/mean"),
        "ci95_low": f([N, "null"], "IC 95% da mediana (bootstrap sobre execuções)"),
        "ci95_high": f([N, "null"], "idem"),
        "source_run_ids": f(S, "IDs de origem separados por espaço (rastreabilidade)"),
    }),
    "group_summary": obj("linha de processed/group_summary.csv", {
        "campaign_id": IDS["campaign_id"],
        "category": f(S, "grupo", enum=["THR", "MEM", "DBG", "LIV", "LAT", "SCA", "ROB", "PRE"]),
        "n_cases": f(I, "casos do grupo no catálogo", minimum=0),
        "n_passed": f(I, "casos com todas as execuções PASSED", minimum=0),
        "n_failed": f(I, "casos com ao menos uma execução FAILED", minimum=0),
        "n_error": f(I, "casos com ao menos uma execução ERROR", minimum=0),
        "n_skipped": f(I, "casos com ao menos uma execução SKIPPED", minimum=0),
        "n_timeout": f(I, "casos com ao menos uma execução TIMEOUT", minimum=0),
        "n_not_executed": f(I, "casos sem nenhuma execução registrada", minimum=0),
        "pass_rate": f([N, "null"], "n_passed / n_cases"),
    }),
    "anomaly": obj("linha de processed/anomalies.csv", {
        "campaign_id": IDS["campaign_id"], "test_id": IDS["test_id"],
        "metric": f(S, "métrica"),
        "run_id": IDS["run_id"],
        "value": f(N, "valor observado"),
        "median": f(N, "mediana do caso/métrica"),
        "iqr": f(N, "Q3 - Q1 do caso/métrica"),
        "deviation_iqr": f(N, "distância à mediana, em IQRs (0 quando iqr=0)"),
        "rule": f(S, "critério de detecção", enum=["1.5x_iqr"]),
    }),
    "dataset_manifest": obj("processed/dataset_manifest.json", {
        "campaign_id": IDS["campaign_id"],
        "generated_utc": f(S, "quando o processamento rodou, ISO 8601 UTC"),
        "analyzer_version": f(S, "versão de experiments/analysis"),
        "source_raw_path": f(S, "caminho dos dados brutos de origem"),
        "n_runs_total": f(I, "linhas result.json lidas", minimum=0),
        "n_runs_valid": f(I, "linhas que passaram na validação de esquema", minimum=0),
        "n_runs_invalid": f(I, "linhas rejeitadas, com motivo em validation_errors", minimum=0),
        "validation_errors": f(A, "até 50 primeiros erros de validação", items={"type": S}),
        "outputs": f(A, "arquivos gerados nesta execução", items={"type": S}),
    }),
}


def dictionary() -> str:
    lines = ["# Dicionário de dados", "",
             "Gerado por `experiments/build_schemas.py`; não editar à mão. "
             "`null` significa indisponível, nunca zero.", ""]
    for name, schema in SCHEMAS.items():
        lines += [f"## `{name}` — {schema['title']}", "", "| Campo | Tipo | Obrigatório | Significado |",
                  "|---|---|---|---|"]
        for field, spec in schema["properties"].items():
            kind = spec["type"] if isinstance(spec["type"], str) else " ou ".join(spec["type"])
            needed = "sim" if field in schema["required"] else "não"
            lines.append(f"| `{field}` | {kind} | {needed} | {spec['description']} |")
        lines.append("")
    return "\n".join(lines)


def outputs() -> dict[Path, str]:
    files = {ROOT / "schemas" / f"{name}.schema.json":
             json.dumps(schema, ensure_ascii=False, indent=2) + "\n" for name, schema in SCHEMAS.items()}
    files[ROOT / "docs" / "DATA_DICTIONARY.md"] = dictionary()
    return files


if __name__ == "__main__":
    for path, text in outputs().items():
        path.write_text(text, encoding="utf-8")
    print(f"{len(SCHEMAS)} esquemas gerados")
