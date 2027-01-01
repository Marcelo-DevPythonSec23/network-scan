"""Gera ``docs/TEST_CATALOG.md``; com ``--lock`` fixa o conteúdo de cada ID."""

from __future__ import annotations

import json
import sys

from experiments.registry import CATEGORIES, LOCK, ROOT, case_hash, load_cases, validate
from experiments.vocabulary import FIXTURES, OPERATIONS

TITLES = {"THR": "Vazão", "MEM": "Memória", "DBG": "Diagnóstico", "LIV": "Tráfego ao vivo",
          "LAT": "Latência", "SCA": "Escalabilidade", "ROB": "Robustez", "PRE": "Pré-processamento"}


def catalog(cases: list[dict]) -> str:
    def data(value):
        return json.dumps(value, ensure_ascii=False)

    lines = ["# Catálogo dos 400 casos", "",
             "Gerado por `python3 -m experiments.build_catalog`; não editar à mão.", "",
             "**Estado: implementados e executados.** Ver `experiments/README.md` para o "
             "status da campanha mais recente e `experiments/results/reports/` para os "
             "relatórios gerados.", "",
             "## Operações e fronteiras de medição", "", "| Operação | Alvo | Dentro do cronômetro |",
             "|---|---|---|"]
    lines += [f"| `{name}` | `{' '.join(op.targets)}` | {op.boundary} |" for name, op in OPERATIONS.items()]
    lines += ["", "## Geradores de entrada", "", "| Gerador | Gabarito | Descrição |", "|---|---|---|"]
    lines += [f"| `{name}` | {', '.join(sorted(fx.truth))} | {fx.description} |"
              for name, fx in FIXTURES.items()]
    for category in CATEGORIES:
        lines += ["", f"## {category} — {TITLES[category]}"]
        for case in (c for c in cases if c["category"] == category):
            accept = "; ".join(f"{m} {op} {data(v)}" for m, op, v in case["acceptance"])
            lines += ["", f"### {case['id']} — {case['description']}", "",
                      f"- **Objetivo:** {case['objective']}"]
            if case["hypothesis"]:
                lines.append(f"- **Hipótese:** {case['hypothesis']}")
            lines += [f"- **Método:** `{case['operation']}` sobre `{case['input']['fixture']}`",
                      f"- **Entrada:** `{data(case['input']['params'])}`",
                      f"- **Variáveis:** independentes `{data(case['independent'])}`; "
                      f"controladas `{data(case['controlled'])}`",
                      f"- **Esperado:** {case['expected']}",
                      f"- **Aceitação:** {accept}",
                      f"- **Medidas:** {', '.join(case['measurements'])}",
                      f"- **Timeout:** {case['timeout_seconds']} s; **exige:** "
                      f"{', '.join(case['requires']) or 'nada além do Python'}"]
    return "\n".join(lines) + "\n"


def main() -> int:
    cases = load_cases()
    if problems := validate(cases):
        print("\n".join(problems[:40]), file=sys.stderr)
        return 1
    if "--lock" in sys.argv:
        LOCK.write_text(json.dumps({c["id"]: case_hash(c) for c in cases}, indent=0) + "\n",
                        encoding="utf-8")
    (ROOT / "docs" / "TEST_CATALOG.md").write_text(catalog(cases), encoding="utf-8")
    print(f"{len(cases)} casos válidos")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
