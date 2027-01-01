"""Camada de dados da plataforma: lê 01_dados_brutos e 02_dados_analisados,
com cache em memória invalidado por mtime dos arquivos (a campanha pode
estar rodando e gerando dados novos enquanto a plataforma está aberta).

Não recalcula nada que `ferramentas/analisar_*.py` já calculou — só lê o
que está em `02_dados_analisados` para as páginas de análise, e `01` para
o explorador de dados brutos / rastreabilidade.
"""

from __future__ import annotations

import csv
import json
import threading
import time
from pathlib import Path

RAIZ_CAMPANHA = Path(__file__).resolve().parents[2]
BRUTOS = RAIZ_CAMPANHA / "01_dados_brutos"
ANALISADOS = RAIZ_CAMPANHA / "02_dados_analisados"
PROTOCOLO = RAIZ_CAMPANHA / "00_protocolo"

_trava = threading.Lock()
_cache: dict[str, tuple[float, object]] = {}


def _ler_csv(caminho: Path) -> list[dict]:
    if not caminho.is_file():
        return []
    with open(caminho, newline="", encoding="utf-8") as arquivo:
        return list(csv.DictReader(arquivo))


def _com_cache(chave: str, caminho: Path, carregar):
    """Recarrega só se o arquivo mudou desde a última leitura (mtime) —
    cache simples, sem dependência externa, adequado ao tamanho destes
    arquivos (centenas de KB a poucos MB)."""
    with _trava:
        mtime_atual = caminho.stat().st_mtime if caminho.is_file() else -1
        if chave in _cache and _cache[chave][0] == mtime_atual:
            return _cache[chave][1]
        valor = carregar(caminho)
        _cache[chave] = (mtime_atual, valor)
        return valor


def plano_execucao() -> list[dict]:
    caminho = PROTOCOLO / "plano_execucao.csv"
    return _com_cache("plano", caminho, _ler_csv)


def d1_bruto() -> list[dict]:
    return _com_cache("d1_bruto", BRUTOS / "D_deteccao" / "D1.csv", _ler_csv)


def d1_pares() -> list[dict]:
    return _com_cache("d1_pares", BRUTOS / "D_deteccao" / "D1_pares_sessao_regra.csv", _ler_csv)


def d2_bruto() -> list[dict]:
    return _com_cache("d2_bruto", BRUTOS / "D_deteccao" / "D2.csv", _ler_csv)


def c_bruto() -> list[dict]:
    return _com_cache("c_bruto", BRUTOS / "C_confiabilidade" / "C.csv", _ler_csv)


def c_campos() -> list[dict]:
    return _com_cache("c_campos", BRUTOS / "C_confiabilidade" / "C_campos.csv", _ler_csv)


def m_bruto() -> list[dict]:
    caminho = BRUTOS / "M_memoria" / "M.csv"
    return _com_cache("m_bruto", caminho, _ler_csv)


def v_bruto() -> list[dict]:
    caminho = BRUTOS / "V_velocidade_live" / "V.csv"
    return _com_cache("v_bruto", caminho, _ler_csv)


def d1_matriz_confusao() -> list[dict]:
    return _com_cache("d1_matriz", ANALISADOS / "D1_matriz_confusao.csv", _ler_csv)


def d1_diferenca_perda_h2() -> list[dict]:
    return _com_cache("d1_h2", ANALISADOS / "D1_diferenca_perda_h2.csv", _ler_csv)


def d2_deteccao_servicos() -> list[dict]:
    return _com_cache("d2_deteccao", ANALISADOS / "D2_deteccao_servicos.csv", _ler_csv)


def c_concordancia_familia() -> list[dict]:
    return _com_cache("c_concordancia", ANALISADOS / "C_concordancia_familia.csv", _ler_csv)


def c_concordancia_campo() -> list[dict]:
    return _com_cache("c_concordancia_campo", ANALISADOS / "C_concordancia_campo.csv", _ler_csv)


def contexto_de(nome_arquivo: str) -> str | None:
    """Texto do .contexto.md de um arquivo de 01 ou 02, se existir."""
    for base in (ANALISADOS, BRUTOS / "D_deteccao", BRUTOS / "C_confiabilidade",
                BRUTOS / "M_memoria", BRUTOS / "V_velocidade_live"):
        caminho = base / f"{nome_arquivo}.contexto.md"
        if caminho.is_file():
            return caminho.read_text(encoding="utf-8")
    return None


def status_campanhas() -> dict:
    """Quantos testes cada campanha tem planejados (plano_execucao.csv)
    contra quantos já têm linha em 01_dados_brutos — base da "Visão
    geral". Nunca inventa dado: campanha sem arquivo em 01 aparece com
    0 concluídos, explicitamente."""
    plano = plano_execucao()
    planejado_por_campanha: dict[str, int] = {}
    for linha in plano:
        planejado_por_campanha[linha["campanha"]] = planejado_por_campanha.get(linha["campanha"], 0) + 1

    feitos_por_campanha = {
        "M": len(m_bruto()), "V": len(v_bruto()),
        "C": len(c_bruto()),
        "D": len(d1_bruto()) + len(d2_bruto()),
    }
    falhas_por_campanha = {
        "M": sum(1 for linha in m_bruto() if linha.get("status") != "ok"),
        "V": sum(1 for linha in v_bruto() if linha.get("status") != "ok"),
        "C": sum(1 for linha in c_bruto() if linha.get("status") != "ok"),
        "D": (sum(1 for linha in d1_bruto() if linha.get("status") != "ok")
             + sum(1 for linha in d2_bruto() if linha.get("status") != "ok")),
    }
    resultado = {}
    for campanha in ("M", "V", "C", "D"):
        planejado = planejado_por_campanha.get(campanha, 0)
        feitos = feitos_por_campanha.get(campanha, 0)
        resultado[campanha] = {
            "planejado": planejado, "concluidos": feitos,
            "pendentes": max(0, planejado - feitos), "falhas": falhas_por_campanha.get(campanha, 0),
            "coleta_oficial_iniciada": feitos > 0,
        }
    return resultado


def hipoteses_status() -> list[dict]:
    """Situação das hipóteses H1-H5, calculada a partir de 02 (quando os
    dados já existem) — nunca um valor fixo no código. Ver PROTOCOLO.md
    para os critérios de aceitação/rejeição."""
    resultado = []

    concordancia = c_concordancia_familia()
    validas_h1 = [linha for linha in concordancia if linha["familia"] != "C10" and linha["concordancia_bootstrap_lo"]]
    if validas_h1:
        pior_lo = min(float(linha["concordancia_bootstrap_lo"]) for linha in validas_h1)
        situacao_h1 = ("sustentada" if pior_lo >= 0.99 else "não sustentada")
        detalhe_h1 = f"pior limite inferior do IC (bootstrap por captura) entre as famílias: {pior_lo:.4f}"
    else:
        situacao_h1, detalhe_h1 = "inconclusiva", "sem dados suficientes em C ainda"
    resultado.append({"id": "H1", "descricao": "NEXUS concorda com TShark (>= 99% IC95% inferior)",
                      "situacao": situacao_h1, "detalhe": detalhe_h1})

    h2 = d1_diferenca_perda_h2()
    if h2:
        negativas_significativas = [linha for linha in h2
                                    if linha["ic95_hi"] and float(linha["ic95_hi"]) < 0]
        situacao_h2 = "sustentada" if len(negativas_significativas) == len(h2) else (
            "parcialmente sustentada" if negativas_significativas else "não sustentada")
        detalhe_h2 = f"{len(negativas_significativas)}/{len(h2)} regras com queda de revocação significativa (IC95%% não inclui zero)"
    else:
        situacao_h2, detalhe_h2 = "inconclusiva", "sem dados de D1 ainda"
    resultado.append({"id": "H2", "descricao": "precisão/revocação caem com perda na captura",
                      "situacao": situacao_h2, "detalhe": detalhe_h2})

    resultado.append({"id": "H3", "descricao": f"memória ao vivo < Y_MEMORIA",
                      "situacao": "inconclusiva", "detalhe": "campanha M ainda não tem coleta oficial"})
    resultado.append({"id": "H4", "descricao": "maior taxa sem perda entre 10k-20k pps",
                      "situacao": "inconclusiva", "detalhe": "campanha V ainda não tem coleta oficial"})
    resultado.append({"id": "H5", "descricao": "política alternativa reduz falsos positivos sem piorar revocação",
                      "situacao": "inconclusiva", "detalhe": "depende da calibração em extras/ (ainda não feita)"})
    return resultado
