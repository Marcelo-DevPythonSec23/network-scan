"""Backend da plataforma de análise NEXUS — biblioteca padrão pura
(``http.server``), sem dependências externas. Serve a API JSON em
``/api/...`` e os arquivos estáticos do frontend em ``/``.

Roda em localhost, só leitura: nunca escreve em 01_dados_brutos nem em
02_dados_analisados.

    python3 plataforma/backend/servidor.py [--porta 8420]
"""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dados  # noqa: E402

RAIZ_PLATAFORMA = Path(__file__).resolve().parents[1]
FRONTEND = RAIZ_PLATAFORMA / "frontend"

TIPOS_ESTATICOS = {".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8",
                   ".css": "text/css; charset=utf-8", ".json": "application/json; charset=utf-8",
                   ".svg": "image/svg+xml"}


def _filtrar(linhas: list[dict], filtros: dict[str, str]) -> list[dict]:
    resultado = linhas
    for campo, valor in filtros.items():
        if not valor:
            continue
        if campo == "busca":
            resultado = [linha for linha in resultado
                        if any(valor.lower() in str(v).lower() for v in linha.values())]
        else:
            resultado = [linha for linha in resultado if linha.get(campo) == valor]
    return resultado


def _paginar(linhas: list[dict], pagina: int, tamanho: int) -> dict:
    inicio = (pagina - 1) * tamanho
    fim = inicio + tamanho
    return {"total": len(linhas), "pagina": pagina, "tamanho_pagina": tamanho,
           "total_paginas": max(1, -(-len(linhas) // tamanho)), "itens": linhas[inicio:fim]}


TABELAS_EXPLORADOR = {
    "d1": dados.d1_bruto, "d1_pares": dados.d1_pares, "d2": dados.d2_bruto,
    "c": dados.c_bruto, "c_campos": dados.c_campos, "m": dados.m_bruto, "v": dados.v_bruto,
    "plano": dados.plano_execucao,
}


class Roteador:
    def __init__(self):
        self.rotas: dict[str, callable] = {}

    def registrar(self, caminho: str):
        def decorador(funcao):
            self.rotas[caminho] = funcao
            return funcao
        return decorador

    def despachar(self, caminho: str, query: dict) -> tuple[int, object]:
        funcao = self.rotas.get(caminho)
        if funcao is None:
            return 404, {"erro": f"rota não encontrada: {caminho}"}
        try:
            return 200, funcao(query)
        except Exception as exc:  # noqa: BLE001
            return 500, {"erro": str(exc)}


roteador = Roteador()


@roteador.registrar("/api/visao_geral")
def _visao_geral(query: dict) -> dict:
    return {"campanhas": dados.status_campanhas(), "hipoteses": dados.hipoteses_status()}


@roteador.registrar("/api/d1/matriz_confusao")
def _d1_matriz(query: dict) -> dict:
    linhas = dados.d1_matriz_confusao()
    regra = query.get("regra", [None])[0]
    if regra:
        linhas = [linha for linha in linhas if linha["regra"] == regra]
    return {"itens": linhas}


@roteador.registrar("/api/d1/diferenca_perda")
def _d1_h2(query: dict) -> dict:
    return {"itens": dados.d1_diferenca_perda_h2()}


@roteador.registrar("/api/d2/deteccao_servicos")
def _d2(query: dict) -> dict:
    return {"itens": dados.d2_deteccao_servicos()}


@roteador.registrar("/api/c/concordancia")
def _c_concordancia(query: dict) -> dict:
    return {"itens": dados.c_concordancia_familia()}


@roteador.registrar("/api/c/concordancia_campo")
def _c_concordancia_campo(query: dict) -> dict:
    return {"itens": dados.c_concordancia_campo()}


@roteador.registrar("/api/c/campos")
def _c_campos(query: dict) -> dict:
    linhas = dados.c_campos()
    linhas = _filtrar(linhas, {"familia": query.get("familia", [None])[0],
                               "causa": query.get("causa", [None])[0]})
    pagina = int(query.get("pagina", ["1"])[0])
    tamanho = min(500, int(query.get("tamanho_pagina", ["50"])[0]))
    return _paginar(linhas, pagina, tamanho)


@roteador.registrar("/api/dados")
def _explorador(query: dict) -> dict:
    tabela = query.get("tabela", [None])[0]
    if tabela not in TABELAS_EXPLORADOR:
        return {"erro": f"tabela desconhecida: {tabela}. Use uma de {sorted(TABELAS_EXPLORADOR)}"}
    linhas = TABELAS_EXPLORADOR[tabela]()
    filtros = {chave: valores[0] for chave, valores in query.items()
              if chave not in ("tabela", "pagina", "tamanho_pagina")}
    linhas = _filtrar(linhas, filtros)
    pagina = int(query.get("pagina", ["1"])[0])
    tamanho = min(500, int(query.get("tamanho_pagina", ["50"])[0]))
    return _paginar(linhas, pagina, tamanho)


@roteador.registrar("/api/dados_registro")
def _registro_unico(query: dict) -> dict:
    tabela = query.get("tabela", [None])[0]
    id_teste = query.get("id_teste", [None])[0]
    if tabela not in TABELAS_EXPLORADOR or not id_teste:
        return {"erro": "informe tabela e id_teste"}
    linhas = [linha for linha in TABELAS_EXPLORADOR[tabela]() if linha.get("id_teste") == id_teste]
    return {"itens": linhas}


@roteador.registrar("/api/contexto")
def _contexto(query: dict) -> dict:
    nome = query.get("nome", [None])[0]
    if not nome:
        return {"erro": "informe ?nome=NOME_DO_ARQUIVO.csv"}
    texto = dados.contexto_de(nome)
    return {"contexto": texto, "encontrado": texto is not None}


class Manipulador(BaseHTTPRequestHandler):
    def log_message(self, formato, *args):  # silencia o log padrão verboso
        pass

    def _responder_json(self, codigo: int, corpo: object) -> None:
        dados_bytes = json.dumps(corpo, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(dados_bytes)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(dados_bytes)

    def _responder_estatico(self) -> None:
        caminho_pedido = urlparse(self.path).path
        if caminho_pedido == "/":
            caminho_pedido = "/index.html"
        caminho_arquivo = (FRONTEND / caminho_pedido.lstrip("/")).resolve()
        if FRONTEND not in caminho_arquivo.parents and caminho_arquivo != FRONTEND:
            self.send_response(403)
            self.end_headers()
            return
        if not caminho_arquivo.is_file():
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"arquivo nao encontrado")
            return
        tipo = TIPOS_ESTATICOS.get(caminho_arquivo.suffix, "application/octet-stream")
        corpo = caminho_arquivo.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def do_GET(self) -> None:  # noqa: N802 (nome exigido pela lib padrão)
        analisada = urlparse(self.path)
        if analisada.path.startswith("/api/"):
            query = parse_qs(analisada.query)
            codigo, corpo = roteador.despachar(analisada.path, query)
            self._responder_json(codigo, corpo)
        else:
            self._responder_estatico()


def main() -> None:
    analisador = argparse.ArgumentParser()
    analisador.add_argument("--porta", type=int, default=8420)
    argumentos = analisador.parse_args()
    servidor = ThreadingHTTPServer(("127.0.0.1", argumentos.porta), Manipulador)
    print(f"Plataforma de análise NEXUS em http://127.0.0.1:{argumentos.porta}")
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        servidor.shutdown()


if __name__ == "__main__":
    main()
