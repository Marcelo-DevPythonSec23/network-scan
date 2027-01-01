"""Executor de D2 (serviços): 40 banners SSH falsos (20 OpenSSH 4-7, positivos
para desatualizado; 20 versão 8+, negativos) e 40 servidores TLS falsos (20
em TLS 1.0/1.1, positivos para obsoleto pela RFC 8996; 20 em TLS 1.2/1.3,
negativos), avaliados com o ``vuln`` real do NEXUS contra um serviço de
verdade — nenhuma resposta é simulada.

Os servidores SSH são banner puro (sem o protocolo inteiro — o NEXUS só lê o
banner inicial para identificar o serviço, então isso basta). Os servidores
TLS usam ``ssl.SSLContext`` de verdade, com certificado autoassinado (mesma
função ``certificate()`` de ``tests/tools/generate_app_captures.py``).

``--include-http`` só olha as portas 80/443 (fixo no código do NEXUS,
``CLI/commands/vulnerability.py``), então os testes de TLS têm de usar a
porta 443.

Tem de rodar dentro de ``unshare -Urn`` (namespace isolado, sem sair pacote
da máquina):

    unshare -Urn python3 executor_d2.py --continuar
"""

from __future__ import annotations

import argparse
import csv
import json
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

RAIZ_CAMPANHA = Path(__file__).resolve().parent.parent
RAIZ_REPO = RAIZ_CAMPANHA.parent.parent
sys.path.insert(0, str(RAIZ_REPO))
sys.path.insert(0, str(RAIZ_REPO / "tests" / "tools"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_app_captures as gac  # noqa: E402

from comum import agora_utc_iso, carga_maquina, commit_nexus, temperatura_cpu  # noqa: E402

DADOS = RAIZ_CAMPANHA / "01_dados_brutos" / "D_deteccao"
SAIDAS = DADOS / "saidas_d2"
TABELA = DADOS / "D2.csv"
COLUNAS = ["id_teste", "campanha", "condicao", "repeticao", "tentativa", "semente",
          "ordem_execucao", "inicio_utc", "fim_utc", "commit_nexus", "comando",
          "codigo_retorno", "status", "carga_maquina_antes", "temperatura_cpu",
          "arquivo_saida_bruta", "servico", "classe", "ocorreu", "detectado",
          "achados_relevantes", "observacao"]

ENDERECO = "127.0.0.1"
PORTA_SSH = 2222
PORTA_TLS = 443


# -- bancos de variação (sufixos reais de banner e versões) ---------------------------

SUFIXOS_OPENSSH = ("", "p1", "p2", " Ubuntu-3ubuntu13.5", " Debian-5", " FreeBSD-20230213")
VERSOES_ANTIGAS = ("4.2", "4.7", "5.1", "5.3", "5.9", "6.0", "6.6", "6.6.1", "7.1", "7.2",
                  "7.4", "7.4p1", "7.5", "7.6", "7.9", "7.9p1", "4.3", "5.6", "6.2", "7.0")
VERSOES_ATUAIS = ("8.0", "8.1", "8.2", "8.2p1", "8.4", "8.6", "8.8", "8.9", "8.9p1", "9.0",
                  "9.1", "9.2", "9.3", "9.3p1", "9.4", "9.5", "9.6", "9.6p1", "9.7", "9.8")


def banner_ssh(versao: str, indice: int) -> str:
    sufixo = SUFIXOS_OPENSSH[indice % len(SUFIXOS_OPENSSH)]
    return f"SSH-2.0-OpenSSH_{versao}{sufixo}\r\n"


def servidor_banner(porta: int, texto: str, parar: threading.Event) -> threading.Thread:
    def alvo() -> None:
        servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        servidor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        servidor.bind((ENDERECO, porta))
        servidor.settimeout(0.5)
        servidor.listen(4)
        while not parar.is_set():
            try:
                conexao, _ = servidor.accept()
            except socket.timeout:
                continue
            try:
                conexao.sendall(texto.encode())
                time.sleep(0.3)
            except OSError:
                pass
            finally:
                conexao.close()
        servidor.close()
    thread = threading.Thread(target=alvo, daemon=True)
    thread.start()
    time.sleep(0.2)
    return thread


def servidor_tls(porta: int, versao: ssl.TLSVersion, pasta: str, parar: threading.Event) -> threading.Thread:
    arquivos = gac.certificate(pasta, "d2", "host.test")
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contexto.load_cert_chain(*arquivos)
    contexto.minimum_version = versao
    contexto.maximum_version = versao
    ouvinte = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ouvinte.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ouvinte.bind((ENDERECO, porta))
    ouvinte.settimeout(0.5)
    ouvinte.listen(4)

    def alvo() -> None:
        while not parar.is_set():
            try:
                bruto, _ = ouvinte.accept()
            except socket.timeout:
                continue
            try:
                with contexto.wrap_socket(bruto, server_side=True) as conexao:
                    requisicao = conexao.recv(4096)
                    if requisicao:
                        conexao.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            except (OSError, ssl.SSLError):
                pass
            finally:
                bruto.close()
        ouvinte.close()

    # Autoteste síncrono: o erro de versão indisponível só acontece dentro de
    # wrap_socket(), que roda na thread de fundo — sem isto, a falha passaria
    # despercebida e o teste seria marcado "ok" com zero conexões de verdade
    # (ver DIARIO.md, DESVIO-005).
    thread_autoteste = threading.Thread(target=alvo, daemon=True)
    thread_autoteste.start()
    time.sleep(0.2)
    cliente = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cliente.minimum_version = versao
    cliente.maximum_version = versao
    cliente.check_hostname = False
    cliente.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ENDERECO, porta), timeout=2) as bruto_cliente:
            with cliente.wrap_socket(bruto_cliente, server_hostname="host.test") as conexao_cliente:
                conexao_cliente.sendall(b"autoteste")
                conexao_cliente.recv(64)
    except (OSError, ssl.SSLError) as exc:
        parar.set()
        thread_autoteste.join(timeout=2)
        raise ssl.SSLError(f"autoteste de handshake {versao} falhou: {exc}") from exc
    return thread_autoteste


def casos() -> list[dict]:
    lista = []
    for indice, versao in enumerate(VERSOES_ANTIGAS, start=1):
        lista.append({"id_teste": f"D2-ssh-antiga-{indice:02d}", "servico": "ssh",
                     "classe": "antiga", "indice": indice, "versao": versao, "ocorreu": True})
    for indice, versao in enumerate(VERSOES_ATUAIS, start=1):
        lista.append({"id_teste": f"D2-ssh-atual-{indice:02d}", "servico": "ssh",
                     "classe": "atual", "indice": indice, "versao": versao, "ocorreu": False})
    for indice in range(1, 21):
        lista.append({"id_teste": f"D2-tls-obsoleta-{indice:02d}", "servico": "tls",
                     "classe": "obsoleta", "indice": indice,
                     "versao": "TLSv1.0" if indice % 2 else "TLSv1.1", "ocorreu": True})
    for indice in range(1, 21):
        lista.append({"id_teste": f"D2-tls-atual-{indice:02d}", "servico": "tls",
                     "classe": "atual", "indice": indice,
                     "versao": "TLSv1.2" if indice % 2 else "TLSv1.3", "ocorreu": False})
    return lista


def ja_feitos() -> set[str]:
    if not TABELA.is_file():
        return set()
    with open(TABELA, newline="", encoding="utf-8") as arquivo:
        return {linha["id_teste"] for linha in csv.DictReader(arquivo)
               if linha["status"] != "falha_ambiente"}


def rodar_vuln(porta: int, incluir_http: bool) -> tuple[int, list, str]:
    comando = [sys.executable, "main.py", "vuln", ENDERECO, "--ports", str(porta),
              "--format", "json"]
    if incluir_http:
        comando.append("--include-http")
    resultado = subprocess.run(comando, cwd=RAIZ_REPO, capture_output=True, text=True, timeout=30)
    try:
        achados = json.loads(resultado.stdout)
    except json.JSONDecodeError:
        achados = []
    return resultado.returncode, achados, " ".join(comando)


def executar_um(caso: dict, ordem: int, total: int, escritor, arquivo_aberto) -> None:
    parar = threading.Event()
    carga_antes, temp_antes = carga_maquina(), temperatura_cpu()
    inicio_utc = agora_utc_iso()
    status, observacao = "ok", ""
    thread_servidor = None
    if caso["servico"] == "ssh":
        texto = banner_ssh(caso["versao"], caso["indice"])
        thread_servidor = servidor_banner(PORTA_SSH, texto, parar)
        codigo, achados, comando = rodar_vuln(PORTA_SSH, incluir_http=False)
        prefixos_relevantes = ("VULN-OLD-SSH", "SEC-OLD-SSH")
    else:
        versao_ssl = {"TLSv1.0": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1,
                      "TLSv1.2": ssl.TLSVersion.TLSv1_2, "TLSv1.3": ssl.TLSVersion.TLSv1_3}[caso["versao"]]
        with tempfile.TemporaryDirectory() as pasta:
            try:
                thread_servidor = servidor_tls(PORTA_TLS, versao_ssl, pasta, parar)
            except ssl.SSLError as exc:
                status, observacao = "falha_ambiente", f"OpenSSL local recusou {caso['versao']}: {exc}"
                parar.set()
                if thread_servidor is not None:
                    thread_servidor.join(timeout=2)
                fim_utc = agora_utc_iso()
                escritor.writerow({
                    "id_teste": caso["id_teste"], "campanha": "D", "condicao": json.dumps(caso),
                    "repeticao": 1, "tentativa": 1, "semente": "", "ordem_execucao": ordem,
                    "inicio_utc": inicio_utc, "fim_utc": fim_utc, "commit_nexus": commit_nexus(),
                    "comando": "", "codigo_retorno": "", "status": status,
                    "carga_maquina_antes": carga_antes, "temperatura_cpu": temp_antes,
                    "arquivo_saida_bruta": "", "servico": caso["servico"], "classe": caso["classe"],
                    "ocorreu": caso["ocorreu"], "detectado": "", "achados_relevantes": "",
                    "observacao": observacao,
                })
                arquivo_aberto.flush()
                return
            codigo, achados, comando = rodar_vuln(PORTA_TLS, incluir_http=True)
        prefixos_relevantes = ("VULN-OBSOLETE-TLS",)
    parar.set()
    if thread_servidor is not None:
        thread_servidor.join(timeout=2)  # libera a porta antes do próximo teste
    fim_utc = agora_utc_iso()

    relevantes = [a for a in achados if str(a.get("vuln_id") or a.get("finding_id", "")).startswith(
        prefixos_relevantes)]
    detectado = len(relevantes) > 0

    SAIDAS.mkdir(parents=True, exist_ok=True)
    arquivo_saida = SAIDAS / f"{caso['id_teste']}.json"
    arquivo_saida.write_text(json.dumps(achados, ensure_ascii=False, indent=1), encoding="utf-8")

    escritor.writerow({
        "id_teste": caso["id_teste"], "campanha": "D", "condicao": json.dumps(caso),
        "repeticao": 1, "tentativa": 1, "semente": "", "ordem_execucao": ordem,
        "inicio_utc": inicio_utc, "fim_utc": fim_utc, "commit_nexus": commit_nexus(),
        "comando": comando, "codigo_retorno": codigo, "status": status,
        "carga_maquina_antes": carga_antes, "temperatura_cpu": temp_antes,
        "arquivo_saida_bruta": str(arquivo_saida.relative_to(RAIZ_CAMPANHA)),
        "servico": caso["servico"], "classe": caso["classe"], "ocorreu": caso["ocorreu"],
        "detectado": detectado, "achados_relevantes": len(relevantes), "observacao": observacao,
    })
    arquivo_aberto.flush()
    print(f"[{ordem}/{total}] {caso['id_teste']} ocorreu={caso['ocorreu']} detectado={detectado}",
         flush=True)


def main() -> None:
    analisador = argparse.ArgumentParser()
    analisador.add_argument("--continuar", action="store_true")
    analisador.add_argument("--limite", type=int, default=None)
    argumentos = analisador.parse_args()

    subprocess.run(["ip", "link", "set", "lo", "up"], check=True, capture_output=True)

    DADOS.mkdir(parents=True, exist_ok=True)
    feitos = ja_feitos() if argumentos.continuar else set()
    todos = casos()
    pendentes = [c for c in todos if c["id_teste"] not in feitos]
    if argumentos.limite:
        pendentes = pendentes[: argumentos.limite]

    tabela_existe = TABELA.is_file()
    with open(TABELA, "a", newline="", encoding="utf-8") as arquivo:
        escritor = csv.DictWriter(arquivo, fieldnames=COLUNAS)
        if not tabela_existe:
            escritor.writeheader()
        for indice, caso in enumerate(pendentes, start=1):
            executar_um(caso, indice, len(pendentes), escritor, arquivo)


if __name__ == "__main__":
    main()
