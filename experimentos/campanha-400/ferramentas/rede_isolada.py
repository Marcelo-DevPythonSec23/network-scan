"""Monta o par veth dentro do namespace de rede isolado (criado por
``unshare -Urn`` no processo que importa este módulo). Sem sudo: funciona
porque ``unshare -Urn`` já dá a capacidade de administrar rede dentro do
namespace novo (confirmado em DIARIO.md).

Este módulo não cria o namespace — ele tem de ser chamado de dentro de um
processo já lançado como ``unshare -Urn python3 ...``.
"""

from __future__ import annotations

import subprocess


def _ip(*args: str) -> None:
    subprocess.run(["ip", *args], check=True, capture_output=True)


def montar_par_veth(lado_a: str = "veth0", lado_b: str = "veth1",
                    fila: int = 20_000) -> None:
    _ip("link", "set", "lo", "up")
    _ip("link", "add", lado_a, "type", "veth", "peer", "name", lado_b)
    _ip("link", "set", lado_a, "up")
    _ip("link", "set", lado_b, "up")
    _ip("link", "set", lado_a, "txqueuelen", str(fila))
    _ip("link", "set", lado_b, "txqueuelen", str(fila))


def aplicar_perda(interface: str, percentual: float) -> None:
    """``tc netem``; se o kernel não tiver o módulo, levanta para o chamador
    registrar a limitação (seção 9, Fase 0 do CLAUDE.md)."""
    subprocess.run(["tc", "qdisc", "add", "dev", interface, "root", "netem",
                    "loss", f"{percentual}%"], check=True, capture_output=True)


def remover_qdisc(interface: str) -> None:
    subprocess.run(["tc", "qdisc", "del", "dev", interface, "root"],
                   check=False, capture_output=True)
