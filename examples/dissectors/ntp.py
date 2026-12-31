"""Dissector NTP (RFC 5905) como plugin de exemplo.

Uso, em um arquivo passado a ``--config``::

    {"dissectors": {"plugins": ["examples/dissectors/ntp.py"]}}

O caminho é relativo ao arquivo de configuração.
"""

import struct

from traffic.dissect.base import Binding, Dissection, Dissector, need

_MODES = {1: "symmetric_active", 2: "symmetric_passive", 3: "client", 4: "server", 5: "broadcast"}
_EPOCH = 2_208_988_800  # segundos entre 1900 e 1970


def _time(value: int) -> float | None:
    return value / 2**32 - _EPOCH if value else None


class Ntp(Dissector):
    protocol = "ntp"
    title = "Network Time Protocol"
    bindings = (Binding("udp.port", 123),)
    fields = {"version": "versão", "mode": "papel de quem envia", "stratum": "distância da referência",
              "leap": "aviso de segundo intercalar", "transmit_time": "envio, em segundos Unix",
              "origin_time": "envio do pedido correspondente", "receive_time": "chegada ao servidor"}
    validations = ("tamanho mínimo", "versão")
    limitations = ("Autenticação e campos de extensão não são interpretados.",)

    def dissect(self, data, context):
        need(data, 48, "mensagem NTP")
        leap, version, mode = data[0] >> 6, data[0] >> 3 & 7, data[0] & 7
        origin, receive, transmit = struct.unpack_from(">QQQ", data, 24)
        fields = {"leap": leap, "version": version, "mode": _MODES.get(mode, str(mode)),
                  "stratum": data[1], "origin_time": _time(origin),
                  "receive_time": _time(receive), "transmit_time": _time(transmit)}
        errors = () if 1 <= version <= 4 else (f"versão {version} desconhecida",)
        return Dissection(fields, f"NTP v{version} {fields['mode']} estrato {data[1]}",
                          len(data), errors=errors)


def register(registry):
    registry.register(Ntp())
