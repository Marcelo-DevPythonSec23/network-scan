"""Exemplo de plugin: verificação de banner de serviço."""

from plugins.manifest import PluginManifest, PluginParameter

MANIFEST = PluginManifest(
    identifier="example.banner_check",
    name="Banner Check",
    version="1.0.0",
    author="Network Scanner",
    description="Verifica se um banner de serviço está exposto em uma porta.",
    category="audit",
    compatibility=">=1.0.0",
    parameters=(
        PluginParameter(
            name="target", type="string", required=True,
            description="Host alvo",
        ),
        PluginParameter(
            name="port", type="integer", required=True,
            description="Porta TCP",
        ),
    ),
    permissions=("network_scan",),
    operational_limits=("timeout <= 30s", "single target"),
    execution_type="passive",
    result_format="json",
)

import socket  # noqa: E402 - sys.path adjustment happens in the plugin loader


def run(params):
    target = params["target"]
    port = params["port"]
    try:
        with socket.create_connection((target, port), timeout=5.0) as sock:
            sock.settimeout(5.0)
            banner = sock.recv(4096)
            if banner:
                text = banner.decode("latin-1", "replace").strip()[:200]
                return {
                    "target": target,
                    "port": port,
                    "banner": text,
                    "exposed": True,
                }
            return {
                "target": target,
                "port": port,
                "banner": "",
                "exposed": False,
            }
    except (ConnectionRefusedError, socket.timeout, OSError) as exc:
        return {
            "target": target,
            "port": port,
            "error": f"{type(exc).__name__}: {exc}",
            "exposed": False,
        }
