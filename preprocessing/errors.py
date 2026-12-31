"""Erros do pré-processamento.

As mensagens identificam o campo e o motivo, nunca o registro inteiro: registros
de tráfego podem conter endereços e outros dados privados.
"""


class PreprocessingError(ValueError):
    """Entrada, configuração ou parâmetro inválido."""


class NotFittedError(PreprocessingError):
    """O algoritmo foi usado antes de ter parâmetros."""
