"""Excepciones para validación de tokens JWT."""


class InvalidTokenError(Exception):
    """Token JWT inválido (firma incorrecta, malformado, payload inesperado)."""


class ExpiredTokenError(InvalidTokenError):
    """Token JWT expirado (claim `exp` en el pasado)."""


class WrongTokenTypeError(InvalidTokenError):
    """Token JWT del tipo equivocado (ej: refresh donde se esperaba access)."""


__all__ = [
    "ExpiredTokenError",
    "InvalidTokenError",
    "WrongTokenTypeError",
]
