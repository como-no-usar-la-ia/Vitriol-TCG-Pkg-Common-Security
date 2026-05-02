"""Servicio de creación y validación de JWT.

Desacoplado de configuración global: el constructor recibe los parámetros
explícitamente. Esto permite que sea consumido por cualquier microservicio
sin acoplarse a su `Settings` o `get_settings()` específico.
"""

import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from uuid import UUID

import jwt
from pydantic import BaseModel, ValidationError

from mtcg_common_security.exceptions import (
    ExpiredTokenError,
    InvalidTokenError,
    WrongTokenTypeError,
)


class TokenPayload(BaseModel):
    """Payload de un JWT con identificación de usuario y claims de expiración."""

    sub: str
    tenant_id: str
    email: str
    role: str
    exp: int
    iat: int
    jti: str
    type: str = "access"

    @property
    def user_id(self) -> UUID:
        return UUID(self.sub)

    @property
    def tenant_id_uuid(self) -> UUID:
        return UUID(self.tenant_id)


class TokenPair(BaseModel):
    """Par de access + refresh tokens."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class JWTService:
    """Creación y validación de JWT con HS256/HS384/HS512.

    Access tokens son stateless. Refresh tokens deben hashearse y guardarse
    en DB del lado del consumidor (ver `hash_token`).
    """

    def __init__(
        self,
        secret_key: str,
        algorithm: str = "HS256",
        access_token_expire_minutes: int = 30,
        refresh_token_expire_days: int = 7,
    ) -> None:
        self._secret_key = secret_key
        self._algorithm = algorithm
        self._access_token_expire_minutes = access_token_expire_minutes
        self._refresh_token_expire_days = refresh_token_expire_days

    def create_access_token(
        self,
        user_id: UUID,
        tenant_id: UUID,
        email: str,
        role: str = "user",
        expires_delta: timedelta | None = None,
    ) -> str:
        now = datetime.now(UTC)
        if expires_delta:
            exp = now + expires_delta
        else:
            exp = now + timedelta(minutes=self._access_token_expire_minutes)

        payload = {
            "sub": str(user_id),
            "tenant_id": str(tenant_id),
            "email": email,
            "role": role,
            "exp": int(exp.timestamp()),
            "iat": int(now.timestamp()),
            "jti": secrets.token_hex(16),
            "type": "access",
        }
        return jwt.encode(payload, self._secret_key, algorithm=self._algorithm)

    def create_refresh_token(
        self,
        user_id: UUID,
        tenant_id: UUID,
        email: str,
        role: str = "user",
        expires_delta: timedelta | None = None,
    ) -> str:
        now = datetime.now(UTC)
        if expires_delta:
            exp = now + expires_delta
        else:
            exp = now + timedelta(days=self._refresh_token_expire_days)

        payload = {
            "sub": str(user_id),
            "tenant_id": str(tenant_id),
            "email": email,
            "role": role,
            "exp": int(exp.timestamp()),
            "iat": int(now.timestamp()),
            "jti": secrets.token_hex(16),
            "type": "refresh",
        }
        return jwt.encode(payload, self._secret_key, algorithm=self._algorithm)

    def create_token_pair(
        self,
        user_id: UUID,
        tenant_id: UUID,
        email: str,
        role: str = "user",
    ) -> TokenPair:
        access_token = self.create_access_token(user_id, tenant_id, email, role)
        refresh_token = self.create_refresh_token(user_id, tenant_id, email, role)
        return TokenPair(
            access_token=access_token,
            refresh_token=refresh_token,
            token_type="bearer",
            expires_in=self._access_token_expire_minutes * 60,
        )

    def decode_token(self, token: str) -> TokenPayload:
        try:
            payload = jwt.decode(
                token,
                self._secret_key,
                algorithms=[self._algorithm],
            )
            return TokenPayload(**payload)
        except jwt.ExpiredSignatureError as e:
            raise ExpiredTokenError(f"Token expirado: {e}") from e
        except jwt.PyJWTError as e:
            raise InvalidTokenError(f"Token inválido: {e}") from e
        except ValidationError as e:
            raise InvalidTokenError(f"Payload inválido: {e}") from e

    def validate_access_token(self, token: str) -> TokenPayload:
        payload = self.decode_token(token)
        if payload.type != "access":
            raise WrongTokenTypeError("Token no es de tipo access")
        return payload

    def validate_refresh_token(self, token: str) -> TokenPayload:
        payload = self.decode_token(token)
        if payload.type != "refresh":
            raise WrongTokenTypeError("Token no es de tipo refresh")
        return payload

    @staticmethod
    def hash_token(token: str) -> str:
        """Hash SHA256 unidireccional para guardar refresh tokens en DB."""
        return hashlib.sha256(token.encode()).hexdigest()


__all__ = [
    "JWTService",
    "TokenPair",
    "TokenPayload",
]
