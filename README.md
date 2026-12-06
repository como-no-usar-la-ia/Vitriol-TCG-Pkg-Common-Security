# ⚠️ Archivo educativo — no usar en producción

Este repositorio se publica **tal como quedó**, como parte de la colección
[«Cómo NO usar la IA»](https://github.com/como-no-usar-la-ia): un museo de
anti-patrones sobre lo que ocurre cuando un sistema grande queda en manos de
agentes de IA sin los controles adecuados.

- **No lo uses en producción.** Credenciales, hosts y datos personales fueron
  reemplazados por placeholders, así que lo más probable es que no funcione.
- **Sin soporte ni mantenimiento.** Las ramas y el historial se conservan a propósito.
- Licencia: [AGPL-3.0](LICENSE). Las marcas y los materiales de terceros
  pertenecen a sus dueños.

---

# mtcg-common-security

Utilidades compartidas de seguridad para microservicios de Vitriol TCG.

## Contenido

- `JWTService` — creación y validación de tokens JWT (HS256/HS384/HS512), access + refresh.
- `TokenPayload`, `TokenPair` — schemas pydantic.
- Excepciones específicas: `InvalidTokenError`, `ExpiredTokenError`, `WrongTokenTypeError`.

## Instalación

```bash
cd packages/mtcg-common-security
pip install -e .
```

## Uso

```python
from mtcg_common_security import JWTService

jwt_svc = JWTService(
    secret_key=settings.jwt_secret_key,
    algorithm=settings.jwt_algorithm,
    access_token_expire_minutes=settings.jwt_access_token_expire_minutes,
    refresh_token_expire_days=settings.jwt_refresh_token_expire_days,
)

token = jwt_svc.create_access_token(user_id, tenant_id, email, role="user")
payload = jwt_svc.validate_access_token(token)
```

## Diseño

- **Sin dependencia de configuración global**: el constructor recibe parámetros explícitos.
- **Sin dependencia de `mtcg-common`**: paquete autónomo, solo requiere `pydantic` y `pyjwt`.
- Consumido por `auth-service`, `bff-service` y `social-service`.
