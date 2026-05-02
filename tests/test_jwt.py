"""Tests del JWTService desacoplado."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import jwt as pyjwt
import pytest

from mtcg_common_security import (
    ExpiredTokenError,
    InvalidTokenError,
    JWTService,
    TokenPair,
    TokenPayload,
    WrongTokenTypeError,
)

SECRET = "x" * 64  # ≥64 bytes cumple RFC 7518 §3.2 para HS256/HS384/HS512.


def _make_service(algorithm: str = "HS256") -> JWTService:
    return JWTService(
        secret_key=SECRET,
        algorithm=algorithm,
        access_token_expire_minutes=15,
        refresh_token_expire_days=7,
    )


def _user_args() -> tuple:
    return (uuid4(), uuid4(), "user@test.dev", "user")


class TestTokenPayload:
    def test_user_id_property_returns_uuid(self):
        uid = uuid4()
        payload = TokenPayload(
            sub=str(uid), tenant_id=str(uuid4()), email="x@y", role="user",
            exp=0, iat=0, jti="x",
        )
        assert payload.user_id == uid

    def test_tenant_id_uuid_property_returns_uuid(self):
        tid = uuid4()
        payload = TokenPayload(
            sub=str(uuid4()), tenant_id=str(tid), email="x@y", role="user",
            exp=0, iat=0, jti="x",
        )
        assert payload.tenant_id_uuid == tid


class TestCreateAccessToken:
    def test_returns_string(self):
        svc = _make_service()
        token = svc.create_access_token(*_user_args())
        assert isinstance(token, str)
        assert len(token) > 0

    def test_payload_contains_expected_claims(self):
        svc = _make_service()
        uid, tid, email, role = _user_args()
        token = svc.create_access_token(uid, tid, email, role)
        decoded = pyjwt.decode(token, SECRET, algorithms=["HS256"])
        assert decoded["sub"] == str(uid)
        assert decoded["tenant_id"] == str(tid)
        assert decoded["email"] == email
        assert decoded["role"] == role
        assert decoded["type"] == "access"
        assert "exp" in decoded
        assert "iat" in decoded
        assert "jti" in decoded

    def test_default_expiry_uses_constructor_value(self):
        svc = JWTService(secret_key=SECRET, access_token_expire_minutes=42)
        token = svc.create_access_token(*_user_args())
        decoded = pyjwt.decode(token, SECRET, algorithms=["HS256"])
        delta = decoded["exp"] - decoded["iat"]
        assert delta == 42 * 60

    def test_custom_expires_delta_is_honored(self):
        svc = _make_service()
        token = svc.create_access_token(*_user_args(), expires_delta=timedelta(seconds=10))
        decoded = pyjwt.decode(token, SECRET, algorithms=["HS256"])
        assert decoded["exp"] - decoded["iat"] == 10

    def test_jti_is_unique_across_tokens(self):
        svc = _make_service()
        t1 = svc.create_access_token(*_user_args())
        t2 = svc.create_access_token(*_user_args())
        d1 = pyjwt.decode(t1, SECRET, algorithms=["HS256"])
        d2 = pyjwt.decode(t2, SECRET, algorithms=["HS256"])
        assert d1["jti"] != d2["jti"]


class TestCreateRefreshToken:
    def test_type_is_refresh(self):
        svc = _make_service()
        token = svc.create_refresh_token(*_user_args())
        decoded = pyjwt.decode(token, SECRET, algorithms=["HS256"])
        assert decoded["type"] == "refresh"

    def test_default_expiry_uses_constructor_days(self):
        svc = JWTService(secret_key=SECRET, refresh_token_expire_days=3)
        token = svc.create_refresh_token(*_user_args())
        decoded = pyjwt.decode(token, SECRET, algorithms=["HS256"])
        delta_seconds = decoded["exp"] - decoded["iat"]
        assert delta_seconds == 3 * 24 * 3600


class TestCreateTokenPair:
    def test_returns_pair_with_both_tokens(self):
        svc = _make_service()
        pair = svc.create_token_pair(*_user_args())
        assert isinstance(pair, TokenPair)
        assert pair.access_token != pair.refresh_token
        assert pair.token_type == "bearer"
        assert pair.expires_in == 15 * 60


class TestDecodeToken:
    def test_returns_token_payload(self):
        svc = _make_service()
        token = svc.create_access_token(*_user_args())
        payload = svc.decode_token(token)
        assert isinstance(payload, TokenPayload)
        assert payload.type == "access"

    def test_invalid_signature_raises_invalid(self):
        svc = _make_service()
        token = svc.create_access_token(*_user_args())
        other = JWTService(secret_key="different-secret-totally-different")
        with pytest.raises(InvalidTokenError):
            other.decode_token(token)

    def test_malformed_token_raises_invalid(self):
        svc = _make_service()
        with pytest.raises(InvalidTokenError):
            svc.decode_token("not.a.jwt")

    def test_expired_token_raises_expired(self):
        svc = _make_service()
        uid, tid, email, role = _user_args()
        past = datetime.now(UTC) - timedelta(hours=2)
        payload = {
            "sub": str(uid), "tenant_id": str(tid), "email": email, "role": role,
            "exp": int(past.timestamp()),
            "iat": int((past - timedelta(hours=1)).timestamp()),
            "jti": "x", "type": "access",
        }
        expired_token = pyjwt.encode(payload, SECRET, algorithm="HS256")
        with pytest.raises(ExpiredTokenError):
            svc.decode_token(expired_token)

    def test_payload_missing_required_field_raises_invalid(self):
        # Token con claim faltante (sin tenant_id)
        bad_payload = {
            "sub": str(uuid4()), "email": "x@y", "role": "user",
            "exp": int((datetime.now(UTC) + timedelta(hours=1)).timestamp()),
            "iat": int(datetime.now(UTC).timestamp()),
            "jti": "x", "type": "access",
        }
        bad_token = pyjwt.encode(bad_payload, SECRET, algorithm="HS256")
        svc = _make_service()
        with pytest.raises(InvalidTokenError):
            svc.decode_token(bad_token)


class TestValidateAccessToken:
    def test_access_token_passes(self):
        svc = _make_service()
        token = svc.create_access_token(*_user_args())
        payload = svc.validate_access_token(token)
        assert payload.type == "access"

    def test_refresh_token_rejected(self):
        svc = _make_service()
        token = svc.create_refresh_token(*_user_args())
        with pytest.raises(WrongTokenTypeError):
            svc.validate_access_token(token)


class TestValidateRefreshToken:
    def test_refresh_token_passes(self):
        svc = _make_service()
        token = svc.create_refresh_token(*_user_args())
        payload = svc.validate_refresh_token(token)
        assert payload.type == "refresh"

    def test_access_token_rejected(self):
        svc = _make_service()
        token = svc.create_access_token(*_user_args())
        with pytest.raises(WrongTokenTypeError):
            svc.validate_refresh_token(token)


class TestHashToken:
    def test_returns_64_char_hex(self):
        h = JWTService.hash_token("__REDACTADO_HASH_TOKEN__")
        assert len(h) == 64
        int(h, 16)  # debe parsear como hex

    def test_deterministic_for_same_input(self):
        assert JWTService.hash_token("a") == JWTService.hash_token("a")

    def test_different_for_different_inputs(self):
        assert JWTService.hash_token("a") != JWTService.hash_token("b")


class TestAlgorithmSupport:
    @pytest.mark.parametrize("algo", ["HS256", "HS384", "HS512"])
    def test_round_trip_per_algorithm(self, algo):
        svc = _make_service(algorithm=algo)
        token = svc.create_access_token(*_user_args())
        payload = svc.validate_access_token(token)
        assert payload.type == "access"

    def test_token_signed_with_other_algo_rejected(self):
        # Firmar con HS384 y validar con servicio HS256 debe fallar
        signer = _make_service(algorithm="HS384")
        token = signer.create_access_token(*_user_args())
        validator = _make_service(algorithm="HS256")
        with pytest.raises(InvalidTokenError):
            validator.decode_token(token)
