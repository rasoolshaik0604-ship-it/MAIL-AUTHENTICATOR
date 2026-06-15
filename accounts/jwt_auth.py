from base64 import urlsafe_b64decode, urlsafe_b64encode
from datetime import timedelta
from functools import wraps
from hashlib import sha256
import hmac
import json
import secrets

from django.conf import settings
from django.contrib.auth.models import User
from django.http import JsonResponse
from django.utils import timezone

from .models import ApiSession
from .security import get_client_ip, get_request_user_agent


def issue_api_tokens(user: User, request) -> dict[str, object]:
    now = timezone.now()
    access_lifetime = timedelta(minutes=getattr(settings, "MAIL_AUTH_ACCESS_TOKEN_MINUTES", 15))
    refresh_lifetime = timedelta(days=getattr(settings, "MAIL_AUTH_REFRESH_TOKEN_DAYS", 7))
    refresh_expires_at = now + refresh_lifetime
    refresh_jti = secrets.token_urlsafe(18)

    ApiSession.objects.create(
        user=user,
        refresh_jti=refresh_jti,
        expires_at=refresh_expires_at,
        ip_address=get_client_ip(request),
        user_agent=get_request_user_agent(request),
    )

    return {
        "access": _encode_token(
            payload=_base_claims(user=user, token_type="access", expires_at=now + access_lifetime)
        ),
        "refresh": _encode_token(
            payload=_base_claims(
                user=user,
                token_type="refresh",
                expires_at=refresh_expires_at,
                extra={"jti": refresh_jti},
            )
        ),
        "expires_in": int(access_lifetime.total_seconds()),
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "role": _role_for_user(user),
        },
    }


def refresh_access_token(refresh_token: str) -> dict[str, object]:
    payload = decode_token(refresh_token)
    if payload.get("type") != "refresh":
        raise ValueError("A refresh token is required.")

    session = ApiSession.objects.select_related("user").filter(
        refresh_jti=payload.get("jti", ""),
        revoked_at__isnull=True,
    ).first()
    if session is None:
        raise ValueError("Refresh token is no longer active.")

    if session.expires_at <= timezone.now():
        raise ValueError("Refresh token has expired.")

    session.last_used_at = timezone.now()
    session.save(update_fields=["last_used_at"])

    user = session.user
    access_lifetime = timedelta(minutes=getattr(settings, "MAIL_AUTH_ACCESS_TOKEN_MINUTES", 15))
    return {
        "access": _encode_token(
            payload=_base_claims(user=user, token_type="access", expires_at=timezone.now() + access_lifetime)
        ),
        "expires_in": int(access_lifetime.total_seconds()),
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "role": _role_for_user(user),
        },
    }


def revoke_refresh_token(refresh_token: str) -> None:
    payload = decode_token(refresh_token)
    if payload.get("type") != "refresh":
        raise ValueError("A refresh token is required.")

    updated_rows = ApiSession.objects.filter(
        refresh_jti=payload.get("jti", ""),
        revoked_at__isnull=True,
    ).update(revoked_at=timezone.now())
    if updated_rows == 0:
        raise ValueError("Refresh token is no longer active.")


def decode_token(token: str) -> dict[str, object]:
    try:
        header_part, payload_part, signature_part = token.split(".")
    except ValueError as exc:
        raise ValueError("Malformed token.") from exc

    expected_signature = _sign(f"{header_part}.{payload_part}".encode("utf-8"))
    provided_signature = _decode_base64(signature_part)
    if not hmac.compare_digest(expected_signature, provided_signature):
        raise ValueError("Invalid token signature.")

    payload = json.loads(_decode_base64(payload_part).decode("utf-8"))
    expires_at = int(payload.get("exp", 0))
    if expires_at <= int(timezone.now().timestamp()):
        raise ValueError("Token has expired.")
    return payload


def jwt_required(role: str | None = None):
    def decorator(view_func):
        @wraps(view_func)
        def wrapped_view(request, *args, **kwargs):
            auth_header = request.headers.get("Authorization", "")
            if not auth_header.startswith("Bearer "):
                return JsonResponse({"error": "Authorization header with Bearer token is required."}, status=401)

            token = auth_header.split(" ", 1)[1].strip()
            try:
                payload = decode_token(token)
            except ValueError as exc:
                return JsonResponse({"error": str(exc)}, status=401)

            if payload.get("type") != "access":
                return JsonResponse({"error": "An access token is required."}, status=401)

            user = User.objects.filter(id=payload.get("sub")).first()
            if user is None or not user.is_active:
                return JsonResponse({"error": "Token user is no longer active."}, status=401)

            if role == "admin" and _role_for_user(user) != "admin":
                return JsonResponse({"error": "Admin role required."}, status=403)

            request.jwt_payload = payload
            request.jwt_user = user
            return view_func(request, *args, **kwargs)

        return wrapped_view

    return decorator


def _base_claims(
    user: User,
    token_type: str,
    expires_at,
    extra: dict[str, object] | None = None,
) -> dict[str, object]:
    issued_at = timezone.now()
    payload = {
        "sub": user.id,
        "username": user.username,
        "email": user.email,
        "role": _role_for_user(user),
        "type": token_type,
        "iat": int(issued_at.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    if extra:
        payload.update(extra)
    return payload


def _encode_token(payload: dict[str, object]) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    header_part = _encode_base64(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_part = _encode_base64(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signature = _encode_base64(_sign(f"{header_part}.{payload_part}".encode("utf-8")))
    return f"{header_part}.{payload_part}.{signature}"


def _sign(value: bytes) -> bytes:
    secret = getattr(settings, "SECRET_KEY", "mail-authenticator-secret").encode("utf-8")
    return hmac.new(secret, value, sha256).digest()


def _encode_base64(value: bytes) -> str:
    return urlsafe_b64encode(value).rstrip(b"=").decode("utf-8")


def _decode_base64(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return urlsafe_b64decode(value + padding)


def _role_for_user(user: User) -> str:
    return "admin" if user.is_staff or user.is_superuser else "user"
