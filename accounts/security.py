from functools import wraps
import json

from django.core.exceptions import PermissionDenied
from django.http import JsonResponse
from django.utils.html import strip_tags


def sanitize_single_line_text(value: str, max_length: int | None = None) -> str:
    cleaned_value = " ".join(strip_tags(value or "").split())
    if max_length is not None:
        cleaned_value = cleaned_value[:max_length]
    return cleaned_value


def sanitize_multiline_text(value: str, max_length: int | None = None) -> str:
    normalized_lines = [" ".join(line.split()) for line in strip_tags(value or "").splitlines()]
    cleaned_value = "\n".join(line for line in normalized_lines if line).strip()
    if max_length is not None:
        cleaned_value = cleaned_value[:max_length]
    return cleaned_value


def sanitize_headers(value: str, max_length: int | None = None) -> str:
    cleaned_value = strip_tags(value or "").replace("\r\n", "\n").strip()
    if max_length is not None:
        cleaned_value = cleaned_value[:max_length]
    return cleaned_value


def sanitize_search_query(value: str, max_length: int = 120) -> str:
    return sanitize_single_line_text(value, max_length=max_length)
def get_client_ip(request):
    forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR")


def get_request_user_agent(request) -> str:
    return request.META.get("HTTP_USER_AGENT", "")[:255]


def parse_json_request(request) -> dict:
    try:
        body = request.body.decode("utf-8") if request.body else "{}"
        return json.loads(body or "{}")
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("Request body must contain valid JSON.")


def staff_required(view_func):
    @wraps(view_func)
    def wrapped_view(request, *args, **kwargs):
        if not request.user.is_authenticated:
            raise PermissionDenied("Authentication is required.")
        if not request.user.is_staff and not request.user.is_superuser:
            raise PermissionDenied("Admin role required.")
        return view_func(request, *args, **kwargs)

    return wrapped_view


def json_error(message: str, status: int) -> JsonResponse:
    return JsonResponse({"error": message}, status=status)
