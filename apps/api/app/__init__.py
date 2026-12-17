from app.core.httpx_hardening import install as _bound_httpx_content_codings

# Before any module makes an HTTP request (app/core/httpx_hardening.py).
_bound_httpx_content_codings()
