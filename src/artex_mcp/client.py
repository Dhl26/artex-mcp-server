"""HTTP and JWT authentication client for the ARTEX REST API."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

import httpx
import jwt

DEFAULT_ARTEX_URL = "http://127.0.0.1:8787"
DEFAULT_TIMEOUT = 30.0
DEFAULT_TOKEN_TTL_SECONDS = 7 * 24 * 3600


class ArtexAPIError(RuntimeError):
    """Raised when the ARTEX API returns an error status or cannot be reached."""

    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def _default_key_candidates(extra_roots: Optional[Iterable[Path]] = None) -> list[Path]:
    """Build ordered candidate paths for discovering ARTEX's jwt.key."""
    candidates: list[Path] = []
    seen: set[Path] = set()

    def add(path: Path) -> None:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            candidates.append(path)

    env_key_path = os.getenv("ARTEX_JWT_KEY_PATH")
    if env_key_path:
        add(Path(env_key_path).expanduser())

    roots: list[Path] = [Path.cwd()]
    # Support running directly from ARTEX/mcp_server/ or installed inside ARTEX
    package_parent = Path(__file__).resolve().parents[3]
    roots.append(package_parent)
    if package_parent.parent != package_parent:
        roots.append(package_parent.parent)
    if extra_roots:
        roots.extend(extra_roots)

    for root in roots:
        add(root / "jwt.key")
        add(root / "keys" / "jwt.key")

    return candidates


class ArtexClient:
    """Thin authenticated client for communicating with a running ARTEX server."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        *,
        token: Optional[str] = None,
        jwt_key_path: Optional[Path | str] = None,
        timeout: Optional[float] = None,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        resolved_url = base_url if base_url is not None else os.getenv("ARTEX_BASE_URL", DEFAULT_ARTEX_URL)
        self.base_url = resolved_url.rstrip("/")
        self._explicit_token = token
        self._explicit_jwt_key_path = Path(jwt_key_path).expanduser() if jwt_key_path else None
        self.timeout = timeout if timeout is not None else float(os.getenv("ARTEX_TIMEOUT", str(DEFAULT_TIMEOUT)))
        self._http_client = http_client
        self._cached_token: Optional[str] = None
        self._token_expires_at: float = 0.0

    def _get_client(self) -> httpx.Client:
        if self._http_client is None:
            self._http_client = httpx.Client(timeout=self.timeout)
        return self._http_client

    def close(self) -> None:
        """Close the underlying HTTP client if one was created."""
        if self._http_client is not None:
            self._http_client.close()
            self._http_client = None

    def _find_jwt_key(self) -> Path:
        if self._explicit_jwt_key_path is not None:
            if self._explicit_jwt_key_path.is_file():
                return self._explicit_jwt_key_path
            raise RuntimeError(
                f"Configured jwt.key not found at {self._explicit_jwt_key_path}. "
                "Check jwt_key_path / ARTEX_JWT_KEY_PATH or set ARTEX_TOKEN."
            )

        candidates = _default_key_candidates()
        for candidate in candidates:
            if candidate.is_file():
                return candidate

        searched = ", ".join(str(p) for p in candidates[:4])
        raise RuntimeError(
            f"Cannot find jwt.key (checked: {searched}) and ARTEX_TOKEN is not set. "
            "Start ARTEX first or set ARTEX_TOKEN / ARTEX_JWT_KEY_PATH."
        )

    def _get_jwt_token(self) -> str:
        if self._explicit_token:
            return self._explicit_token

        env_token = os.getenv("ARTEX_TOKEN")
        if env_token:
            return env_token

        now = time.time()
        if self._cached_token and now < (self._token_expires_at - 300):
            return self._cached_token

        key_path = self._find_jwt_key()
        key_bytes = key_path.read_bytes().strip()
        if not key_bytes:
            raise RuntimeError(f"JWT key file at {key_path} is empty.")

        pwd_version = int(os.getenv("ARTEX_JWT_PWD_VERSION", "1"))
        exp = int(now + DEFAULT_TOKEN_TTL_SECONDS)
        payload = {
            "sub": "ARTEX",
            "pwd": pwd_version,
            "iat": int(now),
            "exp": exp,
        }
        encoded = jwt.encode(payload, key_bytes, algorithm="HS256")
        token = encoded.decode("utf-8") if isinstance(encoded, bytes) else encoded

        self._cached_token = token
        self._token_expires_at = float(exp)
        return token

    def _headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self._get_jwt_token()}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def request(self, method: str, endpoint: str, **kwargs: Any) -> Any:
        """Send an authenticated request to the ARTEX API and decode the response."""
        url = f"{self.base_url}{endpoint}"
        headers = self._headers()
        if "headers" in kwargs:
            headers.update(kwargs.pop("headers"))

        try:
            resp = self._get_client().request(method, url, headers=headers, **kwargs)
        except httpx.RequestError as exc:
            raise ArtexAPIError(
                f"Failed to reach ARTEX at {self.base_url}: {exc}"
            ) from exc

        if resp.status_code >= 400:
            err_msg: str
            try:
                body = resp.json()
                err_msg = str(body.get("error", resp.text)) if isinstance(body, dict) else resp.text
            except Exception:
                err_msg = resp.text
            raise ArtexAPIError(
                f"ARTEX API Error ({resp.status_code}): {err_msg}",
                status_code=resp.status_code,
            )

        if resp.status_code == 204 or not resp.content:
            return {}

        content_type = resp.headers.get("content-type", "")
        if "application/json" in content_type or resp.text.lstrip().startswith(("{", "[")):
            return resp.json()
        return resp.text
