"""
Cliente Supabase via REST API (sem SDK, sem Rust).
"""

import os
import requests
from datetime import datetime, timezone

SUPABASE_URL = os.environ.get("SUPABASE_URL")
SUPABASE_SERVICE_KEY = os.environ.get("SUPABASE_SERVICE_KEY")

# A aplicação pode arrancar localmente sem Supabase para permitir testes
# de rotas públicas/extração. As operações de base de dados falham com uma
# mensagem explícita quando a configuração não está presente.
BASE_URL = f"{SUPABASE_URL}/rest/v1" if SUPABASE_URL else ""

HEADERS = ({
    "apikey": SUPABASE_SERVICE_KEY,
    "Authorization": f"Bearer {SUPABASE_SERVICE_KEY}",
    "Content-Type": "application/json",
    "Prefer": "return=representation",
} if SUPABASE_SERVICE_KEY else {})


def _require_configured():
    if not SUPABASE_URL or not SUPABASE_SERVICE_KEY:
        raise RuntimeError("SUPABASE_URL e SUPABASE_SERVICE_KEY não configuradas.")


def _parse_dt(value):
    """Converte string ISO do Supabase em datetime UTC-aware."""
    if isinstance(value, datetime):
        dt = value
    else:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    # Se vier sem timezone (naive), assume UTC
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


# ============ PROVIDERS ============

def get_provider_url(name: str) -> str:
    _require_configured()
    """Busca o dominio atual de um provedor ativo."""
    r = requests.get(
        f"{BASE_URL}/stream_providers",
        headers=HEADERS,
        params={
            "name": f"eq.{name}",
            "active": "eq.true",
            "select": "base_url",
            "limit": 1,
        },
        timeout=10,
    )
    r.raise_for_status()
    data = r.json()
    if not data:
        raise Exception(f"Provider '{name}' nao encontrado ou inativo")
    return data[0]["base_url"]


def list_providers() -> list:
    _require_configured()
    """Lista todos os provedores ativos."""
    r = requests.get(
        f"{BASE_URL}/stream_providers",
        headers=HEADERS,
        params={"active": "eq.true", "select": "name,base_url"},
        timeout=10,
    )
    r.raise_for_status()
    return r.json()


def update_provider(name: str, new_url: str):
    _require_configured()
    """Atualiza o dominio de um provedor."""
    r = requests.patch(
        f"{BASE_URL}/stream_providers",
        headers=HEADERS,
        params={"name": f"eq.{name}"},
        json={
            "base_url": new_url,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        },
        timeout=10,
    )
    r.raise_for_status()
    return r.json()


# ============ CACHE ============

def cache_get(key: str):
    _require_configured()
    """Retorna valor do cache se nao expirou, senao None."""
    r = requests.get(
        f"{BASE_URL}/stream_cache",
        headers=HEADERS,
        params={
            "cache_key": f"eq.{key}",
            "select": "payload,expires_at",
            "limit": 1,
        },
        timeout=10,
    )
    r.raise_for_status()
    data = r.json()

    if not data:
        return None

    row = data[0]
    expires = _parse_dt(row["expires_at"])
    now = datetime.now(timezone.utc)

    if now >= expires:
        # Expirado: deleta e retorna None
        try:
            requests.delete(
                f"{BASE_URL}/stream_cache",
                headers=HEADERS,
                params={"cache_key": f"eq.{key}"},
                timeout=10,
            )
        except Exception:
            pass
        return None

    return row["payload"]


def cache_set(key: str, payload: dict, ttl_seconds: int = 600):
    _require_configured()
    """Salva no cache com TTL (upsert)."""
    expires = datetime.now(timezone.utc).timestamp() + ttl_seconds
    expires_iso = datetime.fromtimestamp(expires, tz=timezone.utc).isoformat()

    headers = HEADERS.copy()
    headers["Prefer"] = "resolution=merge-duplicates"

    r = requests.post(
        f"{BASE_URL}/stream_cache",
        headers=headers,
        json={
            "cache_key": key,
            "payload": payload,
            "expires_at": expires_iso,
        },
        timeout=10,
    )
    r.raise_for_status()


def cache_cleanup():
    _require_configured()
    """Remove entradas expiradas."""
    now_iso = datetime.now(timezone.utc).isoformat()
    r = requests.delete(
        f"{BASE_URL}/stream_cache",
        headers=HEADERS,
        params={"expires_at": f"lt.{now_iso}"},
        timeout=10,
    )
    r.raise_for_status()


# ============ CATALOGO LIX ============

def _catalog_request(method: str, table: str, *, params=None, payload=None, prefer=None):
    _require_configured()
    headers = HEADERS.copy()
    if prefer:
        headers["Prefer"] = prefer
    response = requests.request(
        method,
        f"{BASE_URL}/{table}",
        headers=headers,
        params=params,
        json=payload,
        timeout=15,
    )
    response.raise_for_status()
    if not response.content:
        return []
    return response.json()


def catalog_get(table: str, filters: dict, select: str = "*", limit: int = 1):
    params = {"select": select, "limit": limit}
    params.update(filters)
    return _catalog_request("GET", table, params=params)


def catalog_upsert(table: str, payload: dict, on_conflict: str):
    return _catalog_request(
        "POST",
        table,
        params={"on_conflict": on_conflict},
        payload=payload,
        prefer="resolution=merge-duplicates,return=representation",
    )


def catalog_save_source(*, movie_id=None, episode_id=None, provider_name,
                        embed_url=None, status="unchecked", expires_at=None,
                        last_error=None, metadata=None):
    payload = {
        "movie_id": movie_id,
        "episode_id": episode_id,
        "provider_name": provider_name,
        "embed_url": embed_url,
        "status": status,
        "expires_at": expires_at,
        "last_checked_at": datetime.now(timezone.utc).isoformat(),
        "last_error": last_error,
        "metadata": metadata or {},
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    filters = {
        "movie_id": f"eq.{movie_id}" if movie_id is not None else "is.null",
        "provider_name": f"eq.{provider_name}",
    }
    if episode_id is not None:
        filters = {"episode_id": f"eq.{episode_id}",
                   "provider_name": f"eq.{provider_name}"}
    existing = catalog_get("catalog_sources", filters, select="id", limit=1)
    if existing:
        return _catalog_request(
            "PATCH", "catalog_sources",
            params={"id": f"eq.{existing[0]['id']}"},
            payload=payload, prefer="return=representation",
        )
    return _catalog_request(
        "POST", "catalog_sources", payload=payload,
        prefer="return=representation",
    )


def catalog_log_check(*, media_type, tmdb_id, provider_name, success,
                      season_number=None, episode_number=None,
                      response_time_ms=None, error_message=None, source_id=None):
    payload = {
        "media_type": media_type,
        "tmdb_id": int(tmdb_id),
        "season_number": season_number,
        "episode_number": episode_number,
        "provider_name": provider_name,
        "success": bool(success),
        "response_time_ms": response_time_ms,
        "error_message": error_message,
        "source_id": source_id,
    }
    return _catalog_request("POST", "catalog_checks", payload=payload,
                            prefer="return=minimal")


def catalog_update_status(table: str, filters: dict, status: str):
    payload = {"availability_status": status, "updated_at": datetime.now(timezone.utc).isoformat()}
    return _catalog_request("PATCH", table, params=filters, payload=payload,
                            prefer="return=representation")


def catalog_count(table: str, filters: dict | None = None) -> int:
    """Obtém contagem exata via Content-Range do PostgREST."""
    _require_configured()
    headers = HEADERS.copy()
    headers["Prefer"] = "count=exact"
    headers["Range"] = "0-0"
    response = requests.get(
        f"{BASE_URL}/{table}", headers=headers,
        params={"select": "id", **(filters or {})}, timeout=15,
    )
    response.raise_for_status()
    content_range = response.headers.get("Content-Range", "")
    total = content_range.rsplit("/", 1)[-1]
    if total == "*" or not total.isdigit():
        raise RuntimeError(f"Supabase não devolveu contagem exata para {table}.")
    return int(total)
