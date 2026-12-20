"""
Backend extrator de streams - Playerflix + Supabase
Suporta: WatchPlay, VIP Player
"""

import os
import re
import time
import hmac
import unicodedata
from difflib import SequenceMatcher
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import socket
import urllib.parse
import requests
from flask import Flask, jsonify, request, Response, render_template
from flask_cors import CORS

# Carrega .env antes de importar o cliente, pois ele lê as variáveis
# de ambiente durante a inicialização do módulo.
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from app import supabase_client as sb

app = Flask(__name__, template_folder="../templates")
CORS(app)

USER_AGENT = (
    "Mozilla/5.0 (Linux; Android 14; TECNO KI5k) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/153.0.8010.36 Mobile Safari/537.36"
)

BASE_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept-Language": "pt-BR,pt;q=0.9",
}

CACHE_TTL = 15

NOMES_SERVIDORES = {
    "VIP Player": "ALX1",
    "Embed Play": "ALX2",
    "Premium": "ALX3",
    "WatchPlay": "ALX4", 
}

NOMES_REVERSOS = {v: k for k, v in NOMES_SERVIDORES.items()}

def http_get(url, extra_headers=None, timeout=15):
    headers = BASE_HEADERS.copy()
    if extra_headers:
        headers.update(extra_headers)
    r = requests.get(url, headers=headers, timeout=timeout)
    r.raise_for_status()
    return r

def http_post(url, data=None, extra_headers=None, timeout=15):
    headers = BASE_HEADERS.copy()
    if extra_headers:
        headers.update(extra_headers)
    r = requests.post(url, headers=headers, data=data, timeout=timeout)
    r.raise_for_status()
    return r

def buscar_servidores(tipo, id_, season=None, episode=None):
    playerflix = sb.get_provider_url("playerflix")
    if tipo == "movie":
        path = f"filme/{id_}"
    else:
        path = f"serie/{id_}"
    season_param = season if season is not None else "null"
    episode_param = episode if episode is not None else "null"
    api_url = f"{playerflix}/inc/Ajax.php?type={tipo}&id={id_}&season={season_param}&episode={episode_param}"
    r = http_get(api_url, {
        "Referer": f"{playerflix}/{path}",
        "Origin": playerflix,
        "Accept": "application/json, text/javascript, */*; q=0.01",
        "X-Requested-With": "XMLHttpRequest",
    })
    data = r.json()
    if not data.get("status"):
        raise Exception("API playerflix retornou status=false")
    resultado = data["data"]

    # WatchPlay: garantir a rota correta para cada tipo de conteúdo.
    # Filmes usam /movie/; séries usam /tvshow/{id}/{season}/{episode}.
    options = resultado.setdefault("options", [])
    watchplay = next(
        (o for o in options if o.get("label") == "WatchPlay"),
        None
    )

    if tipo == "movie":
        watchplay_url = f"https://v2.watchplay.shop/movie/{id_}"
    else:
        watchplay_url = (
            f"https://v2.watchplay.shop/tvshow/{id_}/{season}/{episode}"
        )

    if watchplay:
        # O AJAX pode devolver /tv/..., mas a página com o player foi
        # confirmada em /tvshow/...
        watchplay["embed"] = watchplay_url
    else:
        options.append({
            "label": "WatchPlay",
            "budget": "manual",
            "embed": watchplay_url,
        })

    return resultado

def extrair_m3u8(embed_url):
    # A extração usa o embed recebido; não precisa consultar novamente o provider.
    if "embedplayer2.xyz" in embed_url or "embedplayer1.xyz" in embed_url:
        embed_id = embed_url.rstrip("/").split("/")[-1]
        base = embed_url.split("/video/")[0]
        api_url = f"{base}/player/index.php?data={embed_id}&do=getVideo"
        r = http_post(
            api_url,
            data=f"hash={embed_id}&r={base}/",
            extra_headers={
                "Referer": f"{base}/",
                "Origin": base,
                "Accept": "application/json, text/javascript, */*; q=0.01",
                "Content-Type": "application/x-www-form-urlencoded",
                "X-Requested-With": "XMLHttpRequest",
            }
        )
        data = r.json()
        m3u8 = data.get("securedLink") or data.get("videoSource")
        if not isinstance(m3u8, str) or not m3u8.strip():
            raise ValueError("VIP Player não devolveu URL M3U8")
        expires_match = re.search(r'expires=(\d+)', m3u8)
        expires_at = int(expires_match.group(1)) if expires_match else None
        return m3u8, expires_at

    if "v1.watchplay.shop" in embed_url:
        embed_url = embed_url.replace("v1.watchplay.shop", "v2.watchplay.shop")
    referer_watchplay = "https://v2.watchplay.shop/"
    r = http_get(embed_url, {
        "Referer": referer_watchplay,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    })
    match = re.search(r'url\s*:\s*["\']((?:\\.|[^"\\])*)["\']', r.text)
    if not match:
        raise Exception("M3U8 nao encontrado no HTML do embed")
    m3u8 = match.group(1).replace(r"\/", "/").replace(r"\u0026", "&")
    expires_match = re.search(r'expires=(\d+)', m3u8)
    expires_at = int(expires_match.group(1)) if expires_match else None
    return m3u8, expires_at



def _validate_public_http_url(url):
    """Bloqueia destinos locais/privados para evitar SSRF nos proxies."""
    parsed = urllib.parse.urlparse(str(url or ""))
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL HTTP/HTTPS inválido.")
    host = parsed.hostname.rstrip(".").lower()
    if host in {"localhost", "localhost.localdomain"} or host.endswith((".localhost", ".local", ".internal")):
        raise ValueError("Destino local não permitido.")
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            addresses = {ipaddress.ip_address(item[4][0]) for item in socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)}
        except socket.gaierror as exc:
            raise ValueError("Não foi possível resolver o domínio de destino.") from exc
    if not addresses or any(not addr.is_global for addr in addresses):
        raise ValueError("Destino IP privado ou reservado não permitido.")
    return parsed


def _require_admin_request():
    secret = os.environ.get("LIX_CRON_SECRET", "")
    supplied = request.headers.get("X-Lix-Secret", "")
    return bool(secret and hmac.compare_digest(secret, supplied))


def _require_panel_admin():
    """Autenticação HTTP Basic do painel; nunca envia credenciais ao browser via JS."""
    auth = request.authorization
    username = os.environ.get("ADMIN_USERNAME", "")
    password = os.environ.get("ADMIN_PASSWORD", "")
    return bool(
        auth and username and password
        and hmac.compare_digest(auth.username or "", username)
        and hmac.compare_digest(auth.password or "", password)
    )


def _panel_unauthorized():
    response = jsonify({"status": False, "erro": "Autenticação administrativa necessária."})
    response.status_code = 401
    response.headers["WWW-Authenticate"] = 'Basic realm="Lix API Admin", charset="UTF-8"'
    return response


def _panel_origin_allowed():
    """Bloqueia POSTs administrativos cross-site para reduzir risco de CSRF."""
    origin = request.headers.get("Origin")
    if not origin:
        return True  # clientes administrativos não-browser, por exemplo scripts locais
    try:
        return urllib.parse.urlparse(origin).netloc.lower() == request.host.lower()
    except Exception:
        return False


def _catalog_is_paused():
    try:
        state = sb.cache_get("catalog:discovery:paused:v1")
        return bool((state or {}).get("paused", False))
    except Exception as error:
        print(f"[ADMIN] Não foi possível ler pausa do catálogo: {str(error)[:160]}")
        return False


# ============ CATALOGO LIX (TMDB + DISPONIBILIDADE REAL) ============

TMDB_API_KEY = os.environ.get("TMDB_API_KEY", "").strip()
TMDB_BASE = "https://api.themoviedb.org/3"
CATALOG_POSITIVE_RECHECK = 6 * 60 * 60


def _tmdb(path, params=None):
    if not TMDB_API_KEY:
        raise RuntimeError("TMDB_API_KEY nao configurada nas variaveis de ambiente.")
    query = dict(params or {})
    query["api_key"] = TMDB_API_KEY
    query.setdefault("language", "pt-PT")
    response = requests.get(f"{TMDB_BASE}/{path.lstrip('/')}", params=query, timeout=15)
    response.raise_for_status()
    return response.json()


def _tmdb_image(path, size="w500"):
    return f"https://image.tmdb.org/t/p/{size}{path}" if path else None


def _catalog_row(media_type, tmdb_id):
    table = "catalog_movies" if media_type == "movie" else "catalog_series"
    key = "tmdb_id"
    rows = sb.catalog_get(table, {key: f"eq.{int(tmdb_id)}"}, limit=1)
    return rows[0] if rows else None


def _catalog_upsert_metadata(media_type, item):
    tmdb_id = int(item["id"])
    if media_type == "movie":
        payload = {
            "tmdb_id": tmdb_id,
            "title": item.get("title") or item.get("original_title") or "Sem titulo",
            "original_title": item.get("original_title"),
            "overview": item.get("overview"),
            "poster_path": item.get("poster_path"),
            "backdrop_path": item.get("backdrop_path"),
            "release_date": item.get("release_date") or None,
            "original_language": item.get("original_language"),
            "popularity": item.get("popularity"),
            "vote_average": item.get("vote_average"),
            "vote_count": item.get("vote_count"),
            "genres": item.get("genres", []),
            "metadata": item,
            "updated_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        }
        return sb.catalog_upsert("catalog_movies", payload, "tmdb_id")[0]
    payload = {
        "tmdb_id": tmdb_id,
        "name": item.get("name") or item.get("original_name") or "Sem titulo",
        "original_name": item.get("original_name"),
        "overview": item.get("overview"),
        "poster_path": item.get("poster_path"),
        "backdrop_path": item.get("backdrop_path"),
        "first_air_date": item.get("first_air_date") or None,
        "original_language": item.get("original_language"),
        "popularity": item.get("popularity"),
        "vote_average": item.get("vote_average"),
        "vote_count": item.get("vote_count"),
        "genres": item.get("genres", []),
        "metadata": item,
        "updated_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
    }
    return sb.catalog_upsert("catalog_series", payload, "tmdb_id")[0]


def _catalog_episode_upsert(series_db_id, episode):
    payload = {
        "series_id": series_db_id,
        "tmdb_episode_id": episode.get("id"),
        "season_number": int(episode.get("season_number") or 0),
        "episode_number": int(episode.get("episode_number") or 0),
        "name": episode.get("name"),
        "overview": episode.get("overview"),
        "still_path": episode.get("still_path"),
        "air_date": episode.get("air_date") or None,
        "runtime": episode.get("runtime"),
        "metadata": episode,
        "updated_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
    }
    return sb.catalog_upsert(
        "catalog_episodes", payload, "series_id,season_number,episode_number"
    )[0]


def _catalog_cached_source(movie_id=None, episode_id=None):
    filters = {"movie_id": f"eq.{movie_id}"} if movie_id is not None else {"episode_id": f"eq.{episode_id}"}
    rows = sb.catalog_get("catalog_sources", filters, select="*", limit=20)
    now = time.time()
    # A verificação mais recente representa o vencedor mais recente; não
    # privilegiar ALX1 por ordem fixa quando já existia um registo antigo.
    rows.sort(key=lambda item: item.get("last_checked_at") or "", reverse=True)
    for row in rows:
        if row.get("status") != "working":
            continue
        checked = row.get("last_checked_at")
        try:
            checked_ts = __import__("datetime").datetime.fromisoformat(
                checked.replace("Z", "+00:00")
            ).timestamp()
        except Exception:
            checked_ts = 0
        expiry = row.get("expires_at")
        try:
            expiry_ts = __import__("datetime").datetime.fromisoformat(
                expiry.replace("Z", "+00:00")
            ).timestamp() if expiry else None
        except Exception:
            expiry_ts = 0
        if now - checked_ts < CATALOG_POSITIVE_RECHECK and (expiry_ts is None or expiry_ts > now):
            provider = row.get("provider_name")
            return {"servidor": "ALX1" if provider == "playerflix" else "ALX4",
                    "status": "success", "embed": row.get("embed_url"),
                    "expires_at": expiry}
    return None


def _catalog_probe(media_type, tmdb_id, season=None, episode=None,
                   movie_db_id=None, episode_db_id=None):
    """Verifica ALX1 e ALX4 em paralelo e persiste apenas o primeiro vencedor."""
    cached = _catalog_cached_source(movie_id=movie_db_id, episode_id=episode_db_id)
    if cached:
        return cached
    return _catalog_first_server(
        media_type, tmdb_id, season, episode,
        movie_db_id=movie_db_id, episode_db_id=episode_db_id,
    )


def _catalog_check_one_server(label, embed_url):
    """Extrai e confirma uma playlist; não persiste nem altera o catálogo."""
    started = time.perf_counter()
    m3u8, expires_epoch = extrair_m3u8(embed_url)
    parsed = urllib.parse.urlparse(m3u8 or "")
    if (parsed.scheme not in ("http", "https") or not parsed.netloc
            or ".m3u8" not in parsed.path.lower()):
        raise ValueError("URL M3U8 inválido")
    validation = validar_m3u8_leve(m3u8, label, embed_url)
    if validation.get("status") != "ok":
        raise RuntimeError("M3U8 não confirmado: " + str(validation.get("status")))
    expires_iso = None
    if expires_epoch:
        expires_iso = __import__("datetime").datetime.fromtimestamp(
            int(expires_epoch), tz=__import__("datetime").timezone.utc
        ).isoformat()
    return {
        "servidor": label,
        "provider_name": "playerflix" if label == "ALX1" else "watchplay",
        "status": "success",
        "embed": embed_url,
        "m3u8_host": parsed.netloc,
        "expires_at": expires_iso,
        "validacao_m3u8": validation,
        "response_time_ms": int((time.perf_counter() - started) * 1000),
    }


def _catalog_log_probe_result(media_type, tmdb_id, season, episode, result,
                              source_id=None):
    """Grava diagnóstico técnico sem guardar uma segunda fonte no catálogo."""
    try:
        sb.catalog_log_check(
            media_type=media_type, tmdb_id=tmdb_id,
            season_number=season, episode_number=episode,
            provider_name=result.get("provider_name", "unknown"),
            success=result.get("status") == "success",
            response_time_ms=result.get("response_time_ms"),
            error_message=result.get("error"), source_id=source_id,
        )
    except Exception as db_error:
        print(f"[CATALOG] Falha ao gravar diagnóstico: {str(db_error)[:180]}")


def _catalog_first_server(media_type, tmdb_id, season=None, episode=None,
                          movie_db_id=None, episode_db_id=None):
    """Corre descoberta ALX1 e WatchPlay manual simultaneamente.

    A primeira playlist que devolve HTTP 2xx e conteúdo #EXTM3U ganha.
    Só o vencedor é guardado em catalog_sources. O resultado do outro
    teste é guardado apenas em catalog_checks, inclusive se terminar depois.
    """
    tipo = "movie" if media_type == "movie" else "tv"
    wp_url = (f"https://v2.watchplay.shop/movie/{tmdb_id}" if media_type == "movie"
              else f"https://v2.watchplay.shop/tvshow/{tmdb_id}/{season}/{episode}")

    def check_playerflix():
        started = time.perf_counter()
        try:
            data = buscar_servidores(tipo, tmdb_id, season, episode)
            options = data.get("options", [])
            option = next((o for o in options
                           if _nome_servidor_normalizado(o.get("label")) == "ALX1"
                           and o.get("embed")), None)
            if not option:
                raise RuntimeError("Playerflix não disponibilizou ALX1")
            result = _catalog_check_one_server("ALX1", option["embed"])
            result["response_time_ms"] = int((time.perf_counter() - started) * 1000)
            return result
        except Exception as exc:
            return {"servidor": "ALX1", "provider_name": "playerflix",
                    "status": "error", "error": str(exc)[:500],
                    "response_time_ms": int((time.perf_counter() - started) * 1000)}

    def check_watchplay():
        started = time.perf_counter()
        try:
            result = _catalog_check_one_server("ALX4", wp_url)
            result["response_time_ms"] = int((time.perf_counter() - started) * 1000)
            return result
        except Exception as exc:
            return {"servidor": "ALX4", "provider_name": "watchplay",
                    "status": "error", "error": str(exc)[:500],
                    "response_time_ms": int((time.perf_counter() - started) * 1000)}

    pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="lix-catalog")
    futures = {
        pool.submit(check_playerflix): "ALX1",
        pool.submit(check_watchplay): "ALX4",
    }
    pending = set(futures)
    winner = None
    try:
        for future in as_completed(futures):
            pending.discard(future)
            result = future.result()
            if result.get("status") == "success":
                winner = result
                break
            _catalog_log_probe_result(media_type, tmdb_id, season, episode, result)
            print(f"[LIX-CATALOG] servidor={result['servidor']} status=error motivo={result.get('error', '')[:160]}")

        if winner:
            saved_id = None
            try:
                saved = sb.catalog_save_source(
                    movie_id=movie_db_id, episode_id=episode_db_id,
                    provider_name=winner["provider_name"],
                    embed_url=winner["embed"], status="working",
                    expires_at=winner.get("expires_at"),
                    metadata={"validation": winner.get("validacao_m3u8"),
                              "m3u8_host": winner.get("m3u8_host"),
                              "winner": True},
                )
                saved_id = saved[0].get("id") if saved else None
            except Exception as db_error:
                print(f"[CATALOG] Não foi possível guardar vencedor: {str(db_error)[:180]}")
            _catalog_log_probe_result(media_type, tmdb_id, season, episode,
                                      winner, source_id=saved_id)

            # Regista o outro teste quando terminar, sem atrasar a resposta.
            for future in pending:
                def log_late(done, media_type=media_type, tmdb_id=tmdb_id,
                             season=season, episode=episode):
                    try:
                        result = done.result()
                    except Exception as exc:
                        label = futures.get(done, "unknown")
                        result = {"provider_name": "playerflix" if label == "ALX1" else "watchplay",
                                  "status": "error", "error": str(exc)[:500]}
                    _catalog_log_probe_result(media_type, tmdb_id, season, episode, result)
                future.add_done_callback(log_late)

            return winner

        # Sem vencedor: ambos os testes já terminaram; não criar fontes failed.
        for future in pending:
            result = future.result()
            _catalog_log_probe_result(media_type, tmdb_id, season, episode, result)
        return None
    finally:
        pool.shutdown(wait=False, cancel_futures=True)




def _catalog_resolve_movie(tmdb_id):
    """Resolve metadados de filme e confirma a primeira fonte M3U8 válida."""
    details = _tmdb(f"movie/{int(tmdb_id)}", {
        "append_to_response": "credits,images,release_dates"
    })
    row = _catalog_upsert_metadata("movie", details)
    source = _catalog_probe("movie", int(tmdb_id), movie_db_id=row["id"])
    status = "available" if source else "unavailable"
    sb.catalog_update_status("catalog_movies", {"id": f"eq.{row['id']}"}, status)
    if not source:
        return None
    row["availability_status"] = "available"
    result = _catalog_item_from_row(row, "movie")
    result["servidor"] = source.get("servidor")
    return result


def _catalog_resolve_series(tmdb_id, max_episodes=10):
    """Resolve uma série e percorre episódios até confirmar uma fonte reproduzível."""
    details = _tmdb(f"tv/{int(tmdb_id)}", {
        "append_to_response": "credits,images,content_ratings"
    })
    row = _catalog_upsert_metadata("tv", details)
    available = []
    tested = 0
    limit = max(1, min(int(max_episodes), 100))
    seasons = [item for item in (details.get("seasons") or [])
               if int(item.get("season_number") or 0) > 0]
    for season_info in seasons:
        if tested >= limit:
            break
        season_no = int(season_info["season_number"])
        season_data = _tmdb(f"tv/{int(tmdb_id)}/season/{season_no}")
        for episode_data in season_data.get("episodes", []):
            if tested >= limit:
                break
            episode_no = int(episode_data.get("episode_number") or 0)
            if episode_no < 1:
                continue
            tested += 1
            episode_row = _catalog_episode_upsert(row["id"], episode_data)
            source = _catalog_probe(
                "tv", int(tmdb_id), season_no, episode_no,
                episode_db_id=episode_row["id"],
            )
            episode_status = "available" if source else "unavailable"
            sb.catalog_update_status(
                "catalog_episodes", {"id": f"eq.{episode_row['id']}"}, episode_status
            )
            if source:
                available.append({
                    "temporada": season_no, "episodio": episode_no,
                    "titulo": episode_data.get("name"),
                    "servidor": source.get("servidor"),
                })
                break
        if available:
            break
    status = "available" if available else "unavailable"
    sb.catalog_update_status("catalog_series", {"id": f"eq.{row['id']}"}, status)
    if not available:
        return None
    row["availability_status"] = "available"
    result = _catalog_item_from_row(row, "tv")
    result["episodios_disponiveis"] = available
    result["episodios_verificados"] = tested
    return result


def _catalog_process_one_job(job):
    """Executa um job da fila e devolve o número de conteúdos confirmados."""
    media_type = job["media_type"]
    tmdb_id = int(job["tmdb_id"])
    if media_type == "movie":
        result = _catalog_resolve_movie(tmdb_id)
        return 1 if result else 0
    if media_type == "tv":
        result = _catalog_resolve_series(tmdb_id, max_episodes=10)
        return 1 if result else 0
    raise ValueError(f"Tipo de job inválido: {media_type}")


def _catalog_process_queue(batch_size=2):
    """Processa um lote curto da fila, com recuperação e retries limitados."""
    recovered = sb.catalog_jobs_recover_stale(stale_minutes=25)
    processed = completed = unavailable = failed = 0
    max_attempts = 3
    for _ in range(max(1, min(int(batch_size), 5))):
        job = sb.catalog_job_claim()
        if not job:
            break
        processed += 1
        try:
            available_sources = _catalog_process_one_job(job)
            sb.catalog_job_update(job["id"], {
                "status": "completed",
                "available_sources": int(available_sources),
                "last_error": None if available_sources else "Nenhuma fonte M3U8 confirmada.",
                "finished_at": __import__("datetime").datetime.now(
                    __import__("datetime").timezone.utc
                ).isoformat(),
            })
            if not available_sources:
                unavailable += 1
            completed += 1
        except Exception as error:
            attempts = int(job.get("attempts") or 1)
            final = attempts >= max_attempts
            delay_minutes = min(60, 5 * (2 ** max(0, attempts - 1)))
            scheduled = __import__("datetime").datetime.now(
                __import__("datetime").timezone.utc
            ) + __import__("datetime").timedelta(minutes=delay_minutes)
            sb.catalog_job_update(job["id"], {
                "status": "failed" if final else "pending",
                "last_error": str(error)[:1000],
                "scheduled_at": scheduled.isoformat(),
                "finished_at": __import__("datetime").datetime.now(
                    __import__("datetime").timezone.utc
                ).isoformat() if final else None,
            })
            failed += 1
            print(f"[CATALOG-JOB] id={job['id']} tipo={job.get('media_type')} "
                  f"tmdb={job.get('tmdb_id')} tentativa={attempts}: {str(error)[:180]}")
    return {
        "jobs_processados": processed, "jobs_concluidos": completed,
        "titulos_sem_fonte": unavailable, "jobs_com_erro": failed,
        "jobs_recuperados": recovered,
    }


@app.route("/api/catalog/search")
def catalog_search():
    """Pesquisa por nome: prioriza o melhor candidato e só avança se necessário."""
    query = (request.args.get("q") or "").strip()
    if len(query) < 2:
        return jsonify({"status": False, "erro": "Informe q com pelo menos 2 caracteres."}), 400
    try:
        started = time.perf_counter()
        requested_type = (request.args.get("type") or request.args.get("media_type") or "").lower()
        if requested_type not in ("movie", "tv"):
            requested_type = None
        year = request.args.get("year")
        params = {"query": query, "include_adult": "false"}
        if year and str(year).isdigit():
            params["year" if requested_type == "movie" else "first_air_date_year"] = str(year)
        tmdb_started = time.perf_counter()
        endpoint = "search/movie" if requested_type == "movie" else (
            "search/tv" if requested_type == "tv" else "search/multi")
        results = _tmdb(endpoint, params).get("results", [])
        candidates = _catalog_rank_candidates(results, query, requested_type, year)
        candidate_limit = max(1, min(request.args.get("candidate_limit", default=3, type=int) or 3, 5))
        candidates = candidates[:candidate_limit]
        tmdb_ms = int((time.perf_counter() - tmdb_started) * 1000)
        available = []
        first_norm_title = None
        for index, item in enumerate(candidates, 1):
            kind = item.get("media_type") or requested_type
            title = item.get("title") or item.get("name") or ""
            norm_title = _catalog_normalize_title(title)
            if available and norm_title != first_norm_title:
                break
            candidate_started = time.perf_counter()
            resolved = None
            try:
                resolved = (_catalog_resolve_movie(item["id"]) if kind == "movie"
                            else _catalog_resolve_series(item["id"], max_episodes=10))
                if resolved:
                    available.append(resolved)
                    if first_norm_title is None:
                        first_norm_title = norm_title
                    # Depois do primeiro vencedor, só testamos outro candidato se
                    # tiver exatamente o mesmo título (ex.: versões de anos diferentes).
                    elif norm_title != first_norm_title:
                        break
            except Exception as error:
                print(f"[CATALOG] candidato={item.get('id')} tipo={kind} erro={str(error)[:180]}")
            candidate_ms = int((time.perf_counter() - candidate_started) * 1000)
            print(f"[LIX-SEARCH] consulta={_catalog_normalize_title(query)!r} candidato={item.get('id')} tipo={kind} indice={index} duracao_ms={candidate_ms} disponivel={bool(resolved) if 'resolved' in locals() else False}")
            # Depois de um vencedor, a próxima iteração só continua para
            # candidatos com o mesmo título normalizado (possível ambiguidade de ano).
        total_ms = int((time.perf_counter() - started) * 1000)
        print(f"[LIX-SEARCH] fim consulta={_catalog_normalize_title(query)!r} tmdb_ms={tmdb_ms} candidatos={min(len(candidates), index if candidates else 0)} resultados={len(available)} total_ms={total_ms}")
        return jsonify({
            "status": True, "consulta": query,
            "total": len(available), "resultados": available,
            "nota": "Resultados incluem apenas títulos com pelo menos uma fonte M3U8 confirmada.",
            "diagnostico": {"tmdb_ms": tmdb_ms, "total_ms": total_ms,
                           "candidatos_considerados": min(len(candidates), index if candidates else 0)},
        })
    except Exception as error:
        print(f"[API] {request.path}: {error}")
        return jsonify({"status": False, "erro": "Falha ao processar pedido. Verifique as configurações e os logs do serviço."}), 502


@app.route("/api/catalog/movie/<int:tmdb_id>")
def catalog_movie_detail(tmdb_id):
    try:
        result = _catalog_resolve_movie(tmdb_id)
        if not result:
            return jsonify({"status": False, "erro": "Filme sem fonte reproduzivel neste momento."}), 404
        return jsonify({"status": True, "filme": result})
    except Exception as error:
        print(f"[API] {request.path}: {error}")
        return jsonify({"status": False, "erro": "Falha ao processar pedido. Verifique as configurações e os logs do serviço."}), 502


@app.route("/api/catalog/series/<int:tmdb_id>")
def catalog_series_detail(tmdb_id):
    try:
        limit = max(1, min(int(request.args.get("max_episodes", 20)), 100))
        result = _catalog_resolve_series(tmdb_id, max_episodes=limit)
        if not result:
            return jsonify({"status": False, "erro": "Serie sem episodio reproduzivel encontrado."}), 404
        return jsonify({"status": True, "serie": result})
    except Exception as error:
        print(f"[API] {request.path}: {error}")
        return jsonify({"status": False, "erro": "Falha ao processar pedido. Verifique as configurações e os logs do serviço."}), 502


@app.route("/api/catalog/series/<int:tmdb_id>/<int:season>/<int:episode>")
def catalog_episode_detail(tmdb_id, season, episode):
    try:
        details = _tmdb(f"tv/{tmdb_id}")
        series_row = _catalog_upsert_metadata("tv", details)
        season_data = _tmdb(f"tv/{tmdb_id}/season/{season}")
        ep = next((x for x in season_data.get("episodes", [])
                   if int(x.get("episode_number") or 0) == episode), None)
        if not ep:
            return jsonify({"status": False, "erro": "Episodio nao encontrado no TMDB."}), 404
        ep_row = _catalog_episode_upsert(series_row["id"], ep)
        source = _catalog_probe("tv", tmdb_id, season, episode,
                                episode_db_id=ep_row["id"])
        if not source:
            sb.catalog_update_status("catalog_episodes", {"id": f"eq.{ep_row['id']}"}, "unavailable")
            return jsonify({"status": False, "erro": "Episodio sem fonte reproduzivel."}), 404
        sb.catalog_update_status("catalog_episodes", {"id": f"eq.{ep_row['id']}"}, "available")
        return jsonify({
            "status": True, "id": tmdb_id, "temporada": season, "episodio": episode,
            "titulo": ep.get("name"), "servidor": source["servidor"],
            "reproducao": f"/api/stream/tv/{tmdb_id}/{season}/{episode}",
        })
    except Exception as error:
        print(f"[API] {request.path}: {error}")
        return jsonify({"status": False, "erro": "Falha ao processar pedido. Verifique as configurações e os logs do serviço."}), 502



# ============ API PUBLICA UNIFICADA / HOME / SINCRONIZACAO ============


def _catalog_item_from_row(row, media_type):
    metadata = row.get("metadata") or {}
    is_movie = media_type == "movie"
    title = row.get("title" if is_movie else "name")
    original = row.get("original_title" if is_movie else "original_name")
    date_value = row.get("release_date" if is_movie else "first_air_date")
    credits = metadata.get("credits") or {}
    cast = (credits.get("cast") or [])[:20]
    crew = (credits.get("crew") or [])
    directors = [x for x in crew if x.get("job") in ("Director", "Creator", "Executive Producer")][:10]
    return {
        "id": row.get("tmdb_id"),
        "tipo": media_type,
        "titulo": title,
        "titulo_original": original,
        "ano": (date_value or "")[:4],
        "sinopse": row.get("overview"),
        "poster": _tmdb_image(row.get("poster_path")),
        "backdrop": _tmdb_image(row.get("backdrop_path"), "w1280"),
        "generos": row.get("genres") or [],
        "avaliacao": row.get("vote_average"),
        "popularidade": row.get("popularity"),
        "idioma_original": row.get("original_language"),
        "duracao": metadata.get("runtime") if is_movie else None,
        "numero_temporadas": metadata.get("number_of_seasons") if not is_movie else None,
        "elenco": [{"id": x.get("id"), "nome": x.get("name"),
                    "personagem": x.get("character"),
                    "foto": _tmdb_image(x.get("profile_path"), "w185")}
                   for x in cast],
        "equipa": [{"id": x.get("id"), "nome": x.get("name"),
                    "funcao": x.get("job"),
                    "foto": _tmdb_image(x.get("profile_path"), "w185")}
                   for x in directors],
        "disponivel": row.get("availability_status") == "available",
    }


def _home_rows(table, media_type, limit=100):
    rows = sb.catalog_get(
        table,
        {"availability_status": "eq.available", "order": "popularity.desc.nullslast"},
        select="*", limit=max(1, min(int(limit), 100)),
    )
    return [_catalog_item_from_row(row, media_type) for row in rows]


@app.route("/api/home")
def api_home():
    """Página inicial: devolve somente títulos já verificados como disponíveis."""
    try:
        movies = _home_rows("catalog_movies", "movie", 100)
        series = _home_rows("catalog_series", "tv", 100)
        return jsonify({
            "status": True,
            "atualizado_em": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
            "destaque": (movies or series)[:1],
            "filmes_populares": movies,
            "series_populares": series,
            "totais": {"filmes": len(movies), "series": len(series)},
            "meta": {"filmes": 100, "series": 100,
                     "observacao": "A API só apresenta títulos com disponibilidade confirmada."},
        })
    except Exception as error:
        print(f"[API] {request.path}: {error}")
        return jsonify({"status": False, "erro": "Falha ao processar pedido. Verifique as configurações e os logs do serviço."}), 502


@app.route("/api/catalog")
def api_catalog_unified():
    """Rota unificada para pesquisa, detalhes, temporadas e pessoas."""
    query = (request.args.get("q") or "").strip()
    media_type = (request.args.get("type") or "").lower()
    tmdb_id = request.args.get("id", type=int)
    person_id = request.args.get("person", type=int)
    try:
        if person_id:
            person = _tmdb(f"person/{person_id}", {"append_to_response": "combined_credits,images"})
            credits = person.get("combined_credits") or {}
            normalized_credits = {}
            for credit_type in ("cast", "crew"):
                normalized_credits[credit_type] = []
                for credit in credits.get(credit_type, []):
                    normalized_credits[credit_type].append(credit | {
                        "poster": _tmdb_image(credit.get("poster_path")),
                        "backdrop": _tmdb_image(credit.get("backdrop_path"), "w780"),
                        "foto": _tmdb_image(credit.get("profile_path"), "w185"),
                    })
            return jsonify({"status": True, "pessoa": {
                "id": person.get("id"), "nome": person.get("name"),
                "biografia": person.get("biography"), "nascimento": person.get("birthday"),
                "falecimento": person.get("deathday"),
                "local_nascimento": person.get("place_of_birth"),
                "foto": _tmdb_image(person.get("profile_path"), "h632"),
                "creditos": normalized_credits,
            }})
        if query:
            # Compatibilidade com endpoint de pesquisa existente.
            return catalog_search()
        if tmdb_id and media_type in ("movie", "tv"):
            if media_type == "movie":
                result = _catalog_resolve_movie(tmdb_id)
                if not result:
                    return jsonify({"status": False, "erro": "Filme sem fonte reproduzível."}), 404
                details = (_catalog_row("movie", tmdb_id) or {}).get("metadata") or {}
                result.update({
                    "elenco": [{"id": x.get("id"), "nome": x.get("name"),
                                "personagem": x.get("character"),
                                "foto": _tmdb_image(x.get("profile_path"), "w185")}
                               for x in (details.get("credits", {}).get("cast") or [])[:30]],
                    "equipa": [{"id": x.get("id"), "nome": x.get("name"),
                                "funcao": x.get("job"),
                                "foto": _tmdb_image(x.get("profile_path"), "w185")}
                               for x in (details.get("credits", {}).get("crew") or [])[:30]],
                    "generos": details.get("genres", []),
                    "duracao": details.get("runtime"),
                    "classificacao": details.get("release_dates", {}),
                    "imagens": {
                        "posters": [_tmdb_image(x.get("file_path"), "w500") for x in (details.get("images", {}).get("posters") or [])[:12]],
                        "backdrops": [_tmdb_image(x.get("file_path"), "w1280") for x in (details.get("images", {}).get("backdrops") or [])[:12]],
                    },
                })
                return jsonify({"status": True, "filme": result})
            season = request.args.get("season", type=int)
            if season is not None:
                series_details = _tmdb(f"tv/{tmdb_id}")
                series_row = _catalog_upsert_metadata("tv", series_details)
                details = _tmdb(f"tv/{tmdb_id}/season/{season}")
                known = sb.catalog_get("catalog_episodes", {
                    "series_id": f"eq.{series_row['id']}",
                    "season_number": f"eq.{season}",
                }, select="episode_number,availability_status", limit=300)
                availability = {int(row["episode_number"]): row.get("availability_status", "pending") for row in known}
                episodes = []
                for ep in details.get("episodes", []):
                    ep_no = int(ep.get("episode_number") or 0)
                    state = availability.get(ep_no, "pending")
                    episodes.append(ep | {"still": _tmdb_image(ep.get("still_path"), "w500"),
                                          "availability_status": state, "disponivel": state == "available"})
                details["episodes"] = episodes
                details["total_episodios_disponiveis_verificados"] = sum(1 for x in episodes if x["disponivel"])
                return jsonify({"status": True, "temporada": details})
            result = _catalog_resolve_series(tmdb_id, max_episodes=20)
            if not result:
                return jsonify({"status": False, "erro": "Série sem episódio reproduzível."}), 404
            series_row = _catalog_row("tv", tmdb_id)
            details = (series_row or {}).get("metadata") or {}
            known_episodes = sb.catalog_get("catalog_episodes", {
                "series_id": f"eq.{series_row['id']}",
                "availability_status": "eq.available",
                "order": "season_number.asc,episode_number.asc",
            }, select="season_number,episode_number,name,still_path,availability_status", limit=1000) if series_row else []
            result.update({
                "elenco": [{"id": x.get("id"), "nome": x.get("name"),
                            "personagem": x.get("character"),
                            "foto": _tmdb_image(x.get("profile_path"), "w185")}
                           for x in (details.get("credits", {}).get("cast") or [])[:30]],
                "equipa": [{"id": x.get("id"), "nome": x.get("name"),
                            "funcao": x.get("job"),
                            "foto": _tmdb_image(x.get("profile_path"), "w185")}
                           for x in (details.get("credits", {}).get("crew") or [])[:30]],
                "generos": details.get("genres", []),
                "temporadas": details.get("seasons", []),
                "episodios_disponiveis_verificados": [{
                    "temporada": x.get("season_number"),
                    "episodio": x.get("episode_number"),
                    "titulo": x.get("name"),
                    "imagem": _tmdb_image(x.get("still_path"), "w500"),
                } for x in known_episodes],
                "classificacao": details.get("content_ratings", {}),
                "imagens": {
                    "posters": [_tmdb_image(x.get("file_path"), "w500") for x in (details.get("images", {}).get("posters") or [])[:12]],
                    "backdrops": [_tmdb_image(x.get("file_path"), "w1280") for x in (details.get("images", {}).get("backdrops") or [])[:12]],
                },
            })
            return jsonify({"status": True, "serie": result})
        return jsonify({"status": False, "erro": "Use q, type+id ou person."}), 400
    except Exception as error:
        print(f"[API] {request.path}: {error}")
        return jsonify({"status": False, "erro": "Falha ao processar pedido. Verifique as configurações e os logs do serviço."}), 502


@app.route("/api/play")
def api_play_unified():
    """Só inicia a reprodução unificada depois de confirmar a extração do M3U8."""
    media_type = (request.args.get("type") or "").lower()
    tmdb_id = request.args.get("id", type=int)
    season = request.args.get("season", type=int)
    episode = request.args.get("episode", type=int)
    if not tmdb_id or media_type not in ("movie", "tv"):
        return jsonify({"status": False, "erro": "Informe type=movie|tv e id."}), 400
    try:
        if media_type == "movie":
            details = _tmdb(f"movie/{tmdb_id}", {"append_to_response": "credits,images,release_dates"})
            movie_row = _catalog_upsert_metadata("movie", details)
            source = _catalog_probe("movie", tmdb_id, movie_db_id=movie_row["id"])
            if not source:
                sb.catalog_update_status("catalog_movies", {"id": f"eq.{movie_row['id']}"}, "unavailable")
                return jsonify({"status": False, "erro": "Não foi encontrada uma fonte M3U8 para este filme."}), 404
            sb.catalog_update_status("catalog_movies", {"id": f"eq.{movie_row['id']}"}, "available")
            return _extrair_stream("movie", str(tmdb_id), servidor_validado=source["servidor"])

        if season is None or episode is None or season < 0 or episode < 1:
            return jsonify({"status": False, "erro": "Para séries, informe season e episode válidos."}), 400
        series_details = _tmdb(f"tv/{tmdb_id}")
        series_row = _catalog_upsert_metadata("tv", series_details)
        season_data = _tmdb(f"tv/{tmdb_id}/season/{season}")
        episode_data = next((item for item in season_data.get("episodes", [])
                             if int(item.get("episode_number") or 0) == episode), None)
        if not episode_data:
            return jsonify({"status": False, "erro": "Episódio não encontrado no TMDB."}), 404
        episode_row = _catalog_episode_upsert(series_row["id"], episode_data)
        source = _catalog_probe("tv", tmdb_id, season, episode, episode_db_id=episode_row["id"])
        if not source:
            sb.catalog_update_status("catalog_episodes", {"id": f"eq.{episode_row['id']}"}, "unavailable")
            return jsonify({"status": False, "erro": "Não foi encontrada uma fonte M3U8 para este episódio."}), 404
        sb.catalog_update_status("catalog_episodes", {"id": f"eq.{episode_row['id']}"}, "available")
        sb.catalog_update_status("catalog_series", {"id": f"eq.{series_row['id']}"}, "available")
        return _extrair_stream("tv", str(tmdb_id), str(season), str(episode), servidor_validado=source["servidor"])
    except Exception as error:
        print(f"[API] {request.path}: {error}")
        return jsonify({"status": False, "erro": "Falha ao processar pedido. Verifique as configurações e os logs do serviço."}), 502


def _sync_discovery_type(media_type, target=100, candidate_limit=10,
                       start_page=1, start_index=0, start_strategy=0):
    """Percorre o TMDB em três ordens para incluir títulos novos e antigos.

    O cursor é contínuo e cada feed admite até 500 páginas no TMDB. O
    parâmetro target fica por compatibilidade com chamadas antigas, mas não
    interrompe a descoberta quando o catálogo chega a 100 títulos.
    """
    endpoint = "discover/movie" if media_type == "movie" else "discover/tv"
    table = "catalog_movies" if media_type == "movie" else "catalog_series"
    date_field = "primary_release_date" if media_type == "movie" else "first_air_date"
    strategies = ["popularity.desc", f"{date_field}.desc", f"{date_field}.asc"]
    processed = 0
    newly_available = 0
    page = max(1, int(start_page))
    index = max(0, int(start_index))
    strategy_index = max(0, int(start_strategy)) % len(strategies)
    empty_feeds = 0
    while processed < candidate_limit:
        strategy = strategies[strategy_index]
        data = _tmdb(endpoint, {
            "page": page,
            "sort_by": strategy,
            "include_adult": "false",
            "include_video": "false" if media_type == "movie" else "true",
        })
        candidates = data.get("results", [])
        if not candidates:
            empty_feeds += 1
            strategy_index = (strategy_index + 1) % len(strategies)
            page, index = 1, 0
            if empty_feeds >= len(strategies):
                break
            continue
        empty_feeds = 0
        while index < len(candidates) and processed < candidate_limit:
            candidate = candidates[index]
            index += 1
            processed += 1
            try:
                queued = sb.catalog_job_enqueue(
                    media_type, int(candidate["id"]), requested_by="tmdb-discovery"
                )
                if queued.get("created") or queued.get("requeued"):
                    newly_available += 1  # aqui representa jobs novos colocados na fila
            except Exception as error:
                print(f"[SYNC] Falha ao enfileirar {media_type}/{candidate.get('id')}: {str(error)[:180]}")
        if index >= len(candidates):
            page += 1
            index = 0
            if page > 500:
                strategy_index = (strategy_index + 1) % len(strategies)
                page = 1
    try:
        already_available = sb.catalog_count(table, {"availability_status": "eq.available"})
    except Exception:
        already_available = None
    return {
        "candidatos_processados": processed,
        "jobs_novos_enfileirados": newly_available,
        "disponiveis_ja_no_catalogo": already_available,
        "proxima_pagina": page,
        "proximo_indice": index,
        "proxima_estrategia": strategy_index,
        "estrategia_atual": strategies[strategy_index],
    }


@app.route("/api/admin/catalog/sync", methods=["POST"])
def api_catalog_sync():
    if not _require_admin_request():
        return jsonify({"status": False, "erro": "Não autorizado."}), 401
    if _catalog_is_paused():
        return jsonify({"status": False, "erro": "A descoberta do catálogo está pausada."}), 409
    body = request.get_json(silent=True) or {}
    base_limit = max(1, min(int(body.get("candidate_limit", 10)), 20))
    limits = {
        "movie": max(1, min(int(body.get("movie_limit", base_limit)), 20)),
        "tv": max(1, min(int(body.get("tv_limit", min(base_limit, 3))), 5)),
    }
    try:
        result = {}
        for media_type in ("movie", "tv"):
            limit = limits[media_type]
            cursor_key = f"catalog_sync_cursor:v1:{media_type}"
            try:
                cursor = sb.cache_get(cursor_key) or {"page": 1, "index": 0, "strategy": 0}
            except Exception:
                cursor = {"page": 1, "index": 0}
            outcome = _sync_discovery_type(media_type, 100, limit,
                                          cursor.get("page", 1), cursor.get("index", 0),
                                          cursor.get("strategy", 0))
            next_page = outcome.get("proxima_pagina", cursor.get("page", 1))
            next_index = outcome.get("proximo_indice", 0)
            try:
                sb.cache_set(cursor_key, {"page": next_page, "index": next_index,
                                       "strategy": outcome.get("proxima_estrategia", cursor.get("strategy", 0))},
                             ttl_seconds=30 * 24 * 60 * 60)
            except Exception as cache_error:
                print(f"[SYNC] Falha ao guardar cursor {media_type}: {cache_error}")
            result["filmes" if media_type == "movie" else "series"] = outcome | {"proxima_pagina": next_page, "proximo_indice": next_index}
        return jsonify({"status": True, "mensagem": "Descoberta concluída; candidatos colocados na fila do Supabase.",
                        "resultado": result})
    except Exception as error:
        print(f"[API] {request.path}: {error}")
        return jsonify({"status": False, "erro": "Falha ao enfileirar candidatos. Consulte os logs do Render."}), 502


@app.route("/api/admin/catalog/process", methods=["POST"])
def api_catalog_process():
    if not _require_admin_request():
        return jsonify({"status": False, "erro": "Não autorizado."}), 401
    try:
        body = request.get_json(silent=True) or {}
        batch_size = max(1, min(int(body.get("batch_size", 2)), 5))
        result = _catalog_process_queue(batch_size)
        return jsonify({"status": True, "resultado": result})
    except Exception as error:
        print(f"[API] {request.path}: {error}")
        return jsonify({"status": False, "erro": "Falha ao processar fila. Consulte os logs do Render."}), 502


# ============ PAINEL ADMINISTRATIVO PRIVADO ============

@app.route("/admin")
def admin_dashboard():
    if not _require_panel_admin():
        return _panel_unauthorized()
    response = app.make_response(render_template("admin_dashboard.html"))
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.route("/api/admin/panel/overview")
def admin_panel_overview():
    if not _require_panel_admin():
        return _panel_unauthorized()
    metrics = {}
    definitions = {
        "filmes_total": ("catalog_movies", {}),
        "filmes_disponiveis": ("catalog_movies", {"availability_status": "eq.available"}),
        "filmes_indisponiveis": ("catalog_movies", {"availability_status": "eq.unavailable"}),
        "series_total": ("catalog_series", {}),
        "series_disponiveis": ("catalog_series", {"availability_status": "eq.available"}),
        "series_indisponiveis": ("catalog_series", {"availability_status": "eq.unavailable"}),
        "episodios_disponiveis": ("catalog_episodes", {"availability_status": "eq.available"}),
        "checks_total": ("catalog_checks", {}),
        "checks_com_erro": ("catalog_checks", {"success": "eq.false"}),
        "jobs_pendentes": ("catalog_jobs", {"status": "eq.pending"}),
        "jobs_em_execucao": ("catalog_jobs", {"status": "eq.running"}),
        "jobs_concluidos": ("catalog_jobs", {"status": "eq.completed"}),
        "jobs_falhados": ("catalog_jobs", {"status": "eq.failed"}),
    }
    errors = {}
    for key, (table, filters) in definitions.items():
        try:
            metrics[key] = sb.catalog_count(table, filters)
        except Exception as error:
            metrics[key] = None
            errors[key] = str(error)[:180]
    metrics["discovery_paused"] = _catalog_is_paused()
    return jsonify({"status": True, "metrics": metrics, "errors": errors})


@app.route("/api/admin/panel/search")
def admin_panel_search():
    if not _require_panel_admin():
        return _panel_unauthorized()
    query = (request.args.get("q") or "").strip()
    if len(query) < 2:
        return jsonify({"status": False, "erro": "Pesquisa com pelo menos 2 caracteres."}), 400
    safe = re.sub(r"[^\w\s'’-]", " ", query, flags=re.UNICODE).strip()
    if len(safe) < 2:
        return jsonify({"status": False, "erro": "Pesquisa inválida."}), 400
    results = []
    try:
        movies = sb.catalog_get("catalog_movies", {"title": f"ilike.*{safe}*"},
                                select="id,tmdb_id,title,release_date,poster_path,availability_status,updated_at",
                                limit=50)
        series = sb.catalog_get("catalog_series", {"name": f"ilike.*{safe}*"},
                                select="id,tmdb_id,name,first_air_date,poster_path,availability_status,updated_at",
                                limit=50)
        results.extend([{**row, "media_type": "movie", "display_title": row.get("title"),
                         "date": row.get("release_date")} for row in movies])
        results.extend([{**row, "media_type": "tv", "display_title": row.get("name"),
                         "date": row.get("first_air_date")} for row in series])
        results.sort(key=lambda row: row.get("updated_at") or "", reverse=True)
        return jsonify({"status": True, "results": results[:80]})
    except Exception as error:
        print(f"[ADMIN] Pesquisa falhou: {str(error)[:180]}")
        return jsonify({"status": False, "erro": "Não foi possível pesquisar no catálogo."}), 502


@app.route("/api/admin/panel/title/<media_type>/<int:tmdb_id>")
def admin_panel_title(media_type, tmdb_id):
    if not _require_panel_admin():
        return _panel_unauthorized()
    if media_type not in ("movie", "tv"):
        return jsonify({"status": False, "erro": "Tipo inválido."}), 400
    try:
        row = _catalog_row(media_type, tmdb_id)
        if not row:
            return jsonify({"status": False, "erro": "Título não encontrado."}), 404
        if media_type == "movie":
            sources = sb.catalog_get("catalog_sources", {"movie_id": f"eq.{row['id']}"},
                                     select="id,provider_name,status,last_checked_at,expires_at,last_error,metadata", limit=30)
            episodes = []
        else:
            episodes = sb.catalog_get("catalog_episodes", {"series_id": f"eq.{row['id']}"},
                                      select="id,season_number,episode_number,name,availability_status,updated_at",
                                      limit=500)
            episode_ids = [str(item["id"]) for item in episodes if item.get("id") is not None]
            sources = sb.catalog_get("catalog_sources", {"episode_id": "in.(" + ",".join(episode_ids) + ")"},
                                     select="id,provider_name,status,last_checked_at,expires_at,last_error,metadata", limit=100) if episode_ids else []
        checks = sb.catalog_get("catalog_checks", {
            "tmdb_id": f"eq.{tmdb_id}", "media_type": f"eq.{media_type}",
            "order": "checked_at.desc"},
            select="id,provider_name,success,response_time_ms,error_message,checked_at,season_number,episode_number",
            limit=100)
        return jsonify({"status": True, "media_type": media_type, "item": row,
                        "sources": sources, "episodes": episodes, "checks": checks})
    except Exception as error:
        print(f"[ADMIN] Detalhe falhou: {str(error)[:180]}")
        return jsonify({"status": False, "erro": "Não foi possível carregar o detalhe."}), 502


@app.route("/api/admin/panel/jobs")
def admin_panel_jobs():
    if not _require_panel_admin():
        return _panel_unauthorized()
    try:
        jobs = sb.catalog_get("catalog_jobs", {"order": "created_at.desc"},
                              select="id,media_type,tmdb_id,season_number,episode_number,status,attempts,last_error,scheduled_at,started_at,finished_at,created_at",
                              limit=100)
        return jsonify({"status": True, "jobs": jobs})
    except Exception as error:
        return jsonify({"status": False, "erro": "Não foi possível carregar os jobs."}), 502


@app.route("/api/admin/panel/discovery", methods=["POST"])
def admin_panel_discovery():
    if not _require_panel_admin():
        return _panel_unauthorized()
    if not _panel_origin_allowed():
        return jsonify({"status": False, "erro": "Origem administrativa não permitida."}), 403
    body = request.get_json(silent=True) or {}
    paused = bool(body.get("paused"))
    try:
        sb.cache_set("catalog:discovery:paused:v1", {"paused": paused}, ttl_seconds=365 * 24 * 60 * 60)
        return jsonify({"status": True, "paused": paused})
    except Exception as error:
        return jsonify({"status": False, "erro": "Não foi possível atualizar o estado da descoberta."}), 502


@app.route("/api/admin/panel/sync", methods=["POST"])
def admin_panel_sync():
    if not _require_panel_admin():
        return _panel_unauthorized()
    if not _panel_origin_allowed():
        return jsonify({"status": False, "erro": "Origem administrativa não permitida."}), 403
    if _catalog_is_paused():
        return jsonify({"status": False, "erro": "A descoberta está pausada."}), 409
    body = request.get_json(silent=True) or {}
    base_limit = max(1, min(int(body.get("candidate_limit", 5)), 20))
    limits = {"movie": max(1, min(int(body.get("movie_limit", base_limit)), 20)),
              "tv": max(1, min(int(body.get("tv_limit", min(base_limit, 2))), 5))}
    result = {}
    try:
        for media_type in ("movie", "tv"):
            key = f"catalog_sync_cursor:v1:{media_type}"
            cursor = sb.cache_get(key) or {"page": 1, "index": 0, "strategy": 0}
            outcome = _sync_discovery_type(media_type, 100, limits[media_type],
                                         cursor.get("page", 1), cursor.get("index", 0),
                                         cursor.get("strategy", 0))
            sb.cache_set(key, {"page": outcome.get("proxima_pagina", 1),
                               "index": outcome.get("proximo_indice", 0),
                               "strategy": outcome.get("proxima_estrategia", 0)},
                         ttl_seconds=30 * 24 * 60 * 60)
            result["filmes" if media_type == "movie" else "series"] = outcome
        return jsonify({"status": True, "resultado": result})
    except Exception as error:
        print(f"[ADMIN] Sync manual falhou: {str(error)[:180]}")
        return jsonify({"status": False, "erro": "A sincronização falhou. Consulte os logs do Render."}), 502


@app.route("/api/admin/panel/process", methods=["POST"])
def admin_panel_process():
    if not _require_panel_admin():
        return _panel_unauthorized()
    if not _panel_origin_allowed():
        return jsonify({"status": False, "erro": "Origem administrativa não permitida."}), 403
    try:
        body = request.get_json(silent=True) or {}
        batch_size = max(1, min(int(body.get("batch_size", 2)), 5))
        result = _catalog_process_queue(batch_size)
        return jsonify({"status": True, "resultado": result})
    except Exception as error:
        print(f"[ADMIN] Processamento manual falhou: {str(error)[:180]}")
        return jsonify({"status": False, "erro": "O processamento da fila falhou. Consulte os logs do Render."}), 502


@app.route("/api/admin/panel/diagnose", methods=["POST"])
def admin_panel_diagnose():
    if not _require_panel_admin():
        return _panel_unauthorized()
    if not _panel_origin_allowed():
        return jsonify({"status": False, "erro": "Origem administrativa não permitida."}), 403
    api_key = os.environ.get("GROQ_API_KEY", "").strip()
    if not api_key:
        return jsonify({"status": False, "erro": "GROQ_API_KEY não está configurada no serviço."}), 503
    body = request.get_json(silent=True) or {}
    model = body.get("model") or os.environ.get("GROQ_MODEL", "openai/gpt-oss-20b")
    allowed = {"openai/gpt-oss-20b", "openai/gpt-oss-120b"}
    if model not in allowed:
        return jsonify({"status": False, "erro": "Modelo Groq não permitido."}), 400
    try:
        checks = sb.catalog_get("catalog_checks", {"order": "checked_at.desc"},
                                select="media_type,tmdb_id,season_number,episode_number,provider_name,success,response_time_ms,error_message,checked_at",
                                limit=40)
        # Redação defensiva: remove URLs e possíveis credenciais antes de enviar à IA.
        safe_checks = []
        for item in checks:
            error_text = re.sub(r"https?://\S+", "[URL_REMOVIDA]", str(item.get("error_message") or ""))
            error_text = re.sub(r"(?i)(token|secret|key|authorization)\s*[:=]\s*[^\s,;]+", r"\1=[REMOVIDO]", error_text)
            safe_checks.append({**item, "error_message": error_text[:350]})
        prompt = ("Analisa estes resultados técnicos de verificação de fontes M3U8. "
                  "Não declares uma fonte permanentemente indisponível por uma falha isolada. "
                  "Agrupa padrões (403, 404, timeout, resposta inválida, 429, 5xx), "
                  "distingue evidência de hipótese e recomenda próximos testes. "
                  "Não inventes dados. Responde em português com secções: resumo, padrões, "
                  "causas prováveis, confiança e ações. Dados JSON: " +
                  __import__("json").dumps(safe_checks, ensure_ascii=False))
        response = requests.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={"model": model, "messages": [{"role": "user", "content": prompt}],
                  "temperature": 0.2}, timeout=45,
        )
        response.raise_for_status()
        data = response.json()
        diagnosis = data["choices"][0]["message"]["content"]
        try:
            entry = {"model": model, "diagnosis": diagnosis,
                     "created_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
                     "checks_analisados": len(safe_checks)}
            history_key = "groq:catalog:diagnosis:history:v1"
            history = sb.cache_get(history_key) or []
            if not isinstance(history, list):
                history = []
            history.append(entry)
            sb.cache_set(history_key, history[-30:], ttl_seconds=365 * 24 * 60 * 60)
            sb.cache_set("groq:catalog:diagnosis:last:v1", entry,
                         ttl_seconds=365 * 24 * 60 * 60)
        except Exception as cache_error:
            print(f"[ADMIN] Diagnóstico Groq não foi guardado: {str(cache_error)[:160]}")
        return jsonify({"status": True, "model": model, "diagnosis": diagnosis})
    except requests.RequestException as error:
        print(f"[ADMIN] Groq falhou: {str(error)[:180]}")
        return jsonify({"status": False, "erro": "Falha ao consultar Groq. Verifique a chave e os logs."}), 502
    except Exception as error:
        print(f"[ADMIN] Diagnóstico falhou: {str(error)[:180]}")
        return jsonify({"status": False, "erro": "Não foi possível gerar o diagnóstico."}), 502


@app.route("/api/admin/panel/diagnose/history")
def admin_panel_diagnosis_history():
    if not _require_panel_admin():
        return _panel_unauthorized()
    try:
        history = sb.cache_get("groq:catalog:diagnosis:history:v1") or []
        if not isinstance(history, list):
            history = []
        return jsonify({"status": True, "history": history[-30:]})
    except Exception as error:
        return jsonify({"status": False, "erro": "Não foi possível carregar o histórico de diagnósticos."}), 502


@app.route("/player")
def player_local():
    return render_template("player.html")


@app.route("/health")
@app.route("/healthz")
def healthz():
    """Readiness check usado pelo Render; nunca devolve segredos."""
    missing = [name for name in ("SUPABASE_URL", "SUPABASE_SERVICE_KEY", "TMDB_API_KEY", "LIX_CRON_SECRET") if not os.environ.get(name)]
    try:
        sb.catalog_get("catalog_movies", {}, select="id", limit=1)
        database = "ok"
    except Exception as error:
        database = "error"
        print(f"[HEALTH] Supabase indisponível: {error}")
    ready = not missing and database == "ok"
    return jsonify({"status": "ok" if ready else "degraded", "database": database, "missing_env": missing}), (200 if ready else 503)


@app.route("/")
def home():
    return jsonify({
        "status": "online",
        "servico": "Lix API - Catálogo e Extrator de Streams",
        "servidores_suportados": ["WatchPlay", "VIP Player"],
        "health": "/healthz",
        "endpoints": [
            "GET /api/home -> página inicial com catálogo disponível",
            "GET /api/catalog?q=... ou type=movie|tv&id=... -> catálogo unificado",
            "GET /api/play?type=movie|tv&id=... -> reprodução unificada",
            "POST /api/admin/catalog/sync -> sincronização protegida",
            "GET /api/stream/movie/<id>                 -> filme (auto)",
            "GET /api/stream/tv/<id>/<s>/<e>            -> serie (auto)",
            "GET /api/servers/movie/<id>                -> lista servidores filme",
            "GET /api/servers/tv/<id>/<s>/<e>           -> lista servidores serie",
            "GET /api/servers/working/movie/<id> ou /tv/<id>/<s>/<e> -> ALX1/ALX4 com M3U8 extraido",
            "GET /healthz -> readiness e ligação ao Supabase",
            "GET /api/proxy?url=...                      -> proxy padrão (WatchPlay)",
            "GET /api/proxy/vip?url=...                  -> proxy exclusivo VIP Player",
            "GET /api/catalog/search?q=...              -> pesquisa apenas titulos com fonte confirmada",
            "GET /api/catalog/movie/<id>                -> verifica e consulta filme",
            "GET /api/catalog/series/<id>               -> verifica episodios e consulta serie",
            "GET /api/catalog/series/<id>/<s>/<e>       -> verifica episodio",
        ]
    })

@app.route("/api/servers/movie/<id_>")
def servers_movie(id_):
    return _listar_servidores("movie", id_)

@app.route("/api/servers/tv/<id_>/<season>/<episode>")
def servers_tv(id_, season, episode):
    return _listar_servidores("tv", id_, season, episode)

def _listar_servidores(tipo, id_, season=None, episode=None):
    try:
        data = buscar_servidores(tipo, id_, season, episode)
        options = data.get("options", [])
        
        servidores_formatados = []
        for o in options:
            nome_original = o.get("label")
            novo_nome = NOMES_SERVIDORES.get(nome_original, nome_original)
            servidores_formatados.append({
                "label": novo_nome,
                "budget": o.get("budget"),
                "embed": o.get("embed"),
                "nome_original": nome_original
            })
            
        return jsonify({
            "status": True,
            "titulo": data.get("title"),
            "id": id_,
            "tipo": tipo,
            "temporada": season,
            "episodio": episode,
            "servidores": servidores_formatados,
        })
    except Exception as e:
        return jsonify({"erro": str(e)}), 500


def _nome_servidor_normalizado(nome_original):
    """Converte o nome do Playerflix para o identificador ALX."""
    if not nome_original:
        return None
    if nome_original in NOMES_SERVIDORES:
        return NOMES_SERVIDORES[nome_original]
    if nome_original in NOMES_REVERSOS:
        return nome_original
    return nome_original




def _headers_validacao_m3u8(nome_servidor, embed_url):
    """
    Reutiliza a identidade HTTP esperada por cada origem.
    A validação consulta apenas a playlist M3U8; não descarrega segmentos.
    """
    headers = BASE_HEADERS.copy()
    headers.update({
        "Accept": "application/vnd.apple.mpegurl, application/x-mpegURL, */*",
        "Connection": "close",
    })

    if nome_servidor == "ALX4":
        headers.update({
            "Referer": "https://v2.watchplay.shop/",
            "Origin": "https://v2.watchplay.shop",
        })
    elif nome_servidor == "ALX1":
        parsed_embed = urllib.parse.urlparse(embed_url)
        if parsed_embed.scheme and parsed_embed.netloc:
            origem = f"{parsed_embed.scheme}://{parsed_embed.netloc}"
            headers.update({
                "Referer": embed_url,
                "Origin": origem,
            })

    return headers


def validar_m3u8_leve(m3u8_url, nome_servidor, embed_url):
    """
    Verifica somente o início da playlist M3U8.
    Não segue playlists para segmentos nem retransmite vídeo.
    Um 401/403 é inconclusivo porque a origem pode restringir IP/sessão.
    """
    resposta = None
    try:
        resposta = requests.get(
            m3u8_url,
            headers=_headers_validacao_m3u8(nome_servidor, embed_url),
            timeout=(5, 8),
            stream=True,
            allow_redirects=True,
        )

        codigo = resposta.status_code
        if codigo in (401, 403):
            return {
                "status": "inconclusivo",
                "http_code": codigo,
                "motivo": "A origem recusou o pedido feito pelo servidor da API; pode haver restrição de IP ou sessão.",
            }

        if codigo in (404, 410):
            return {
                "status": "indisponivel",
                "http_code": codigo,
                "motivo": "A playlist não foi encontrada ou já expirou.",
            }

        if codigo < 200 or codigo >= 300:
            return {
                "status": "erro_http",
                "http_code": codigo,
                "motivo": "A origem respondeu com um código HTTP não esperado.",
            }

        prefixo = next(resposta.iter_content(chunk_size=4096), b"")
        texto = prefixo.decode("utf-8", errors="replace").lstrip("\ufeff \r\n\t")

        if "#EXTM3U" not in texto[:1024]:
            return {
                "status": "resposta_invalida",
                "http_code": codigo,
                "motivo": "A resposta HTTP foi bem-sucedida, mas o conteúdo inicial não parece ser uma playlist M3U8.",
            }

        return {
            "status": "ok",
            "http_code": codigo,
            "motivo": "Playlist M3U8 acessível e identificada.",
        }

    except requests.Timeout:
        return {
            "status": "inconclusivo",
            "http_code": None,
            "motivo": "Tempo limite da validação excedido.",
        }
    except requests.RequestException as erro:
        return {
            "status": "inconclusivo",
            "http_code": None,
            "motivo": f"Falha de rede durante a validação: {str(erro)[:180]}",
        }
    except Exception as erro:
        return {
            "status": "inconclusivo",
            "http_code": None,
            "motivo": f"Não foi possível concluir a validação: {str(erro)[:180]}",
        }
    finally:
        if resposta is not None:
            resposta.close()


def _listar_servidores_funcionais(tipo, id_, season=None, episode=None):
    """
    Devolve apenas ALX1 (VIP Player) e ALX4 (WatchPlay) quando a
    extração do M3U8 for bem-sucedida. Usa cache curto e separado
    do cache da rota de reprodução.
    """
    cache_key = (
        f"working:v1:{tipo}:{id_}:"
        f"{season if season is not None else 'null'}:"
        f"{episode if episode is not None else 'null'}"
    )

    try:
        # Primeiro tenta aproveitar o resultado de uma consulta anterior.
        try:
            cached = sb.cache_get(cache_key)
        except Exception as cache_err:
            print(f"[WORKING] Falha ao consultar cache: {cache_err}")
            cached = None

        if cached:
            cached["cache"] = True
            return jsonify(cached)

        data = buscar_servidores(tipo, id_, season, episode)
        options = data.get("options", [])

        # Só testar os dois servidores cuja extração já foi confirmada.
        permitidos = {"ALX1", "ALX4"}
        grupos = {}

        for option in options:
            nome = _nome_servidor_normalizado(option.get("label"))
            embed = option.get("embed")

            if nome not in permitidos or not embed:
                continue

            grupos.setdefault(nome, []).append(option)

        funcionais = []

        # Ordem estável: VIP Player primeiro, WatchPlay depois.
        for nome in ("ALX1", "ALX4"):
            candidatos = grupos.get(nome, [])

            for candidato in candidatos:
                try:
                    m3u8, expires_at = extrair_m3u8(candidato["embed"])

                    if not isinstance(m3u8, str):
                        raise Exception("O extrator não devolveu um link")

                    parsed = urllib.parse.urlparse(m3u8)
                    if (
                        parsed.scheme not in ("http", "https")
                        or not parsed.netloc
                        or ".m3u8" not in parsed.path.lower()
                    ):
                        raise Exception("O endereço extraído não é um URL M3U8 válido")

                    # Validação leve e consultiva: lê apenas o início da
                    # playlist. Não descarrega segmentos nem faz proxy do vídeo.
                    # Não removemos o servidor se houver 401/403, pois a origem
                    # pode vincular o acesso ao IP/sessão do utilizador.
                    validacao = validar_m3u8_leve(
                        m3u8,
                        nome,
                        candidato.get("embed", ""),
                    )

                    item = {
                        "label": nome,
                        "servidor": nome,
                        "status": "success",
                        "m3u8": m3u8,
                        "expires_at": expires_at,
                        "validacao_m3u8": validacao,
                    }

                    if candidato.get("budget") == "manual":
                        item["origem"] = "manual"

                    funcionais.append(item)
                    break

                except Exception as erro:
                    print(f"[WORKING] {nome}: falha na extração: {erro}")

        resultado = {
            "status": True,
            "titulo": data.get("title"),
            "id": id_,
            "tipo": tipo,
            "total": len(funcionais),
            "servidores": funcionais,
            "servidores_funcionais": funcionais,
            "cache": False,
        }

        if tipo == "tv":
            resultado["temporada"] = season
            resultado["episodio"] = episode

        # Usa o TTL normal da API, mas nunca deixa o cache ultrapassar
        # muito a validade do link M3U8 extraído.
        # TTL dinamico: o cache nao ultrapassa a expiracao mais proxima
        # dos links devolvidos, mantendo 60 segundos de margem de seguranca.
        # Se nao houver expires no URL, usa CACHE_TTL como fallback.
        agora = int(time.time())
        expiracoes = [
            int(item["expires_at"])
            for item in funcionais
            if isinstance(item.get("expires_at"), (int, float))
        ]

        if expiracoes:
            segundos_restantes = min(expiracoes) - agora
            ttl_final = segundos_restantes - 60
        else:
            ttl_final = CACHE_TTL

        # Se o link estiver perto de expirar, nao guardar no cache.
        if ttl_final > 0:
            try:
                sb.cache_set(cache_key, resultado, ttl_seconds=ttl_final)
            except Exception as cache_err:
                print(f"[WORKING] Falha ao guardar cache: {cache_err}")
        else:
            print(
                "[WORKING] Cache nao guardado: link sem tempo de validade "
                "seguro suficiente."
            )

        return jsonify(resultado)

    except Exception as erro:
        return jsonify({
            "status": False,
            "erro": str(erro),
            "id": id_,
            "tipo": tipo,
        }), 500


@app.route("/api/servers/working", defaults={"path": ""})
@app.route("/api/servers/working/<path:path>")
def servers_working(path):
    """
    Rota-base única:
      /api/servers/working/movie/550
      /api/servers/working/tv/1429/1/1
    """
    partes = [parte for parte in path.split("/") if parte]

    if len(partes) == 2 and partes[0] == "movie":
        return _listar_servidores_funcionais("movie", partes[1])

    if len(partes) == 4 and partes[0] == "tv":
        return _listar_servidores_funcionais(
            "tv", partes[1], partes[2], partes[3]
        )

    return jsonify({
        "status": False,
        "erro": "Caminho inválido.",
        "exemplos": [
            "/api/servers/working/movie/550",
            "/api/servers/working/tv/1429/1/1",
        ],
    }), 400


@app.route("/api/stream/movie/<id_>")
def stream_movie(id_):
    return _extrair_stream("movie", id_)

@app.route("/api/stream/tv/<id_>/<season>/<episode>")
def stream_tv(id_, season, episode):
    return _extrair_stream("tv", id_, season, episode)

def _extrair_stream(tipo, id_, season=None, episode=None, servidor_validado=None):
    try:
        # Quando vem do catálogo, só pode reproduzir a fonte que passou pela verificação.
        servidor_escolhido = servidor_validado or request.args.get("servidor")

        if servidor_escolhido in NOMES_REVERSOS:
            servidor_escolhido = NOMES_REVERSOS[servidor_escolhido]

        cache_key = f"stream:v5:{tipo}:{id_}:{season}:{episode}:{servidor_escolhido or 'auto'}"

        cached = sb.cache_get(cache_key)
        if cached:
            cached["cache"] = True
            return jsonify(cached)

        data = buscar_servidores(tipo, id_, season, episode)
        options = data.get("options", [])
        if not options:
            return jsonify({"erro": "Nenhum servidor disponivel"}), 404

        candidatos = []

        if servidor_escolhido:
            escolhido = next(
                (o for o in options if o.get("label") == servidor_escolhido),
                None
            )
            if not escolhido:
                return jsonify({
                    "erro": f"Servidor '{servidor_escolhido}' nao encontrado",
                    "disponiveis": [o.get("label") for o in options],
                }), 404
            # Escolha explicita: nunca recorrer a outro servidor.
            candidatos = [escolhido]
        else:
            candidatos = [o for o in options if o.get("budget") == "success"]
            if not candidatos:
                candidatos = options

        escolhido = None
        m3u8 = None
        expires_at = None
        ultimo_erro = None
        tentados = []

        for cand in candidatos:
            label_original = cand.get("label")
            tentados.append(NOMES_SERVIDORES.get(label_original, label_original))
            try:
                m3u8, expires_at = extrair_m3u8(cand["embed"])
                escolhido = cand
                break
            except Exception as e:
                ultimo_erro = str(e)
                print(f"[WARN] Falha ao extrair de {label_original}: {e}")
                continue

        if not escolhido or not m3u8:
            return jsonify({
                "erro": "Nao foi possivel extrair M3U8 de nenhum servidor",
                "ultimo_erro": ultimo_erro,
                "servidores_tentados": tentados,
            }), 500

        nome_escolhido = NOMES_SERVIDORES.get(escolhido.get("label"), escolhido.get("label"))

        resultado = {
            "status": True,
            "titulo": data.get("title"),
            "id": id_,
            "tipo": tipo,
            "servidor": nome_escolhido,
            "embed": escolhido.get("embed"),
            "m3u8": m3u8,
            "expires_at": expires_at,
            "servidores_disponiveis": [
                {"label": NOMES_SERVIDORES.get(o.get("label"), o.get("label")), "budget": o.get("budget")}
                for o in options
            ],
            "servidores_tentados": tentados,
        }

        if tipo == "tv":
            resultado["temporada"] = season
            resultado["episodio"] = episode
            ne = data.get("next_episode")
            if ne:
                resultado["proximo_episodio"] = {
                    "season": ne.get("season_number"),
                    "episode": ne.get("episode_number"),
                    "title": ne.get("title"),
                }

        ttl_final = CACHE_TTL
        if expires_at:
            segundos_restantes = expires_at - int(time.time())
            ttl_final = max(5, min(CACHE_TTL, segundos_restantes - 60))

        try:
            sb.cache_set(cache_key, resultado, ttl_seconds=ttl_final)
        except Exception as cache_err:
            print(f"[WARN] Falha ao salvar cache: {cache_err}")

        return jsonify(resultado)

    except Exception as e:
        return jsonify({"erro": str(e), "tipo": tipo, "id": id_}), 500

      

@app.route("/api/proxy")
def proxy():
    url = request.args.get("url")
    referer = request.args.get("referer", "https://v2.watchplay.shop/")
    if not url:
        return "Faltando parametro ?url=", 400

    try:
        _validate_public_http_url(url)
        extra_headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Referer": "https://v2.watchplay.shop/",
            "Origin": "https://v2.watchplay.shop",
            "Accept": "*/*",
            "Accept-Language": "pt-BR,pt;q=0.9",
            "Sec-Fetch-Dest": "empty",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": "cross-site",
        }

        r = http_get(url, extra_headers, timeout=20)
        content_type = r.headers.get("Content-Type", "application/octet-stream")
        is_m3u8 = "#EXTM3U" in r.text[:300] or ".m3u8" in url

        if is_m3u8:
            host = request.host_url.rstrip("/")
            if "onrender.com" in host and host.startswith("http://"):
                host = host.replace("http://", "https://")

            parsed = urllib.parse.urlparse(url)
            base_dir = url.rsplit("/", 1)[0] if "/" in url else url

            def resolver(rel):
                if rel.startswith(("http://", "https://")):
                    return rel
                if rel.startswith("//"):
                    return f"{parsed.scheme}:{rel}"
                if rel.startswith("/"):
                    return f"{parsed.scheme}://{parsed.netloc}{rel}"
                return f"{base_dir}/{rel}"

            def proxify(u):
                enc = urllib.parse.quote(u, safe='')
                ref = urllib.parse.quote(referer, safe='')
                return f"{host}/api/proxy?url={enc}&referer={ref}"

            linhas = []
            for linha in r.text.splitlines():
                linha_stripped = linha.strip()
                if not linha_stripped:
                    linhas.append(linha)
                    continue
                if 'URI="' in linha_stripped:
                    def repl_uri(m):
                        return f'URI="{proxify(resolver(m.group(1)))}"'
                    linhas.append(re.sub(r'URI="([^"]+)"', repl_uri, linha))
                    continue
                if linha_stripped.startswith("#"):
                    linhas.append(linha)
                    continue
                linhas.append(proxify(resolver(linha_stripped)))

            return Response(
                "\n".join(linhas),
                content_type="application/vnd.apple.mpegurl"
            )

        return Response(r.content, content_type=content_type)

    except Exception as e:
        return jsonify({"erro_proxy": str(e), "url_tentada": url}), 500

@app.route("/api/proxy/vip")
def proxy_vip():
    url = request.args.get("url")
    referer = request.args.get("referer", "https://embedplayer2.xyz/")
    if not url:
        return "Faltando parametro ?url=", 400

    try:
        _validate_public_http_url(url)
        extra_headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Referer": referer,
            "Origin": referer.rsplit("/", 1)[0] if referer else "https://embedplayer2.xyz",
            "Accept": "*/*",
            "Accept-Language": "pt-BR,pt;q=0.9",
            "Sec-Fetch-Dest": "empty",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": "cross-site",
        }

        r = http_get(url, extra_headers, timeout=15)
        content_type = r.headers.get("Content-Type", "application/octet-stream")
        is_m3u8 = "#EXTM3U" in r.text[:300] or ".m3u8" in url

        if is_m3u8:
            host = request.host_url.rstrip("/")
            if "onrender.com" in host and host.startswith("http://"):
                host = host.replace("http://", "https://")

            parsed = urllib.parse.urlparse(url)
            base_dir = url.rsplit("/", 1)[0] if "/" in url else url

            def resolver(rel):
                if rel.startswith(("http://", "https://")):
                    return rel
                if rel.startswith("//"):
                    return f"{parsed.scheme}:{rel}"
                if rel.startswith("/"):
                    return f"{parsed.scheme}://{parsed.netloc}{rel}"
                return f"{base_dir}/{rel}"

            def proxify(u):
                enc = urllib.parse.quote(u, safe='')
                ref = urllib.parse.quote(referer, safe='')
                return f"{host}/api/proxy/vip?url={enc}&referer={ref}"

            linhas = []
            for linha in r.text.splitlines():
                linha_stripped = linha.strip()
                if not linha_stripped:
                    linhas.append(linha)
                    continue
                if 'URI="' in linha_stripped:
                    def repl_uri(m):
                        return f'URI="{proxify(resolver(m.group(1)))}"'
                    linhas.append(re.sub(r'URI="([^"]+)"', repl_uri, linha))
                    continue
                if linha_stripped.startswith("#"):
                    linhas.append(linha)
                    continue
                linhas.append(proxify(resolver(linha_stripped)))

            return Response(
                "\n".join(linhas),
                content_type="application/vnd.apple.mpegurl"
            )

        return Response(r.content, content_type=content_type)

    except Exception as e:
        return jsonify({"erro_proxy_vip": str(e), "url_tentada": url}), 500



def _is_admin_request():
    secret = os.environ.get("LIX_CRON_SECRET", "")
    supplied = request.headers.get("X-Lix-Secret", "")
    return bool(secret and supplied and hmac.compare_digest(secret, supplied))

@app.route("/api/teste-bloqueio")
def teste_bloqueio():
    if not _require_admin_request() or os.environ.get("ENABLE_DEBUG_ROUTES", "false").lower() != "true":
        return jsonify({"erro": "Não encontrado."}), 404
    try:
        headers_page = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Referer': 'https://v2.watchplay.shop/'
        }
        r_page = requests.get('https://v2.watchplay.shop/movie/550', headers=headers_page, timeout=10)
        m = re.search(r'url:\s*["\']([^"\']+)["\']', r_page.text)
        
        if not m:
            return jsonify({"erro": "Não achou o M3U8 no HTML"}), 500
            
        m3u8_url = m.group(1).replace('\\/', '/')
        
        headers_video = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Referer': 'https://v2.watchplay.shop/',
            'Origin': 'https://v2.watchplay.shop'
        }
        
        r_video = requests.get(m3u8_url, headers=headers_video, timeout=10)
        
        return jsonify({
            "link_extraido": m3u8_url,
            "status_do_video": r_video.status_code,
            "motivo": "Se status 403, o Vercel está bloqueado pelo Cloudflare. Se status 200, o link está acessível.",
            "preview_resposta": r_video.text[:200] if r_video.status_code != 200 else "OK"
        })
        
    except Exception as e:
        return jsonify({"erro": str(e)}), 500

@app.route("/api/debug/fetch")
def debug_fetch():
    if not _require_admin_request() or os.environ.get("ENABLE_DEBUG_ROUTES", "false").lower() != "true":
        return jsonify({"erro": "Não encontrado."}), 404
    url = request.args.get("url")
    if not url:
        return jsonify({"erro": "Faltando ?url="}), 400

    try:
        _validate_public_http_url(url)
        r = requests.get(url, headers={
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
            "Referer": "https://playerflix.ink/",
        }, timeout=15)
        return Response(r.text, content_type="text/plain; charset=utf-8")
    except Exception as e:
        return jsonify({"erro": str(e)}), 500

@app.route("/api/debug/post", methods=["POST"])
def debug_post():
    if not _require_admin_request() or os.environ.get("ENABLE_DEBUG_ROUTES", "false").lower() != "true":
        return jsonify({"erro": "Não encontrado."}), 404
    url = request.args.get("url")
    referer = request.args.get("referer", "")
    if not url:
        return jsonify({"erro": "Faltando ?url="}), 400

    try:
        _validate_public_http_url(url)
        body = request.get_json(silent=True) or {}
        data_str = body.get("data", "")

        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json, text/javascript, */*; q=0.01",
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Requested-With": "XMLHttpRequest",
            "Origin": "https://embedplayer2.xyz",
        }
        if referer:
            headers["Referer"] = referer

        r = requests.post(url, headers=headers, data=data_str, timeout=15)
        return Response(r.text, content_type="text/plain; charset=utf-8")
    except Exception as e:
        return jsonify({"erro": str(e)}), 500

if __name__ == "__main__":
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except ImportError:
        pass

    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)