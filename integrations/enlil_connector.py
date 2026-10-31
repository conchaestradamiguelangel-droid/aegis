"""
ENLIL Connector para AEGIS.
Envía detecciones a ENLIL para análisis del Consejo de Dioses.
Fire-and-forget — nunca bloquea el flujo defensivo de AEGIS.

Garantías (el gasto lo controla EXCLUSIVAMENTE el Cost Guard de ENLIL; aquí
solo hay límites de higiene para no saturar a AEGIS ni a ENLIL):
  - Interruptor ENLIL_BRIDGE_ENABLED (apagado por defecto).
  - Nunca propaga una excepción al camino de detección/lockdown.
  - HTTP acotado; 429 con espera persistente o pausa hasta verificación.
  - Como mucho _MAX_INFLIGHT llamadas simultáneas; si está lleno se descarta.
  - Misma detección (tipo + IPs) no se reenvía durante _DEDUPE_WINDOW_S.
  - Tope de _MAX_PER_HOUR llamadas/hora, por debajo del rate limit de ENLIL.
  - Sin bucle posible: ENLIL no llama a AEGIS y la respuesta solo se registra.
  - Los logs nunca incluyen la API key.
"""

import asyncio
import json
import logging
import os
from contextlib import contextmanager
import time
import urllib.request
import urllib.error
import re
import unicodedata
from email.utils import parsedate_to_datetime
from collections import deque
from typing import Optional

logger = logging.getLogger("aegis.enlil")

_SEVERITY_TO_TIER = {"low": "standard", "medium": "standard", "high": "full", "critical": "full"}

# Tipos de detección que NO se envían al Consejo de ENLIL.
# AUTOMATED (velocidad de bot/script) es ruido de fondo rutinario de
# cualquier VPS público — AEGIS ya decide y ejecuta LOCKDOWN de forma
# autónoma sin esperar al Consejo. Enviarlo consumía el tier más caro
# (9 dioses + Marduk) para tráfico que no requiere deliberación multi-IA.
_SKIP_ENLIL_TYPES = {"AUTOMATED"}

_TIMEOUT_S        = 10     # bounded acceptance/status HTTP only; never waits for the Council
_MAX_INFLIGHT     = 2      # llamadas simultáneas a ENLIL; el resto se descarta
_DEDUPE_WINDOW_S  = 300    # misma detección (tipo + IPs) no se reenvía en 5 min
_MAX_PER_HOUR     = 10     # < max_requests_per_hour (12) del cliente AEGIS en ENLIL


class _BridgeRateLimit(Exception):
    """Only sanitized policy metadata; never retain response bodies or keys."""
    def __init__(self, reason, retry_after=None):
        super().__init__(reason)
        self.reason, self.retry_after = reason, retry_after


def _rate_limit(exc):
    try:
        detail = json.loads(exc.read(8192)).get("detail", "")
        detail = detail if isinstance(detail, str) else ""
    except Exception:
        detail = ""
    detail = unicodedata.normalize("NFKD", detail).encode("ascii", "ignore").decode().lower()
    if "budget mensual agotado" in detail or "limite mensual alcanzado" in detail:
        return _BridgeRateLimit("monthly_quota")
    header = exc.headers.get("Retry-After") if exc.headers else None
    delay = None
    if header:
        try:
            if re.fullmatch(r"[0-9]{1,12}", header.strip()):
                delay = int(header.strip())
            else:
                date = parsedate_to_datetime(header)
                if date.tzinfo is not None:
                    delay = max(0, date.timestamp() - time.time())
        except (ValueError, TypeError, OverflowError):
            pass
    if "limite de prueba alcanzado" in detail:
        return _BridgeRateLimit("quota_unverified")
    temporal = re.search(r"limite de [0-9]+ consultas/hora alcanzado", detail)
    if temporal or delay is not None:
        return _BridgeRateLimit("temporary_rate", delay)
    return _BridgeRateLimit("quota_unverified")


class EnlilConnector:
    """Envía alertas AEGIS al orquestador ENLIL para análisis multi-IA."""

    def __init__(self, enlil_url: str, api_key: str):
        self._base_url = enlil_url.rstrip("/")
        self._url = self._base_url + "/bridge/requests/"
        self._api_key = api_key
        # Interruptor manual del bridge — apagado por defecto (decisión 16/08/2026).
        # AEGIS ya defiende en solitario (lockdown, minefield, etc. no dependen de
        # ENLIL); el bridge solo añade un informe deliberado por el Consejo, y
        # dejarlo en automático disparó gasto real no controlado en OpenRouter
        # (~$28 entre el 6 y el 11 de agosto). Nadie consulta al Consejo salvo
        # que se active explícitamente. Para reactivarlo: ENLIL_BRIDGE_ENABLED=true
        # en el .env de AEGIS + reinicio del servicio.
        self._enabled = os.environ.get("ENLIL_BRIDGE_ENABLED", "false").strip().lower() == "true"
        self._state_path = os.environ.get("AEGIS_ENLIL_STATE_DB", "state/enlil_bridge.db")
        self._active_ids = set()
        self._recovery = None
        self._inflight   = 0
        self._recent: dict = {}              # clave de detección -> instante del último envío
        self._sent_times: deque = deque()    # instantes de envíos de la última hora
        self._tasks: set = set()             # referencias fuertes a las tareas en vuelo
        if self._enabled:
            logger.info("[ENLIL] Bridge ACTIVADO — las detecciones se enviarán al Consejo")
        else:
            logger.info("[ENLIL] Bridge DESACTIVADO — ninguna detección se envía al Consejo (ENLIL_BRIDGE_ENABLED=false)")

    def _post_sync(self, payload: dict, request_id: str) -> Optional[dict]:
        body = json.dumps(payload).encode("utf-8")
        req  = urllib.request.Request(
            self._url + request_id,
            data    = body,
            headers = {
                "Content-Type": "application/json",
                "X-Api-Key":    self._api_key,
            },
            method = "POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=_TIMEOUT_S) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                raise _rate_limit(exc) from None
            logger.error("[ENLIL] HTTP rejection: %s", exc.code)
            return None
        except Exception as e:
            # str(e) de urllib no contiene cabeceras ni la API key.
            logger.error(f"[ENLIL] Error enviando alerta: {type(e).__name__}: {e}")
            return None

    async def _post(self, payload: dict, request_id: str) -> Optional[dict]:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, lambda: self._post_sync(payload, request_id))

    def _admit(self, key) -> Optional[str]:
        """Devuelve None si se puede enviar, o el motivo del descarte."""
        now = time.monotonic()
        if self._inflight >= _MAX_INFLIGHT:
            return "máximo de llamadas simultáneas"
        last = self._recent.get(key)
        if last is not None and now - last < _DEDUPE_WINDOW_S:
            return "detección duplicada reciente"
        while self._sent_times and now - self._sent_times[0] >= 3600:
            self._sent_times.popleft()
        if len(self._sent_times) >= _MAX_PER_HOUR:
            return "tope por hora"
        # Registro: poda de claves caducadas para que el dict no crezca sin límite.
        if len(self._recent) > 256:
            self._recent = {k: t for k, t in self._recent.items() if now - t < _DEDUPE_WINDOW_S}
        self._recent[key] = now
        self._sent_times.append(now)
        return None

    async def on_threat_detected(self, detection) -> None:
        """Envía detección a ENLIL en background — no bloquea AEGIS ni lanza excepciones."""
        if not self._enabled:
            return
        try:
            await self._dispatch(detection)
        except Exception as e:
            # Fail-safe: ningún fallo del bridge puede llegar al lockdown.
            logger.warning(f"[ENLIL] Bridge omitido por error interno: {type(e).__name__}: {e}")

    async def _dispatch(self, detection) -> None:
        dtype = detection.detection_type.value if hasattr(detection.detection_type, "value") else str(detection.detection_type)
        if dtype in _SKIP_ENLIL_TYPES:
            logger.debug(f"[ENLIL] Detección tipo={dtype} omitida — ruido rutinario, AEGIS ya actúa solo")
            return

        confidence = detection.confidence.value if hasattr(detection.confidence, "value") else str(detection.confidence)
        source_ip  = list(detection.source_ips)[0] if detection.source_ips else "desconocida"
        severity   = _confidence_to_severity(confidence)

        evidence = detection.evidence or {}
        evidence_slim = {}
        for key in ["paths_touched", "ports_touched", "requests_per_second",
                    "time_active_s", "mine_type", "severity", "active_ips", "window_s"]:
            if key in evidence:
                val = evidence[key]
                evidence_slim[key] = list(val)[:10] if isinstance(val, (list, set)) else val

        indicators = (detection.indicators or [])[:5]
        ind_str    = "; ".join(str(i) for i in indicators[:4]) if indicators else "sin indicadores"
        log_indicators = "; ".join(str(i) for i in (detection.indicators or [])[:2])

        query = (
            f"Alerta AEGIS — Tipo: {dtype} | Severidad: {severity} | Confianza: {confidence} | "
            f"IP origen: {source_ip} | Objetivo: AEGIS-VPS-001\n"
            f"Indicadores: {ind_str}\n"
            f"Detalles: detection_id={detection.detection_id} all_ips={list(detection.source_ips)} "
            f"action={detection.action_required} {evidence_slim}\n"
            f"Log: AEGIS detection: type={dtype} confidence={confidence} "
            f"ips={list(detection.source_ips)} | {log_indicators}"
        )
        context = (
            "Eres el Consejo de ENLIL analizando una alerta del sistema AEGIS "
            "(plataforma de ciberdefensa autónoma post-cuántica de 10 capas). "
            "Tu misión: analizar la amenaza, evaluar severidad real, "
            "proponer contramedidas concretas y decidir si escalar."
        )

        payload = {
            "query":       query,
            "context":     context,
            "budget_tier": _SEVERITY_TO_TIER.get(severity, "standard"),
        }

        key = (dtype, tuple(sorted(str(ip) for ip in (detection.source_ips or []))))
        reason = self._admit(key)
        if reason:
            logger.info(f"[ENLIL] Alerta tipo={dtype} no enviada al Consejo ({reason}) — AEGIS actúa solo")
            return

        request_id = str(detection.detection_id)
        if not request_id.isascii() or not 1 <= len(request_id) <= 128 or not all(c.isalnum() or c in "-_" for c in request_id):
            raise ValueError("Invalid detection_id")
        with self._state() as conn:
            exists = conn.execute("SELECT 1 FROM bridge_pending WHERE request_id=?", (request_id,)).fetchone()
            if exists:
                return
            pending = conn.execute("SELECT count(*) FROM bridge_pending WHERE status IN ('pending','accepted')").fetchone()[0]
            if pending >= _MAX_INFLIGHT:
                return
            conn.execute("INSERT INTO bridge_pending VALUES (?,?,?,'pending',NULL)",
                         (request_id, json.dumps(payload), dtype))
        self._active_ids.add(request_id)
        self._inflight += 1
        try:
            task = asyncio.create_task(self._send_and_log(payload, dtype, request_id))
        except Exception:
            self._inflight -= 1
            self._active_ids.discard(request_id)
            raise
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)


    @contextmanager
    def _state(self):
        import sqlite3
        path = self._state_path
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        c = sqlite3.connect(path, timeout=5)
        c.row_factory = sqlite3.Row
        c.execute("CREATE TABLE IF NOT EXISTS bridge_pending (request_id TEXT PRIMARY KEY, payload TEXT NOT NULL, alert_type TEXT NOT NULL, status TEXT NOT NULL, result TEXT)")
        c.execute("CREATE TABLE IF NOT EXISTS bridge_retry (request_id TEXT PRIMARY KEY, attempts INTEGER NOT NULL, next_attempt REAL NOT NULL, paused_reason TEXT)")
        c.commit()
        try:
            with c:
                yield c
        finally:
            c.close()

    def _ready(self, request_id):
        with self._state() as c:
            row = c.execute("SELECT * FROM bridge_retry WHERE request_id=?", (request_id,)).fetchone()
        return row is None or (row["paused_reason"] is None and row["next_attempt"] <= time.time())

    def _defer_rate_limit(self, request_id, failure):
        with self._state() as c:
            old = c.execute("SELECT attempts FROM bridge_retry WHERE request_id=?", (request_id,)).fetchone()
            attempts = (old[0] if old else 0) + 1
            paused = failure.reason if failure.reason != "temporary_rate" else None
            if paused is None and attempts >= 8:
                paused = "retry_exhausted"
            delay = max(min(60 * 2 ** min(attempts - 1, 6), 3600), failure.retry_after or 0)
            c.execute("INSERT OR REPLACE INTO bridge_retry VALUES (?,?,?,?)",
                      (request_id, attempts, time.time() + delay, paused))
        logger.warning("[ENLIL] Request deferred id=%s policy=%s attempts=%s", request_id,
                       paused or "temporary_rate", attempts)

    def resume_after_quota_verified(self, request_id, *, verified=False):
        """Explicit trusted confirmation of renewed quota; never infer it from a clock.

        Caller must independently verify eligibility before passing verified=True.
        Payload, request_id and pending/accepted state remain unchanged. Recovery
        always looks up that same ID before considering a POST.
        """
        if verified is not True:
            raise ValueError("Independent quota verification required")
        with self._state() as c:
            return c.execute("DELETE FROM bridge_retry WHERE request_id=? AND paused_reason IS NOT NULL",
                             (request_id,)).rowcount == 1

    async def start(self):
        if not self._enabled or getattr(self, "_recovery", None):
            return
        self._recovery = asyncio.create_task(self._recover())

    async def close(self):
        tasks = list(self._tasks)
        if getattr(self, "_recovery", None):
            tasks.append(self._recovery)
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _recover(self):
        while True:
            try:
                with self._state() as c:
                    rows = c.execute("SELECT * FROM bridge_pending WHERE status IN ('pending','accepted')").fetchall()
                for row in rows:
                    rid = row["request_id"]
                    if self._inflight >= _MAX_INFLIGHT:
                        break
                    if rid in self._active_ids or not self._ready(rid):
                        continue
                    self._inflight += 1
                    self._active_ids.add(rid)
                    t = asyncio.create_task(self._send_and_log(json.loads(row["payload"]), row["alert_type"], rid))
                    self._tasks.add(t)
                    t.add_done_callback(self._tasks.discard)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("[ENLIL] Recovery unavailable: %s", type(exc).__name__)
            await asyncio.sleep(5)

    def _get_sync(self, request_id):
        import urllib.error
        req = urllib.request.Request(self._base_url + "/bridge/requests/" + request_id,
                                     headers={"X-Api-Key": self._api_key})
        try:
            with urllib.request.urlopen(req, timeout=_TIMEOUT_S) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return {"status": "not_found"}
            if exc.code == 429:
                raise _rate_limit(exc) from None
            raise

    async def _send_and_log(self, payload, alert_type, request_id):
        try:
            if not self._enabled or not self._ready(request_id):
                return
            loop = asyncio.get_running_loop()
            result = await loop.run_in_executor(None, self._get_sync, request_id)
            with self._state() as c:
                row = c.execute("SELECT status FROM bridge_pending WHERE request_id=?", (request_id,)).fetchone()
            if result.get("status") == "not_found":
                if row and row["status"] == "accepted":
                    logger.error("[ENLIL] Accepted request missing: %s; no resubmission", request_id)
                    return
                result = await self._post(payload, request_id)
            if not isinstance(result, dict) or not result:
                logger.warning("[ENLIL] Sin respuesta válida para alerta tipo=%s request_id=%s", alert_type, request_id)
                return
            state = result.get("status")
            terminal = state in ("done", "failed", "interrupted")
            if state not in ("queued", "running", "done", "failed", "interrupted"):
                logger.warning("[ENLIL] Invalid response state request_id=%s", request_id)
                return
            with self._state() as c:
                c.execute("UPDATE bridge_pending SET status=?,result=? WHERE request_id=?",
                          ("done" if terminal else "accepted", json.dumps(result), request_id))
            if terminal:
                logger.info("[ENLIL] Decreto emitido — id=%s tipo=%s estado=%s request_id=%s",
                            result.get("decree_id", "?"), alert_type,
                            result.get("decree_status", state), request_id)
        except asyncio.CancelledError:
            raise
        except _BridgeRateLimit as exc:
            self._defer_rate_limit(request_id, exc)
        except Exception as exc:
            logger.warning("[ENLIL] Sin respuesta válida; recovery deferred request_id=%s: %s", request_id, type(exc).__name__)
        finally:
            self._inflight -= 1
            self._active_ids.discard(request_id)


def _confidence_to_severity(confidence: str) -> str:
    return {
        "CONFIRMED": "critical",
        "HIGH":      "high",
        "MEDIUM":    "medium",
        "LOW":       "low",
    }.get(confidence, "medium")
