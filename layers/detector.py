"""
AEGIS — Capa 3: Detección Multi-Agente
========================================
Detección 100% por comportamiento — nunca por firma.

DOS MECANISMOS SIMULTÁNEOS:
    Pasivo  — monitoriza contactos con señuelos de Capa 2 (campo de minas)
    Activo  — analiza patrones de reconocimiento y exploración en tiempo real

DETECCIÓN DE ATAQUE COORDINADO:
    Un solo actor explorando múltiples capas simultáneamente.
    Múltiples IPs con patrones sincronizados → coordinación.
    Velocidad de exploración anormal → automatización.

UMBRAL INVARIABLE:
    Detección < 1 segundo desde el primer indicador.

SALIDAS:
    → Capa 1 (twin): dispara salto atómico si se confirma intrusión
    → Capa 4 (lockdown): solicita cierre atómico
    → Capa 7 (forensics): entrega evidencia completa
"""

import asyncio
from contextvars import ContextVar
import logging
import secrets
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, asdict, field, replace
from datetime import datetime, timezone
from enum import Enum
from itertools import islice
from typing import Optional, Callable

logger = logging.getLogger("aegis.detector")

_MAX_PROFILES   = 5000   # máximo de IPs en memoria
_PROFILE_TTL_S  = 3600   # TTL de perfil inactivo (1 hora)
_EVICT_RATIO    = 0.2    # porcentaje a evictar cuando se llena
_HISTORY_LIMIT = 256
_HISTORY_TTL_S = 3600
_PROFILE_EVIDENCE_LIMIT = 32  # Above both distinct-evidence decision thresholds (3).
_DEDUP_LIMIT = 40_000
_SAMPLE_ITEMS = 16
_SAMPLE_CHARS = 256
_SAMPLE_NODES = 96


def _expire_history(entries, now):
    while entries and now - entries[0][0] >= _HISTORY_TTL_S:
        entries.popleft()


def _history_sample(detection):
    """Sample the local export only; defensive and forensic callbacks get the original."""
    remaining = _SAMPLE_NODES

    def sample(value, depth=0):
        nonlocal remaining
        remaining -= 1
        if isinstance(value, str):
            return value[:_SAMPLE_CHARS]
        if value is None or isinstance(value, (int, float, bool)):
            return value
        if depth >= 4:
            return None
        if isinstance(value, dict):
            result = {}
            for key, item in islice(value.items(), _SAMPLE_ITEMS):
                if remaining <= 0:
                    break
                result[str(key)[:_SAMPLE_CHARS]] = sample(item, depth + 1)
            return result
        if isinstance(value, (tuple, list)):
            result = []
            for item in islice(value, _SAMPLE_ITEMS):
                if remaining <= 0:
                    break
                result.append(sample(item, depth + 1))
            return result
        return None

    return replace(detection, source_ips=sample(detection.source_ips),
                   indicators=sample(detection.indicators), evidence=sample(detection.evidence))


# ─────────────────────────────────────────────
# ENUMS
# ─────────────────────────────────────────────

class DetectionType(str, Enum):
    MINE_CONTACT      = "MINE_CONTACT"       # pasivo: contacto con señuelo
    RECON_PATTERN     = "RECON_PATTERN"      # activo: patrón de reconocimiento
    EXPLORATION       = "EXPLORATION"        # activo: exploración sistemática
    COORDINATED       = "COORDINATED"        # múltiples vectores simultáneos
    AUTOMATED         = "AUTOMATED"          # velocidad anormal → bot/script


class ThreatConfidence(str, Enum):
    CONFIRMED  = "CONFIRMED"    # certeza total — señuelo tocado
    HIGH       = "HIGH"         # patrón claro de ataque
    MEDIUM     = "MEDIUM"       # comportamiento sospechoso
    LOW        = "LOW"          # anomalía leve


# ─────────────────────────────────────────────
# EVENTO DE DETECCIÓN
# ─────────────────────────────────────────────

@dataclass
class DetectionEvent:
    """Evento de detección generado por el sistema multi-agente."""
    detection_id:   str
    timestamp:      datetime
    detection_type: DetectionType
    confidence:     ThreatConfidence
    source_ips:     list            # una o más IPs involucradas
    indicators:     list            # lista de indicadores que dispararon la detección
    evidence:       dict            # evidencia completa para Capa 7
    action_required:str             # "JUMP" | "LOCKDOWN" | "ALERT" | "MONITOR"
    elapsed_ms:     float           # tiempo desde primer indicador hasta detección

    def to_dict(self) -> dict:
        """Convert the detection event to a serializable dictionary.

        Returns:
            dict: Detection event with ``datetime`` and ``Enum`` fields
                serialized to ISO-8601 strings and their ``.value``
                representations respectively.
        """
        d = asdict(self)
        d["timestamp"]       = self.timestamp.isoformat()
        d["detection_type"]  = self.detection_type.value
        d["confidence"]      = self.confidence.value
        return d


# ─────────────────────────────────────────────
# PERFIL DE IP — acumula comportamiento por IP
# ─────────────────────────────────────────────

@dataclass
class IPProfile:
    """Perfil de comportamiento acumulado para una IP."""
    ip:               str
    first_seen:       float          # monotonic timestamp
    last_seen:        float
    mine_contacts:    list           # contactos con señuelos
    probe_events:     list           # eventos del escudo (Capa 0.5)
    paths_touched:    set            # rutas/recursos explorados
    ports_touched:    set            # puertos contactados
    request_times:    deque          # timestamps de peticiones (ventana 60s)
    total_events:     int = 0
    path_times:       dict = field(default_factory=dict)  # ruta → última vez (reconocimiento)

    def __post_init__(self):
        if not isinstance(self.request_times, deque):
            self.request_times = deque(maxlen=500)
        if not isinstance(self.paths_touched, set):
            self.paths_touched = set(self.paths_touched)
        if not isinstance(self.ports_touched, set):
            self.ports_touched = set(self.ports_touched)

    def add_event(self, event_type: str, detail: str, port: int = 0,
                  count_path: bool = True):
        """Record a single network event and update the behavioral profile.

        Args:
            event_type: Source of the event (``"shield"``, ``"mine"``, …).
            detail: Path or resource identifier touched by this event.
            port: Network port involved; 0 if not applicable.
        """
        now = time.monotonic()
        self.last_seen = now
        self.request_times.append(now)
        self.total_events += 1
        # Saturating samples preserve >=3 for these rules, including slow
        # exploration. Do not age out or rotate the first distinct witnesses.
        if count_path:
            self.add_path(detail)
        if port and len(self.ports_touched) < _PROFILE_EVIDENCE_LIMIT:
            self.ports_touched.add(port)

    def add_path(self, path: str):
        """Record a path as exploration evidence (bounded)."""
        if path and len(self.paths_touched) < _PROFILE_EVIDENCE_LIMIT:
            self.paths_touched.add(path)
        if path:
            self.path_times.pop(path, None)
            self.path_times[path] = time.monotonic()
            while len(self.path_times) > _PROFILE_EVIDENCE_LIMIT:
                del self.path_times[next(iter(self.path_times))]

    def recent_paths(self, window: float) -> list:
        """Distinct paths seen in the last `window` seconds."""
        cutoff = time.monotonic() - window
        return [p for p, seen in self.path_times.items() if seen >= cutoff]

    # Una "tasa" no se puede medir con un solo dato. Sin este mínimo, una IP
    # vista por primera vez (elapsed ≈ 0, 1 sola petición) produce tasas
    # absurdas (p.ej. 45.000 req/s) por división entre un intervalo casi
    # nulo — no es automatización real, es un artefacto de medir con n=1.
    _MIN_EVENTS_FOR_RATE = 2

    def requests_per_second(self, window: float = 10.0) -> float:
        """Calculate the request rate for this IP over a sliding time window.

        Args:
            window: Time window in seconds to measure the rate over.

        Returns:
            float: Average requests per second within *window*, or 0.0 if
                fewer than _MIN_EVENTS_FOR_RATE requests have been observed
                (no hay base suficiente para estimar una tasa).
        """
        now    = time.monotonic()
        cutoff = now - window
        recent = sum(1 for t in self.request_times if t > cutoff)
        if recent < self._MIN_EVENTS_FOR_RATE:
            return 0.0
        # Sobre la ventana completa: con un intervalo observado de
        # milisegundos, la carga normal de una página parecía un bot.
        return recent / window

    def unique_paths(self) -> int:
        """Return the number of distinct paths this IP has touched.

        Returns:
            int: Count of unique paths or resources explored.
        """
        return len(self.paths_touched)

    def unique_ports(self) -> int:
        """Return the number of distinct ports this IP has contacted.

        Returns:
            int: Count of unique ports explored.
        """
        return len(self.ports_touched)

    def time_active_seconds(self) -> float:
        """Return seconds elapsed between the first and last recorded event.

        Returns:
            float: Duration of observed activity in seconds.
        """
        return self.last_seen - self.first_seen


# ─────────────────────────────────────────────
# AGENTE PASIVO — monitoriza señuelos de Capa 2
# ─────────────────────────────────────────────

class PassiveAgent:
    """
    Agente pasivo — receptor de eventos de Capa 2 (campo de minas).
    Cualquier contacto con un señuelo es detección CONFIRMADA inmediata.
    Sin análisis adicional necesario — un legítimo jamás toca un señuelo.
    """

    def __init__(self, on_detection: Callable):
        self._on_detection = on_detection
        self._contacts = deque(maxlen=_HISTORY_LIMIT)
        self._total_contacts = 0

    async def on_mine_contact(self, contact) -> Optional[DetectionEvent]:
        """
        Recibe un MineContact de Capa 2.
        Genera detección CONFIRMADA inmediatamente — umbral < 1s garantizado.
        """
        t0  = time.monotonic()
        ip  = contact.source_ip

        _expire_history(self._contacts, t0)
        self._contacts.append((t0, contact))
        self._total_contacts += 1

        # Detección CONFIRMADA — señuelo tocado = intruso detectado
        detection = DetectionEvent(
            detection_id   = secrets.token_hex(6).upper(),
            timestamp      = datetime.now(timezone.utc),
            detection_type = DetectionType.MINE_CONTACT,
            confidence     = ThreatConfidence.CONFIRMED,
            source_ips     = [ip],
            indicators     = [
                f"Señuelo tocado: {contact.mine_type.value} '{contact.mine_name}'",
                f"Severidad del señuelo: {contact.severity}",
                f"Método: {contact.method}",
            ],
            evidence       = {
                "contact_id":   contact.contact_id,
                "mine_id":      contact.mine_id,
                "mine_type":    contact.mine_type,
                "severity":     contact.severity,
                "fingerprint":  contact.fingerprint,
                "payload_hex":  contact.payload.hex(),
            },
            action_required = "JUMP",   # señuelo tocado → salto inmediato
            elapsed_ms      = (time.monotonic() - t0) * 1000,
        )

        logger.warning(
            f"[DETECT.PASIVO] ⚡ DETECCIÓN CONFIRMADA — "
            f"id={detection.detection_id} "
            f"ip={ip} señuelo='{contact.mine_name}' "
            f"elapsed={detection.elapsed_ms:.2f}ms"
        )

        await self._on_detection(detection)
        return detection

    def contacts_from_ip(self, ip: str) -> list:
        """Return retained mine-contact events originating from a specific IP.

        Args:
            ip: Source IP address to filter contacts by.

        Returns:
            list: Contact records whose ``source_ip`` matches *ip*.
        """
        _expire_history(self._contacts, time.monotonic())
        return [c for _, c in self._contacts if c.source_ip == ip]

    def total_contacts(self) -> int:
        """Return the total number of mine contacts recorded.

        Returns:
            int: Count of all mine-contact events across all IPs.
        """
        return self._total_contacts


# ─────────────────────────────────────────────
# AGENTE ACTIVO — analiza patrones de comportamiento
# ─────────────────────────────────────────────

class ActiveAgent:
    """
    Agente activo — analiza patrones de reconocimiento y exploración.
    Detecta comportamiento anómalo sin necesidad de que toque un señuelo.

    PATRONES QUE DETECTA:
        Reconocimiento  — exploración sistemática de rutas/puertos
        Automatización  — velocidad de peticiones imposible para humano
        Coordinación    — múltiples IPs con patrones sincronizados
    """

    # Umbrales de comportamiento — todos basados en observación, no en firmas
    RECON_PATHS_THRESHOLD     = 10     # ≥10 rutas distintas en 30s → reconocimiento
    RECON_WINDOW_S            = 30.0   # ventana deslizante: navegar antes no lo evita
    EXPLORATION_PORTS_THRESHOLD = 3    # ≥3 puertos distintos → exploración
    # ≥200 peticiones en 5s. Con 5 req/s, leer dos páginas bloqueaba al visitante.
    AUTOMATION_RPS_THRESHOLD  = 40.0
    COORDINATION_SYNC_WINDOW  = 2.0    # IPs sincronizadas en ventana de 2s
    COORDINATION_MIN_IPS      = 2      # mínimo 2 IPs para considerar coordinación

    def __init__(self, on_detection: Callable):
        self._on_detection  = on_detection
        self._profiles:     dict  = {}   # ip → IPProfile
        self._total_detections = 0
        self._event_times:  deque = deque(maxlen=1000)  # (timestamp, ip) globales

    def _get_profile(self, ip: str) -> IPProfile:
        if len(self._profiles) >= _MAX_PROFILES and ip not in self._profiles:
            self._evict_old_profiles()
        if ip not in self._profiles:
            now = time.monotonic()
            self._profiles[ip] = IPProfile(
                ip             = ip,
                first_seen     = now,
                last_seen      = now,
                mine_contacts  = [],
                probe_events   = [],
                paths_touched  = set(),
                ports_touched  = set(),
                request_times  = deque(maxlen=500),
            )
        return self._profiles[ip]

    async def register_event(
        self,
        ip: str,
        port: int,
        path: str,
        source: str = "shield",  # "shield" | "mine" | "network"
        count_path: bool = True
    ) -> Optional[DetectionEvent]:
        """
        Registra un evento de comportamiento y evalúa si hay patrón anómalo.
        Retorna DetectionEvent si se detecta algo, None si todo normal.
        """
        t0      = time.monotonic()
        profile = self._get_profile(ip)
        profile.add_event(source, path, port, count_path)
        self._event_times.append((t0, ip))

        # Evaluar patrones en orden de severidad
        detection = (
            await self._check_automation(profile, t0)      or
            await self._check_recon(profile, t0)           or
            await self._check_exploration(profile, t0)     or
            await self._check_coordination(ip, t0)
        )

        return detection

    async def register_failed_path(
        self, ip: str, path: str
    ) -> Optional[DetectionEvent]:
        """A path that answered 4xx: exploration evidence, not a new request."""
        t0      = time.monotonic()
        profile = self._get_profile(ip)
        profile.add_path(path)
        return await self._check_recon(profile, t0)

    async def _check_recon(
        self, profile: IPProfile, t0: float
    ) -> Optional[DetectionEvent]:
        """Reconocimiento: exploración sistemática de múltiples rutas."""
        recent = profile.recent_paths(self.RECON_WINDOW_S)
        if len(recent) < self.RECON_PATHS_THRESHOLD:
            return None

        detection = DetectionEvent(
            detection_id   = secrets.token_hex(6).upper(),
            timestamp      = datetime.now(timezone.utc),
            detection_type = DetectionType.RECON_PATTERN,
            confidence     = ThreatConfidence.HIGH,
            source_ips     = [profile.ip],
            indicators     = [
                f"{len(recent)} rutas distintas exploradas en {self.RECON_WINDOW_S:.0f}s",
                f"Rutas: {recent[:5]}",
                f"Total eventos: {profile.total_events}",
            ],
            evidence       = {
                "paths_touched":     list(profile.paths_touched),
                "time_active_s":     profile.time_active_seconds(),
                "total_events":      profile.total_events,
            },
            action_required = "LOCKDOWN",
            elapsed_ms      = (time.monotonic() - t0) * 1000,
        )
        await self._emit(detection)
        return detection

    async def _check_exploration(
        self, profile: IPProfile, t0: float
    ) -> Optional[DetectionEvent]:
        """Exploración: múltiples puertos distintos contactados."""
        if profile.unique_ports() < self.EXPLORATION_PORTS_THRESHOLD:
            return None

        detection = DetectionEvent(
            detection_id   = secrets.token_hex(6).upper(),
            timestamp      = datetime.now(timezone.utc),
            detection_type = DetectionType.EXPLORATION,
            confidence     = ThreatConfidence.HIGH,
            source_ips     = [profile.ip],
            indicators     = [
                f"{profile.unique_ports()} puertos distintos explorados",
                f"Puertos: {sorted(profile.ports_touched)}",
                f"Tiempo activo: {profile.time_active_seconds():.1f}s",
            ],
            evidence       = {
                "ports_touched":  sorted(profile.ports_touched),
                "time_active_s":  profile.time_active_seconds(),
                "total_events":   profile.total_events,
            },
            action_required = "LOCKDOWN",
            elapsed_ms      = (time.monotonic() - t0) * 1000,
        )
        await self._emit(detection)
        return detection

    async def _check_automation(
        self, profile: IPProfile, t0: float
    ) -> Optional[DetectionEvent]:
        """Automatización: velocidad de peticiones imposible para un humano."""
        rps = profile.requests_per_second(window=5.0)
        if rps < self.AUTOMATION_RPS_THRESHOLD:
            return None

        detection = DetectionEvent(
            detection_id   = secrets.token_hex(6).upper(),
            timestamp      = datetime.now(timezone.utc),
            detection_type = DetectionType.AUTOMATED,
            confidence     = ThreatConfidence.HIGH,
            source_ips     = [profile.ip],
            indicators     = [
                f"Velocidad: {rps:.1f} req/s — umbral humano superado ({self.AUTOMATION_RPS_THRESHOLD} req/s)",
                f"Total eventos en ventana: {profile.total_events}",
            ],
            evidence       = {
                "requests_per_second": rps,
                "threshold":           self.AUTOMATION_RPS_THRESHOLD,
                "total_events":        profile.total_events,
            },
            action_required = "LOCKDOWN",
            elapsed_ms      = (time.monotonic() - t0) * 1000,
        )
        await self._emit(detection)
        return detection

    async def _check_coordination(
        self, current_ip: str, t0: float
    ) -> Optional[DetectionEvent]:
        """
        Coordinación: múltiples IPs distintas activas en la misma ventana temporal.
        Sugiere ataque distribuido coordinado.
        """
        window  = self.COORDINATION_SYNC_WINDOW
        cutoff  = t0 - window
        # IPs distintas activas en la ventana
        active_ips = set(
            ip for ts, ip in self._event_times
            if ts > cutoff and ip != current_ip
        )
        active_ips.add(current_ip)

        if len(active_ips) < self.COORDINATION_MIN_IPS:
            return None

        # Solo generar detección si hay al menos 2 IPs distintas con múltiples eventos
        multi_event_ips = [
            ip for ip in active_ips
            if ip in self._profiles and self._profiles[ip].total_events >= 2
        ]
        if len(multi_event_ips) < self.COORDINATION_MIN_IPS:
            return None

        detection = DetectionEvent(
            detection_id   = secrets.token_hex(6).upper(),
            timestamp      = datetime.now(timezone.utc),
            detection_type = DetectionType.COORDINATED,
            confidence     = ThreatConfidence.HIGH,
            source_ips     = list(active_ips),
            indicators     = [
                f"{len(active_ips)} IPs distintas activas en ventana de {window}s",
                f"IPs: {list(active_ips)}",
                "Coincidencia temporal entre perfiles; coordinación no corroborada",
            ],
            evidence       = {
                "active_ips":    list(active_ips),
                "window_s":      window,
                "profiles":      {
                    ip: {
                        "total_events": self._profiles[ip].total_events,
                        "paths":        list(self._profiles[ip].paths_touched)[:3],
                    }
                    for ip in active_ips if ip in self._profiles
                },
            },
            action_required = "ALERT",
            elapsed_ms      = (time.monotonic() - t0) * 1000,
        )
        await self._emit(detection)
        return detection

    async def _emit(self, detection: DetectionEvent):
        self._total_detections += 1
        if detection.detection_type != DetectionType.COORDINATED or detection.action_required != "ALERT":
            logger.warning(
                f"[DETECT.ACTIVO] ⚡ {detection.detection_type.value} — "
                f"id={detection.detection_id} "
                f"confianza={detection.confidence.value} "
                f"ips={detection.source_ips} "
                f"acción={detection.action_required} "
                f"elapsed={detection.elapsed_ms:.2f}ms"
            )
        await self._on_detection(detection)

    def _evict_old_profiles(self):
        """Elimina los perfiles más viejos cuando se supera _MAX_PROFILES.
        También limpia perfiles con TTL expirado.
        """
        now = time.monotonic()
        # 1. Eliminar perfiles con TTL expirado
        expired = [
            ip for ip, p in self._profiles.items()
            if now - p.last_seen > _PROFILE_TTL_S
        ]
        for ip in expired:
            del self._profiles[ip]
        if expired:
            logger.debug(f"[DETECTOR] Evictados {len(expired)} perfiles TTL expirado")

        # 2. Si sigue lleno, evictar los más viejos por last_seen
        if len(self._profiles) >= _MAX_PROFILES:
            n_evict = max(1, int(_MAX_PROFILES * _EVICT_RATIO))
            oldest  = sorted(self._profiles.items(),
                             key=lambda x: x[1].last_seen)[:n_evict]
            for ip, _ in oldest:
                del self._profiles[ip]
            logger.warning(
                f"[DETECTOR] Evictados {n_evict} perfiles más viejos — "
                f"perfiles activos={len(self._profiles)}"
            )

    def get_profile(self, ip: str) -> Optional[IPProfile]:
        """Return the behavioral profile for an IP, or None if not tracked.

        Args:
            ip: IP address to look up.

        Returns:
            IPProfile if the IP has been observed, ``None`` otherwise.
        """
        return self._profiles.get(ip)

    def total_detections(self) -> int:
        """Return the total number of detections emitted by the active agent.

        Returns:
            int: Count of ``DetectionEvent`` objects generated.
        """
        return self._total_detections

    def active_ips(self) -> list:
        """Return all IP addresses currently tracked in behavioral profiles.

        Returns:
            list[str]: Tracked IP address strings.
        """
        return list(self._profiles.keys())


# ─────────────────────────────────────────────
# FACHADA PRINCIPAL — AegisDetector
# ─────────────────────────────────────────────

class AegisDetector:
    """
    Fachada de Capa 3 — Detección Multi-Agente.
    Orquesta agente pasivo y activo simultáneamente.

    INTEGRACIÓN CON OTRAS CAPAS:
        Capa 0.5 (shield)  → register_shield_probe()
        Capa 2 (minefield) → register_mine_contact()  [callback directo]
        Capa 1 (twin)      → callback on_jump_required
        Capa 4 (lockdown)  → callback on_lockdown_required
        Capa 7 (forensics) → callback on_forensic_evidence

    Uso:
        detector = AegisDetector()
        detector.register_jump_callback(twin_chain.trigger_jump)
        detector.register_lockdown_callback(lockdown.execute)
        detector.register_forensic_callback(forensics.ingest)

        # Conectar a Capa 2:
        minefield.register_detection_callback(detector.on_mine_contact)

        # Registrar eventos de Capa 0.5:
        detector.register_shield_probe(probe_event)
    """

    def __init__(self):
        self._passive = PassiveAgent(on_detection=self._handle_detection)
        self._active  = ActiveAgent(on_detection=self._handle_detection)

        self._detections = deque(maxlen=_HISTORY_LIMIT)
        self._total_detections = 0
        self._callbacks_jump:      list  = []   # → Capa 1
        self._callbacks_lockdown:  list  = []   # → Capa 4
        self._callbacks_alert:     list  = []   # → operador, sin contención
        self._callbacks_forensic:  list  = []   # → Capa 7

        # Deduplicación — evitar cascada de detecciones por el mismo evento
        self._recent_detection_ips = OrderedDict()  # (ip, confianza, contención) → último evento
        self._dedup_overflow = 0
        self._DEDUP_WINDOW = 5.0   # segundos — una detección por IP cada 5s máximo

        self._event_semaphore = asyncio.Semaphore(500)
        self._deferred_evidence = ContextVar("aegis_detector_evidence", default=None)
        self._total_events_discarded = 0

        logger.info(
            "[AEGIS.Detector] Capa 3 inicializada — "
            "agente pasivo (minas) + agente activo (patrones) activos"
        )

    # ── Registro de callbacks hacia otras capas ───────────────────────────────

    def register_jump_callback(self, cb: Callable):
        """Register a callback to trigger an atomic jump (Layer 1).

        Called immediately when a CONFIRMED intrusion is detected
        (i.e. a honeypot mine was touched).

        Args:
            cb: Async or sync callable that accepts a ``DetectionEvent``.
        """
        self._callbacks_jump.append(cb)

    def register_lockdown_callback(self, cb: Callable):
        """Register a callback to request an atomic lockdown (Layer 4).

        Called when a HIGH-confidence behavioral threat is detected
        (reconnaissance, port sweep, or automation).

        Args:
            cb: Async or sync callable that accepts a ``DetectionEvent``.
        """
        self._callbacks_lockdown.append(cb)

    def register_forensic_callback(self, cb: Callable):
        """Register a callback to receive full forensic evidence (Layer 7).

        Called for every detection regardless of action required.

        Args:
            cb: Async or sync callable that accepts a ``DetectionEvent``.
        """
        self._callbacks_forensic.append(cb)

    def register_alert_callback(self, cb: Callable):
        """Register a callback for every alert-only event, including repeated events."""
        self._callbacks_alert.append(cb)

    # ── Puntos de entrada desde otras capas ──────────────────────────────────

    async def on_mine_contact(self, contact):
        """
        Callback para Capa 2 (minefield).
        Contacto con señuelo → detección CONFIRMADA inmediata.
        El agente activo registra el evento para correlación de patrones
        pero SIN generar detección propia — el pasivo ya la emitió.
        """
        # Agente pasivo: detección CONFIRMED inmediata
        await self._passive.on_mine_contact(contact)

        # Agente activo: solo acumular en perfil, sin evaluar patrones
        # Evita doble detección — CONFIRMED tiene prioridad y es suficiente
        profile = self._active._get_profile(contact.source_ip)
        profile.add_event("mine", contact.mine_name, contact.source_port)

    async def register_shield_probe(self, probe_event):
        """Register a network probe event from Layer 0.5 (shield).

        Feeds the event to the active agent for behavioral pattern analysis.
        Silently discarded when the internal semaphore is saturated.

        Args:
            probe_event: Shield probe event containing ``source_ip``,
                ``target_port`` and related connection metadata.
        """
        await self._register_active_event(ip=probe_event.source_ip, port=probe_event.target_port,
                                          path=str(probe_event.target_port), source="shield")

    async def register_network_event(self, ip: str, port: int, path: str = "",
                                     count_path: bool = True):
        """Register a raw network event from network-level monitoring.

        Args:
            ip: Source IP address of the event.
            port: Destination port that was contacted.
            path: Optional URL path or resource identifier.
        """
        await self._register_active_event(ip=ip, port=port, path=path,
                                          count_path=count_path)

    async def register_response(self, ip: str, port: int, path: str, status: int):
        """Count a proxied path as exploration only when it failed with 4xx."""
        # 401 es la petición de contraseña, no una exploración: un navegador la
        # recibe en varios recursos antes de que el usuario entre.
        if not 400 <= status < 500 or status == 401:
            return
        # Los navegadores piden estos iconos solos, existan o no.
        # Los buscadores y agentes preguntan además por estos ficheros de cortesía.
        if (path == "/favicon.ico" or path == "/robots.txt" or path.startswith(
                ("/apple-touch-icon", "/.well-known/", "/sitemap"))):
            return
        await self._register_active_event(
            self._active.register_failed_path, ip=ip, path=path)

    async def _register_active_event(self, handler=None, **event):
        if self._event_semaphore.locked():
            self._total_events_discarded += 1
            return
        evidence = []
        token = self._deferred_evidence.set(evidence)
        try:
            async with self._event_semaphore:
                await (handler or self._active.register_event)(**event)
        finally:
            self._deferred_evidence.reset(token)
        # Disk acknowledgement must not hold a detector admission slot.
        for detection, alert_only in evidence:
            await self._dispatch_evidence(detection, alert_only)

    # ── Dispatcher interno ────────────────────────────────────────────────────

    async def _handle_detection(self, detection: DetectionEvent):
        """
        Recibe detección de cualquier agente y la despacha a las capas correctas.
        Deduplicación por IP, confianza y decisión de contención:
          - CONFIRMED (señuelo tocado): ventana corta 0.1s — casi nunca duplica
          - Resto: ventana normal 5s — evita cascadas de patrones
        """
        now    = time.monotonic()
        window = 0.1 if detection.confidence == ThreatConfidence.CONFIRMED else self._DEDUP_WINDOW
        self._expire_dedup(now)
        alert_only = detection.action_required == "ALERT"
        # Una alerta sin contención no debe silenciar evidencia posterior
        # que sí solicite contención, aunque tenga la misma confianza e IP.
        containment = detection.action_required in ("JUMP", "LOCKDOWN")
        keys = [(ip, detection.confidence, containment) for ip in detection.source_ips]
        for key in keys:
            last = self._recent_detection_ips.get(key, 0)
            if now - last < window:
                logger.debug(f"[DETECT] Deduplicando {detection.confidence} para IP {key[0]}")
                if alert_only:
                    await self._dispatch_alert(detection)
                return
        for key in keys:
            if key in self._recent_detection_ips or len(self._recent_detection_ips) < _DEDUP_LIMIT:
                self._recent_detection_ips[key] = now
                self._recent_detection_ips.move_to_end(key)
            else:
                # Capacity pressure must not suppress new defensive evidence.
                self._dedup_overflow += 1

        self._total_detections += 1
        _expire_history(self._detections, now)
        self._detections.append((now, _history_sample(detection)))

        # Despachar según acción requerida
        if detection.action_required == "JUMP":
            await self._dispatch_jump(detection)
        elif detection.action_required == "LOCKDOWN":
            await self._dispatch_lockdown(detection)

        deferred = self._deferred_evidence.get()
        if deferred is not None:
            deferred.append((detection, alert_only))
        else:
            await self._dispatch_evidence(detection, alert_only)

    async def _dispatch_evidence(self, detection, alert_only):
        await self._dispatch_forensic(detection)
        if alert_only:
            await self._dispatch_alert(detection)

    def _expire_dedup(self, now):
        entries = self._recent_detection_ips
        # Keep the original per-event 0.1/5 s checks. Only remove keys that can
        # no longer suppress any event, irrespective of their confidence.
        while entries and now - next(iter(entries.values())) >= self._DEDUP_WINDOW:
            entries.popitem(last=False)

    async def _dispatch_alert(self, detection: DetectionEvent):
        for callback in self._callbacks_alert:
            try:
                if asyncio.iscoroutinefunction(callback):
                    await callback(detection)
                else:
                    callback(detection)
            except Exception as exc:
                logger.error("[DETECT] Error en callback de alerta: %s", type(exc).__name__)

    async def _dispatch_jump(self, detection: DetectionEvent):
        """Dispara salto atómico en Capa 1."""
        for cb in self._callbacks_jump:
            try:
                if asyncio.iscoroutinefunction(cb):
                    await cb(detection)
                else:
                    cb(detection)
            except Exception as e:
                logger.error(f"[DETECT] Error en callback de salto: {e}")

    async def _dispatch_lockdown(self, detection: DetectionEvent):
        """Solicita cierre atómico a Capa 4."""
        for cb in self._callbacks_lockdown:
            try:
                if asyncio.iscoroutinefunction(cb):
                    await cb(detection)
                else:
                    cb(detection)
            except Exception as e:
                logger.error(f"[DETECT] Error en callback de lockdown: {e}")

    async def _dispatch_forensic(self, detection: DetectionEvent):
        """Entrega evidencia a Capa 7."""
        for cb in self._callbacks_forensic:
            try:
                if asyncio.iscoroutinefunction(cb):
                    await cb(detection)
                else:
                    cb(detection)
            except Exception as e:
                logger.error(f"[DETECT] Error en callback forense: {e}")

    # ── Consultas ─────────────────────────────────────────────────────────────

    def total_detections(self) -> int:
        """Return the total number of detections recorded by the detector.

        Returns:
            int: Combined count of passive (mine) and active (pattern) detections.
        """
        return self._total_detections

    def get_detection_log(self) -> list:
        """Export the retained diagnostic samples; live forensic evidence is separate."""
        _expire_history(self._detections, time.monotonic())
        return [d.to_dict() for _, d in self._detections]

    def get_profile(self, ip: str) -> Optional[IPProfile]:
        """Perfil de comportamiento de una IP específica."""
        return self._active.get_profile(ip)

    def active_ips(self) -> list:
        """Return all IPs currently tracked by the active agent.

        Returns:
            list[str]: IP addresses with active behavioral profiles.
        """
        return self._active.active_ips()

    def get_rate_limit_stats(self) -> dict:
        """Return rate-limiting statistics for event ingestion.

        Returns:
            dict: Stats with keys ``semaphore_limit``, ``events_discarded``,
                and ``currently_processing``.
        """
        return {
            "semaphore_limit":        self._event_semaphore._value,
            "events_discarded":       self._total_events_discarded,
            "currently_processing":   500 - self._event_semaphore._value,
        }

    def status(self) -> dict:
        """Return a comprehensive status snapshot of the detector.

        Returns:
            dict: Counts of detections, passive contacts, active detections,
                tracked IPs, registered callbacks, and rate-limit stats.
        """
        return {
            "total_detections":  self.total_detections(),
            "passive_contacts":  self._passive.total_contacts(),
            "active_detections": self._active.total_detections(),
            "active_ips":        len(self.active_ips()),
            "callbacks_jump":    len(self._callbacks_jump),
            "callbacks_lockdown":len(self._callbacks_lockdown),
            "callbacks_forensic":len(self._callbacks_forensic),
            "rate_limit":        self.get_rate_limit_stats(),
            "dedup_overflow":    self._dedup_overflow,
        }
