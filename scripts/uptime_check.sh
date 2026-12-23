#!/bin/bash
# Monitorización local cada 5 min — avisa por Telegram si algo falla.
# Token y chat se leen de aegis.env (no se guardan en el repositorio).
ENV_FILE="${ENV_FILE:-/root/aegis/aegis.env}"
ALERT_FILE="${ALERT_FILE:-/tmp/aegis_uptime_alerted}"
EVIDENCE_DB="${EVIDENCE_DB:-/root/aegis/state/incidents/evidence.sqlite3}"
EVIDENCE_WARN_BYTES="${EVIDENCE_WARN_BYTES:-209715200}"   # el archivo se detiene a 256 MiB

env_value() { sed -n "s/^$1=//p" "$ENV_FILE" 2>/dev/null | tr -d '"\r' | tail -1; }

send_tg() {
  if [ -n "${DRY_RUN:-}" ]; then printf 'DRY_RUN:\n%s\n' "$1"; return 0; fi
  local token chat
  token="$(env_value AEGIS_TG_TOKEN)"; chat="$(env_value AEGIS_TG_CHAT)"
  if [ -z "$token" ] || [ -z "$chat" ]; then
    logger -t aegis-uptime "sin token o chat de Telegram: aviso no enviado"; return 1
  fi
  curl -s --max-time 15 -X POST "https://api.telegram.org/bot${token}/sendMessage" \
    --data-urlencode "chat_id=$chat" --data-urlencode "text=$1" | grep -q '"ok":true' \
    || { logger -t aegis-uptime "Telegram rechazó el aviso"; return 1; }
}

DOWN=()    # texto del aviso
KEYS=""    # qué falla; se vuelve a avisar si cambia

check() {
  local name="$1" url="$2" code
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$url")
  if [ "$code" != "200" ]; then
    DOWN+=("$name (HTTP $code)"); KEYS+="$name;"
  fi
}

check "AEGIS web"      "${URL_WEB:-https://aegis-pq.com}"
check "AEGIS servicio" "${URL_AEGIS:-http://127.0.0.1:8081/health}"
check "ENLIL"          "${URL_ENLIL:-https://enlil-council.com/dashboard}"

size=$(stat -c %s "$EVIDENCE_DB" 2>/dev/null || echo 0)
if [ "$size" -gt "$EVIDENCE_WARN_BYTES" ]; then
  DOWN+=("Archivo forense casi lleno: $((size / 1048576)) de 256 MiB"); KEYS+="evidencia;"
fi

if [ ${#DOWN[@]} -eq 0 ]; then
  rm -f "$ALERT_FILE"
  exit 0
fi

[ "$(cat "$ALERT_FILE" 2>/dev/null)" = "$KEYS" ] && exit 0
MSG=$'🚨 ALERTA AEGIS/ENLIL\n'
for s in "${DOWN[@]}"; do MSG+=$'\n• '"$s"; done
MSG+=$'\n\n'"$(date '+%Y-%m-%d %H:%M %Z')"
send_tg "$MSG" && printf '%s' "$KEYS" > "$ALERT_FILE"
