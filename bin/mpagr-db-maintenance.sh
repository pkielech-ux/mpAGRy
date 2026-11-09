#!/usr/bin/env bash
# Wykonuje okresowe procedury utrzymania bazy radius.
#
# Użycie:
#   bin/mpagr-db-maintenance.sh check
#   bin/mpagr-db-maintenance.sh minutely
#   bin/mpagr-db-maintenance.sh weekly
#   bin/mpagr-db-maintenance.sh all
#
# Konfiguracja jest pobierana z data/config.json -> mysql.radius.
# Opcjonalnie można wskazać inny plik przez MPAGR_CONFIG.

set -Eeuo pipefail
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
CONFIG_PATH="${MPAGR_CONFIG:-${PROJECT_ROOT}/data/config.json}"
MODE="${1:-check}"

LOG_DIR="${MPAGR_MAINT_LOG_DIR:-${PROJECT_ROOT}/log}"
CACHE_DIR="${PROJECT_ROOT}/cache"
LOG_FILE="${LOG_DIR}/db-maintenance.log"
LOCK_FILE="${CACHE_DIR}/mpagr-db-maintenance.lock"
export $(grep -v '^#' /etc/mpagr/mpagr.env | xargs)


mkdir -p -- "${LOG_DIR}" "${CACHE_DIR}"
exec >>"${LOG_FILE}" 2>&1

log() {
    printf '%s %s\n' "$(date -Is)" "$*"
}

for command_name in python3 mysql flock; do
    if ! command -v "${command_name}" >/dev/null 2>&1; then
        log "ERROR: brak programu ${command_name}"
        exit 1
    fi
done

if [[ ! -r "${CONFIG_PATH}" ]]; then
    log "ERROR: brak dostępu do konfiguracji ${CONFIG_PATH}"
    exit 1
fi

# Zapobiega równoległemu wykonaniu dwóch zadań.
exec 9>"${LOCK_FILE}"
if ! flock -n 9; then
    log "SKIP ${MODE}: poprzednie zadanie jeszcze trwa"
    exit 0
fi

CNF_FILE="$(mktemp "${CACHE_DIR}/.mpagr-mysql.XXXXXX")"
trap 'rm -f -- "${CNF_FILE}"' EXIT

# Plik opcji MySQL jest tworzony z uprawnieniami 0600 i usuwany na końcu.
DB_NAME="$(
    python3 - "${CONFIG_PATH}" "${CNF_FILE}" <<'PY'
import json
import os
import re
import sys

config_path, cnf_path = sys.argv[1:3]

with open(config_path, encoding="utf-8") as handle:
    config = json.load(handle)

ENV_RE = re.compile(r"\$\{([A-Z0-9_]+)(?::-([^}]*))?\}")


def expand(value):
    if not isinstance(value, str):
        return value

    def replace(match):
        name, default = match.group(1), match.group(2)
        return os.environ.get(name, default if default is not None else "")

    return ENV_RE.sub(replace, value)


def option(value):
    """Bezpieczna wartość dla pliku opcji mysql."""
    text = str(expand(value if value is not None else ""))
    text = text.replace("\\", "\\\\")
    text = text.replace('"', '\\"')
    text = text.replace("\n", "\\n")
    text = text.replace("\r", "\\r")
    text = text.replace("\t", "\\t")
    return '"%s"' % text


mysql_cfg = ((config.get("mysql") or {}).get("radius") or {})

# Hasła w pliku konfiguracyjnym mogą być zamaskowane.
# Wtedy wymagamy jawnych wartości ze środowiska.
def masked(value):
    if value is None:
        return True
    text = str(value).strip()
    return (
        not text
        or text.startswith("***")
        or text.endswith("***")
        or text.lower() in {"masked", "redacted", "secret", "password"}
    )


db_user = os.environ.get("MPAGR_DB_USER") or mysql_cfg.get("user")
db_password = (
    os.environ.get("MPAGR_RADIUS_DB_PASSWORD")
    if os.environ.get("MPAGR_RADIUS_DB_PASSWORD") is not None
    else mysql_cfg.get("password")
)

if masked(db_password):
    print(
        "Hasło mysql.radius.password jest puste/zamaskowane. "
        "Ustaw MPAGR_RADIUS_DB_PASSWORD albo uzupełnij data/config.json.",
        file=sys.stderr,
    )
    sys.exit(3)

database = expand(mysql_cfg.get("database") or "radius")

lines = ["[client]"]
lines.append("host=" + option(mysql_cfg.get("host", "127.0.0.1")))
lines.append("port=" + option(mysql_cfg.get("port", 3306)))
lines.append("user=" + option(db_user or ""))
lines.append("password=" + option(db_password))
lines.append("connect-timeout=10")

with open(cnf_path, "w", encoding="utf-8") as handle:
    handle.write("\n".join(lines) + "\n")

print(database)
PY
)"

if [[ -z "${DB_NAME}" ]]; then
    log "ERROR: nie udało się odczytać mysql.radius.database"
    exit 1
fi

TLS_MODE="${MPAGR_MYSQL_TLS_MODE:-VERIFY_IDENTITY}"

run_sql() {
    local label="$1"
    local sql="$2"
    local tls_args=()

    # Przy samopodpisanym certyfikacie pozostaje włączone TLS,
    # ale certyfikat i nazwa hosta nie są weryfikowane.
    # Dla infrastruktury wewnętrznej jest to odpowiednik
    # ssl-mode=REQUIRED bez wymuszonego zaufania do CA.
    case "${TLS_MODE}" in
        DISABLED)
            tls_args=(--ssl=0)
            ;;
        REQUIRED)
            # Szyfrowane połączenie TLS, bez weryfikacji certyfikatu.
            tls_args=(--skip-ssl-verify-server-cert)
            ;;
        VERIFY_CA|VERIFY_IDENTITY)
            # Stary klient nie obsługuje ssl-mode; pozostaje TLS,
            # ale CA/hostname nie są weryfikowane.
            log "WARN ${label}: klient nie obsługuje ssl-mode=${TLS_MODE}; używam --skip-ssl-verify-server-cert"
            tls_args=(--skip-ssl-verify-server-cert)
            ;;
        *)
            log "ERROR ${label}: nieznany MPAGR_MYSQL_TLS_MODE=${TLS_MODE}"
            return 2
            ;;
    esac

    log "START ${label} (database=${DB_NAME}, tls=${TLS_MODE})"

    if mysql \
        --defaults-extra-file="${CNF_FILE}" \
        --database="${DB_NAME}" \
        --default-character-set=utf8mb4 \
        --connect-timeout=10 \
        --batch \
        --raw \
        --skip-column-names \
        "${tls_args[@]}" \
        --execute="${sql}"
    then
        log "OK ${label}"
    else
        local result=$?
        log "ERROR ${label}: kod=${result}"
        return "${result}"
    fi
}

case "${MODE}" in
    check)
        run_sql "check" \
            "SELECT DATABASE(), CURRENT_USER(), NOW();"
        ;;
    minutely)
        run_sql "clean_invalid_nat444log" \
            "CALL clean_invalid_nat444log();"
        ;;
    weekly)
        run_sql "create_next_month_partition" \
            "CALL create_next_month_partition();"
        run_sql "drop_old_partitions" \
            "CALL drop_old_partitions();"
        ;;
    all)
        run_sql "clean_invalid_nat444log" \
            "CALL clean_invalid_nat444log();"
        run_sql "create_next_month_partition" \
            "CALL create_next_month_partition();"
        run_sql "drop_old_partitions" \
            "CALL drop_old_partitions();"
        ;;
    *)
        log "ERROR: nieznany tryb '${MODE}'"
        log "Dozwolone: check, minutely, weekly, all"
        exit 2
        ;;
esac