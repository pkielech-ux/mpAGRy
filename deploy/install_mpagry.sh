#!/usr/bin/env bash
# install_mpagr.sh - instalator i aktualizator MPAGR (Debian 12/13).
#
# SAMODZIELNY: wszystkie pliki (systemd, PAM, config startowy) ma wbudowane.
# Nie nadpisuje istniejącego /etc/mpagr/data/config.json.
#
# Uzycie:
#   sudo ./install_mpagr.sh --check              # tylko diagnostyka
#   sudo ./install_mpagr.sh --install            # instalacja od zera
#   sudo ./install_mpagr.sh --upgrade            # git pull + pip + restart
#   sudo ./install_mpagr.sh --uninstall          # usun serwis (dane zostaja)
#   sudo ./install_mpagr.sh --uninstall --purge  # usun takze dane
#   sudo ./install_mpagr.sh --dry-run            # pokaz plan bez zmian
#
# Zmienne srodowiskowe (opcjonalne):
#   MPAGR_REPO_URL   domyslnie https://git.system.multiplay.pl/di/mpagry.git
#   MPAGR_BRANCH     domyslnie main
#   MPAGR_DEPLOY_KEY sciezka do klucza SSH dla git (opcja)
#   MPAGR_APP_DIR    domyslnie /opt/mpagr
#   MPAGR_ETC_DIR    domyslnie /etc/mpagr
#   MPAGR_DATA_DIR   domyslnie /var/lib/mpagr
#   MPAGR_LOG_DIR    domyslnie /var/log/mpagr
#   MPAGR_USER       domyslnie mpagr
#   MPAGR_GROUP      domyslnie mpagr
#   MPAGR_SERVICE    domyslnie mpagr

set -Eeuo pipefail

REPO_URL="${MPAGR_REPO_URL:-https://git.system.multiplay.pl/di/mpagry.git}"
REPO_BRANCH="${MPAGR_BRANCH:-main}"
APP_DIR="${MPAGR_APP_DIR:-/opt/mpagr}"
ETC_DIR="${MPAGR_ETC_DIR:-/etc/mpagr}"
DATA_DIR="${MPAGR_DATA_DIR:-/var/lib/mpagr}"
LOG_DIR="${MPAGR_LOG_DIR:-/var/log/mpagr}"
RUN_USER="${MPAGR_USER:-mpagr}"
RUN_GROUP="${MPAGR_GROUP:-mpagr}"
SERVICE="${MPAGR_SERVICE:-mpagr}"
PYTHON_BIN="${MPAGR_PYTHON:-python3}"
MIN_PY_MINOR="10"

MODE=""
PURGE=0
DRY=0

APT_PACKAGES=(
  python3 python3-venv python3-pip
  git ca-certificates curl
  redis-server
  libpam0g libpam-modules
  openssh-client sshpass
  iproute2 procps
  jq
)

# ------------------------------------------------------------------ logowanie
C_OK=""; C_ERR=""; C_WARN=""; C_DIM=""; C_OFF=""
if [ -t 1 ]; then
  C_OK=$'\033[92m'; C_ERR=$'\033[91m'; C_WARN=$'\033[93m'
  C_DIM=$'\033[90m'; C_OFF=$'\033[0m'
fi

ok()   { printf '%s[OK]%s %s\n' "$C_OK" "$C_OFF" "$*"; }
warn() { printf '%s[WARN]%s %s\n' "$C_WARN" "$C_OFF" "$*"; }
fail() { printf '%s[FAIL]%s %s\n' "$C_ERR" "$C_OFF" "$*" >&2; }
step() { printf '\n%s== %s ==%s\n' "$C_DIM" "$*" "$C_OFF"; }
die()  { fail "$*"; exit 1; }

run() {
  if [ "$DRY" -eq 1 ]; then
    printf '%s[DRY]%s %s\n' "$C_DIM" "$C_OFF" "$*"
    return 0
  fi
  "$@"
}

# ------------------------------------------------------------------ sprawdzenia
need_root() {
  [ "$(id -u)" -eq 0 ] || die "Uruchom jako root (sudo)."
}

is_debian() {
  [ -f /etc/debian_version ] || die "Ten instalator obsluguje tylko Debian/Ubuntu."
}

check_python() {
  command -v "$PYTHON_BIN" >/dev/null 2>&1 || die "Brak $PYTHON_BIN."
  local version
  version="$("$PYTHON_BIN" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
  local major minor
  major="${version%%.*}"; minor="${version##*.}"
  if [ "$major" -lt 3 ] || { [ "$major" -eq 3 ] && [ "$minor" -lt "$MIN_PY_MINOR" ]; }; then
    die "Wymagany Python >= 3.${MIN_PY_MINOR} (jest $version)."
  fi
  ok "Python $version"
}

check_systemd() {
  command -v systemctl >/dev/null 2>&1 || die "Brak systemd."
  ok "systemd dostepny"
}

check_free_space() {
  local available
  available="$(df -Pk /opt | awk 'NR==2 {print $4}')"
  if [ "${available:-0}" -lt 1048576 ]; then
    warn "Malo miejsca na /opt (< 1 GiB)."
  else
    ok "Miejsce na /opt: $((available / 1024)) MiB"
  fi
}

check_ports() {
  local busy
  busy="$(ss -lntH 2>/dev/null | awk '{print $4}' | grep -E ':(8088|55200)$' || true)"
  [ -z "$busy" ] && ok "Porty 8088/55200 wolne" || warn "Zajete porty: $busy"
}

check_git_access() {
  if [ "$DRY" -eq 1 ]; then
    ok "git access: pominiety w --dry-run"
    return 0
  fi
  local key="${MPAGR_DEPLOY_KEY:-}"
  local ssh_cmd="ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new"
  [ -n "$key" ] && ssh_cmd="$ssh_cmd -i $key -o IdentitiesOnly=yes"

  if GIT_SSH_COMMAND="$ssh_cmd" GIT_TERMINAL_PROMPT=0 \
      git ls-remote --heads "$REPO_URL" "$REPO_BRANCH" >/dev/null 2>&1; then
    ok "git: dostep do $REPO_URL ($REPO_BRANCH)"
  elif GIT_TERMINAL_PROMPT=0 git ls-remote --heads "$REPO_URL" "$REPO_BRANCH" >/dev/null 2>&1; then
    ok "git: dostep do $REPO_URL (bez klucza)"
  else
    fail "git: brak dostepu do $REPO_URL"
    fail "  ustaw MPAGR_DEPLOY_KEY=/sciezka/do/klucza albo dodaj dane logowania"
    return 1
  fi
}

do_check() {
  step "Diagnostyka"
  is_debian
  ok "Debian: $(cat /etc/debian_version)"
  check_systemd
  check_python
  check_free_space
  check_ports
  check_git_access || true

  if command -v redis-cli >/dev/null 2>&1; then
    redis-cli ping >/dev/null 2>&1 && ok "Redis odpowiada" || warn "Redis nie odpowiada"
  else
    warn "Brak redis-cli (zainstaluj redis-server)"
  fi

  if id "$RUN_USER" >/dev/null 2>&1; then
    ok "Uzytkownik $RUN_USER istnieje"
  else
    warn "Uzytkownik $RUN_USER jeszcze nie istnieje (utworzy go --install)"
  fi

  [ -f "$ETC_DIR/data/config.json" ] \
    && ok "Konfiguracja istnieje: $ETC_DIR/data/config.json" \
    || warn "Brak konfiguracji: $ETC_DIR/data/config.json"
}

# ------------------------------------------------------------------ apt
apt_prepare() {
  step "Pakiety systemowe (apt)"
  export DEBIAN_FRONTEND=noninteractive
  run apt-get update -qq
  run apt-get install -y --no-install-recommends "${APT_PACKAGES[@]}"
  ok "Pakiety zainstalowane"
}

# ------------------------------------------------------------------ uzytkownik
ensure_user() {
  step "Uzytkownik systemowy"
  if getent group "$RUN_GROUP" >/dev/null; then
    ok "Grupa $RUN_GROUP istnieje"
  else
    run groupadd --system "$RUN_GROUP"
    ok "Utworzono grupe $RUN_GROUP"
  fi

  if id "$RUN_USER" >/dev/null 2>&1; then
    ok "Uzytkownik $RUN_USER istnieje"
  else
    run useradd --system --gid "$RUN_GROUP" --home-dir "$DATA_DIR" \
        --shell /usr/sbin/nologin --comment "MPAGR service" "$RUN_USER"
    ok "Utworzono uzytkownika $RUN_USER"
  fi

  # PAM (pam_unix) musi czytac /etc/shadow. Grupa 'shadow' + CAP_DAC_OVERRIDE.
  if getent group shadow >/dev/null; then
    run usermod -aG shadow "$RUN_USER"
    ok "Dodano $RUN_USER do grupy shadow"
  else
    warn "Brak grupy shadow; PAM moze wymagac CAP_DAC_OVERRIDE"
  fi
}

ensure_dirs() {
  step "Katalogi"
  run install -d -o root -g root  -m 0755 "$APP_DIR"
  run install -d -o root -g "$RUN_GROUP" -m 0750 "$ETC_DIR"
  run install -d -o root -g "$RUN_GROUP" -m 0750 "$ETC_DIR/data"
  run install -d -o root -g "$RUN_GROUP" -m 0750 "$ETC_DIR/ssh"
  run install -d -o "$RUN_USER" -g "$RUN_GROUP" -m 0750 "$DATA_DIR"
  run install -d -o "$RUN_USER" -g "$RUN_GROUP" -m 0750 "$LOG_DIR"
  run install -d -o "$RUN_USER" -g "$RUN_GROUP" -m 0750 "$APP_DIR/cache"
  ok "Katalogi przygotowane"
}

# ------------------------------------------------------------------ kod
git_env() {
  local key="${MPAGR_DEPLOY_KEY:-}"
  if [ -n "$key" ]; then
    export GIT_SSH_COMMAND="ssh -i $key -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"
  fi
  export GIT_TERMINAL_PROMPT=0
}

fetch_code() {
  step "Kod aplikacji"
  git_env
  if [ -d "$APP_DIR/.git" ]; then
    ok "Repozytorium juz istnieje - pozostawiam bez zmian"
    return 0
  fi
  if [ -n "$(ls -A "$APP_DIR" 2>/dev/null || true)" ]; then
    die "$APP_DIR nie jest pusty i nie jest repozytorium git. Przenies dane recznie."
  fi
  run git clone --branch "$REPO_BRANCH" --depth 1 "$REPO_URL" "$APP_DIR"
  ok "Sklonowano $REPO_URL ($REPO_BRANCH)"
}

upgrade_code() {
  step "Aktualizacja kodu (git)"
  git_env
  [ -d "$APP_DIR/.git" ] || die "Brak repozytorium w $APP_DIR - uzyj --install"

  if [ -n "$(git -C "$APP_DIR" status --porcelain)" ]; then
    warn "W $APP_DIR sa lokalne zmiany. Commit albo stash przed --upgrade."
    git -C "$APP_DIR" status --porcelain | head -20
    die "Aktualizacja przerwana (brak zmian)."
  fi

  run git -C "$APP_DIR" fetch --depth 1 origin "$REPO_BRANCH"
  run git -C "$APP_DIR" checkout "$REPO_BRANCH"
  run git -C "$APP_DIR" reset --hard "origin/$REPO_BRANCH"
  ok "Kod zaktualizowany do origin/$REPO_BRANCH"
}

# ------------------------------------------------------------------ venv
ensure_venv() {
  step "Srodowisko Python"
  if [ ! -x "$APP_DIR/.venv/bin/python" ]; then
    run "$PYTHON_BIN" -m venv "$APP_DIR/.venv"
    ok "Utworzono venv"
  else
    ok "venv istnieje"
  fi
  run "$APP_DIR/.venv/bin/python" -m pip install --upgrade pip setuptools wheel -q
  if [ -f "$APP_DIR/requirements.txt" ]; then
    run "$APP_DIR/.venv/bin/python" -m pip install -q -r "$APP_DIR/requirements.txt"
    ok "Zaleznosci Python zainstalowane"
  else
    warn "Brak requirements.txt w $APP_DIR"
  fi
  run chown -R root:"$RUN_GROUP" "$APP_DIR/.venv"
}

# ------------------------------------------------------------------ konfiguracja
write_config() {
  local target="$ETC_DIR/data/config.json"
  step "Konfiguracja"
  if [ -f "$target" ]; then
    ok "Konfiguracja istnieje - nie nadpisuje: $target"
    return 0
  fi

  run install -m 0640 -o root -g "$RUN_GROUP" /dev/null "$target"
  if [ "$DRY" -eq 1 ]; then
    ok "[DRY] zapisalbym startowa konfiguracje do $target"
    return 0
  fi

  cat > "$target" <<'JSON'
{
  "verbose": true,
  "sleep_time": 90,
  "compare_blocked_time": 25,
  "dry_run": true,

  "redis": {
    "host": "127.0.0.1",
    "port": 6379,
    "db": 0,
    "password": null,
    "prefix": "mpagr",
    "socket_timeout": 5,
    "restart_cmd": "/etc/init.d/redis-server restart"
  },

  "log": {
    "dir": "/var/log/mpagr",
    "file": "mpagr.log",
    "level": "INFO",
    "console": false,
    "colors": false,
    "max_bytes": 10485760,
    "backups": 10,
    "keep_recent": 1000,
    "target_width": 14
  },

  "api": {
    "enable": true,
    "host": "127.0.0.1",
    "port": 8088,
    "ui_port": 8443,
    "token": null,
    "keys": [],
    "tls": { "enabled": false, "certfile": "", "keyfile": "" }
  },

  "auth": {
    "enabled": true,
    "mode": "pam",
    "fallback_local": true,
    "fallback_on_deny": false,
    "group": "mpagr",
    "session_secret": "${MPAGR_SESSION_SECRET}",
    "session_ttl": 43200,
    "cookie": "mpagr_sid",
    "cookie_secure": false,
    "pam": {
      "enabled": true,
      "isolated": true,
      "isolated_timeout": 15,
      "service": "mpagr",
      "services": ["login"],
      "role_map": {
        "mpagr-admin": "admin",
        "mpagr-operator": "operator",
        "mpagr-noc": "noc",
        "mpagr-readonly": "readonly",
        "wheel": "admin",
        "sudo": "operator"
      },
      "default_role": "readonly",
      "deny_users": ["nobody", "daemon", "bin", "sys"],
      "require_group": null
    },
    "local_users": []
  },

  "ssh": {
    "enabled": true,
    "host": "0.0.0.0",
    "port": 55200,
    "host_key": "/etc/mpagr/ssh/ssh_host_rsa_key",
    "banner": "MPAGR - MULTIPLAY AGR management",
    "allow_exec": true,
    "max_sessions": 10,
    "status_bar": true
  },

  "shell": {
    "history": "/var/lib/mpagr/shell_history",
    "vi_mode": false,
    "clear": true,
    "width": 0
  },

  "router": {},

  "accel": {
    "enabled": false,
    "port": 55200,
    "ports": [55200, 2001],
    "host_template": "172.31.8.%s",
    "username": null,
    "password": null,
    "timeout": 10,
    "command_timeout": 60,
    "mode": "monitor",
    "monitor_interval": 300,
    "terminate_prefer": "ifname",
    "max_batch": 5000,
    "groups": {
      "knu": [30, 31, 32, 33, 35],
      "opo": [50, 51, 52, 53]
    },
    "overrides": {}
  },

  "pppoe": {
    "source": "router",
    "watch_interval": 100,
    "min_uptime": 300,
    "coa_min_uptime": 0,
    "action_cooldown": 600,
    "orphan_policy": "report",
    "cache_raw": true,
    "raw_exclude": ["User password", "User account ID"],
    "reconnect_on": ["pppoe_ip6", "pppoe_ip6_dp", "username"],
    "sources": ["isas", "mms", "wwnet", "test", "deny"],
    "missing_guard": { "enabled": true, "max_actions": 25, "max_ratio": 0.3 },
    "queues": { "max_per_loop": 100 },
    "history": { "enabled": true, "days": 30, "max_samples": 30000, "heartbeat": 60 },
    "diagnostics": {
      "nat444_days": 7,
      "timeline_days": 7,
      "timeline_fallback_days": 30,
      "history_limit": 25,
      "max_targets": 25,
      "action_limit": 100,
      "offline_log": "debug"
    },
    "disconnect": { "method": "auto" }
  },

  "radius": {
    "secret": "${MPAGR_RADIUS_SECRET}",
    "dictionary": "data/dictionary",
    "timeout": 10,
    "retries": 1,
    "history_days": 30,
    "active_session_days": 30,
    "session_cache_ttl": 120,
    "allow_without_session_id": true,
    "nas_fallback": true,
    "coa_attributes": {
      "down": "Huawei-Output-Average-Rate",
      "up": "Huawei-Input-Average-Rate",
      "unit": "Huawei-AVpair"
    }
  },

  "nat444": {
    "database": "radius",
    "table": "nat444log",
    "default_days": 7,
    "max_rows": 500
  },

  "safety": { "allow_router_cut": false },

  "tacacs": { "enabled": false },

  "mysql": {
    "agry": {
      "driver": "mysql", "host": "172.31.8.110", "port": 3306,
      "user": "agry", "password": "${MPAGR_AGR_DB_PASSWORD}",
      "database": "agry", "collation": "utf8mb4_unicode_ci",
      "charset": "utf8mb4", "connect_timeout": 10
    },
    "ipam": {
      "driver": "mysql", "host": "172.31.8.110", "port": 3306,
      "user": "ipam", "password": "${MPAGR_IPAM_DB_PASSWORD}",
      "database": "ipam_new", "connect_timeout": 10
    },
    "radius": {
      "driver": "mysql", "host": "172.31.8.110", "port": 3306,
      "user": "radius", "password": "${MPAGR_RADIUS_DB_PASSWORD}",
      "database": "radius", "connect_timeout": 10
    },
    "mms": {
      "driver": "mysql", "host": "192.168.100.216", "port": 3306,
      "user": "das_agry", "password": "${MPAGR_MMS_DB_PASSWORD}",
      "database": "mms", "collation": "utf8mb4_general_ci",
      "connect_timeout": 10
    }
  },

  "pgsql": {
    "isas": {
      "driver": "pgsql",
      "dsn": "user=isas password=${MPAGR_ISAS_DB_PASSWORD} dbname=isas host=192.168.100.159 connect_timeout=10",
      "connect_timeout": 10
    }
  }
}
JSON
  chmod 0640 "$target"
  chown root:"$RUN_GROUP" "$target"
  ok "Zapisano startowa konfiguracje: $target (dry_run=true)"
}

write_env() {
  local target="$ETC_DIR/mpagr.env"
  step "Plik srodowiskowy (sekrety)"
  if [ -f "$target" ]; then
    chmod 0600 "$target"
    ok "Plik env istnieje - nie nadpisuje: $target"
    return 0
  fi
  if [ "$DRY" -eq 1 ]; then
    ok "[DRY] utworzylbym $target"
    return 0
  fi

  local secret
  secret="$(openssl rand -hex 32 2>/dev/null || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"

  umask 077
  cat > "$target" <<ENV
# MPAGR - sekrety. Plik tylko dla roota (0600).
MPAGR_CONFIG=$ETC_DIR/data/config.json
MPAGR_SESSION_SECRET=$secret

# Hasla do baz - uzupelnij przed wylaczeniem dry_run
MPAGR_AGR_DB_PASSWORD=
MPAGR_IPAM_DB_PASSWORD=
MPAGR_RADIUS_DB_PASSWORD=
MPAGR_MMS_DB_PASSWORD=
MPAGR_ISAS_DB_PASSWORD=

# RADIUS shared secret (CoA/Disconnect)
MPAGR_RADIUS_SECRET=

# TACACS+ (opcjonalnie)
MPAGR_TACACS_KEY=
ENV
  chmod 0600 "$target"
  chown root:root "$target"
  ok "Zapisano $target (uzupelnij hasla!)"
}

ensure_host_key() {
  step "Klucz hosta SSH konsoli MPAGR"
  local key="$ETC_DIR/ssh/ssh_host_rsa_key"
  if [ -f "$key" ]; then
    ok "Klucz hosta istnieje: $key"
  else
    run ssh-keygen -q -t rsa -b 2048 -N "" -C "mpagr@$(hostname)" -f "$key"
    ok "Wygenerowano klucz hosta: $key"
  fi
  [ "$DRY" -eq 1 ] || chmod 0600 "$key"
  [ "$DRY" -eq 1 ] || chown root:"$RUN_GROUP" "$key"
}

ensure_pam() {
  step "Konfiguracja PAM"
  local target=/etc/pam.d/mpagr
  if [ -f "$target" ]; then
    ok "Plik PAM istnieje: $target"
    return 0
  fi
  if [ "$DRY" -eq 1 ]; then
    ok "[DRY] utworzylbym $target"
    return 0
  fi
  cat > "$target" <<'PAM'
#%PAM-1.0
# MPAGR - logowanie kontami systemowymi (tylko uwierzytelnianie).
auth       required   pam_env.so
auth       required   pam_unix.so try_first_pass nullok
account    required   pam_unix.so
PAM
  chmod 0644 "$target"
  ok "Zapisano $target"
}

ensure_systemd() {
  step "Usluga systemd"
  local unit="/etc/systemd/system/${SERVICE}.service"
  if [ "$DRY" -eq 1 ]; then
    ok "[DRY] utworzylbym $unit"
    return 0
  fi
  cat > "$unit" <<UNIT
[Unit]
Description=MPAGR - MULTIPLAY AGR manager
Documentation=https://git.system.multiplay.pl/di/mpagry
After=network-online.target redis-server.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=$RUN_USER
Group=$RUN_GROUP
SupplementaryGroups=shadow
WorkingDirectory=$APP_DIR
EnvironmentFile=-$ETC_DIR/mpagr.env
Environment=PYTHONUNBUFFERED=1
ExecStart=$APP_DIR/.venv/bin/python $APP_DIR/main.py run
Restart=on-failure
RestartSec=10

# PAM czyta /etc/shadow - potrzebne jest obejscie DAC.
AmbientCapabilities=CAP_DAC_OVERRIDE
CapabilityBoundingSet=CAP_DAC_OVERRIDE

# Lekkie utwardzenie
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=full
ReadWritePaths=$DATA_DIR $LOG_DIR $APP_DIR/cache
NoNewPrivileges=no

StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
UNIT
  chmod 0644 "$unit"
  ok "Zapisano $unit"

  run systemctl daemon-reload
  run systemctl enable "$SERVICE"
  ok "Usluga wlaczona do autostartu"
}

ensure_redis() {
  step "Redis"
  run systemctl enable --now redis-server
  if [ "$DRY" -eq 0 ]; then
    sleep 1
    if redis-cli ping >/dev/null 2>&1; then
      ok "Redis odpowiada"
    else
      warn "Redis nie odpowiada - sprawdz: systemctl status redis-server"
    fi
  fi
}

verify_install() {
  step "Weryfikacja"
  [ "$DRY" -eq 1 ] && { ok "[DRY] pomijam weryfikacje"; return 0; }

  if "$APP_DIR/.venv/bin/python" -m compileall -q "$APP_DIR/application" "$APP_DIR/main.py" >/dev/null 2>&1; then
    ok "Skladnia Python OK"
  else
    fail "compileall zglosil bledy - uruchom recznie, aby zobaczyc szczegoly"
  fi

  if "$APP_DIR/.venv/bin/python" -c 'import json,sys; json.load(open(sys.argv[1]))' \
        "$ETC_DIR/data/config.json" >/dev/null 2>&1; then
    ok "config.json poprawny JSON"
  else
    fail "config.json nie jest poprawnym JSON"
  fi

  if command -v node >/dev/null 2>&1; then
    "$APP_DIR/.venv/bin/python" - "$APP_DIR" >/dev/null 2>&1 <<'PY' || warn "JS w web.py nie przeszedl node --check"
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from application.web import PAGE
js = PAGE.split("<script>", 1)[1].split("</script>", 1)[0]
Path("/tmp/mpagr_web_check.js").write_text(js, encoding="utf-8")
PY
  fi
}

start_service() {
  step "Start uslugi"
  run systemctl restart "$SERVICE"
  if [ "$DRY" -eq 0 ]; then
    sleep 2
    systemctl is-active --quiet "$SERVICE" \
      && ok "Usluga dziala" \
      || { fail "Usluga nie wystartowala"; journalctl -u "$SERVICE" -n 30 --no-pager || true; }
  fi
}

summary() {
  cat <<EOF

${C_DIM}----------------------------------------------------------------${C_OFF}
Instalacja zakonczona.

Katalogi:
  aplikacja : $APP_DIR
  konfiguracja (sekrety): $ETC_DIR
  config    : $ETC_DIR/data/config.json
  env       : $ETC_DIR/mpagr.env
  dane      : $DATA_DIR
  logi      : $LOG_DIR

Nastepne kroki (obowiazkowe):
  1. Uzupelnij hasla:  sudoedit $ETC_DIR/mpagr.env
  2. Nadaj prawa:      sudo chmod 600 $ETC_DIR/mpagr.env
  3. Ustaw routery:    sudoedit $ETC_DIR/data/config.json  (sekcje "router" i "accel")
  4. Dodaj klucze API: python3 -m application.auth --hash 'haslo'  (dla local_users)
                       wpisy api.keys[] w config.json
  5. Grupy dla ludzi:  sudo groupadd -f mpagr-admin && sudo usermod -aG mpagr-admin <user>
  6. Test:             cd $APP_DIR && sudo -u $RUN_USER .venv/bin/python main.py status
  7. Wylacz dry_run:   "dry_run": false  (dopiero po weryfikacji /diff)
  8. Restart:          sudo systemctl restart $SERVICE
  9. Logi:             journalctl -u $SERVICE -f   |   $LOG_DIR/mpagr.log

${C_DIM}Pamietaj: accel domyslnie ma mode=monitor - nic nie rozlacza.${C_OFF}
EOF
}

# ------------------------------------------------------------------ tryby
do_install() {
  need_root; is_debian
  step "Instalacja MPAGR"
  apt_prepare
  ensure_user
  ensure_dirs
  fetch_code
  ensure_venv
  write_config
  write_env
  ensure_host_key
  ensure_pam
  ensure_redis
  ensure_systemd
  verify_install
  start_service
  summary
}

do_upgrade() {
  need_root
  step "Aktualizacja MPAGR"
  upgrade_code
  ensure_venv
  ensure_systemd
  verify_install
  start_service
  ok "Aktualizacja zakonczona (konfiguracja i env nietkniete)"
}

do_uninstall() {
  need_root
  step "Deinstalacja"
  run systemctl stop "$SERVICE" || true
  run systemctl disable "$SERVICE" || true
  run rm -f "/etc/systemd/system/${SERVICE}.service"
  run systemctl daemon-reload
  run rm -f /etc/pam.d/mpagr
  if [ "$PURGE" -eq 1 ]; then
    warn "PURGE: usuwam $APP_DIR, $ETC_DIR, $DATA_DIR, $LOG_DIR"
    run rm -rf "$APP_DIR" "$ETC_DIR" "$DATA_DIR" "$LOG_DIR"
    run userdel "$RUN_USER" 2>/dev/null || true
  else
    ok "Dane pozostawione: $APP_DIR $ETC_DIR $DATA_DIR $LOG_DIR"
  fi
  ok "Deinstalacja zakonczona"
}

usage() { sed -n '2,32p' "$0"; }

main() {
  local action=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --check) action="check";;
      --install) action="install";;
      --upgrade) action="upgrade";;
      --uninstall) action="uninstall";;
      --purge) PURGE=1;;
      --dry-run) DRY=1;;
      -h|--help) usage; exit 0;;
      *) die "Nieznany argument: $1";;
    esac
    shift
  done

  [ -n "$action" ] || { usage; exit 1; }
  [ "$DRY" -eq 1 ] && warn "TRYB DRY-RUN: nic nie zostanie zmienione"

  case "$action" in
    check)      do_check;;
    install)    do_install;;
    upgrade)    do_upgrade;;
    uninstall)  do_uninstall;;
  esac
}

main "$@"