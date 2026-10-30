# MPAGR - dokumentacja operacyjna

**Wersja dokumentu:** 1.1  
**Dotyczy:** proces `main.py`, API HTTP, konsola web `/ui`, konsola SSH, konsola lokalna  
**Repozytorium:** `https://git.system.multiplay.pl/di/mpagry`

---

## 1. Czym jest MPAGR

MPAGR (**M**ulti**P**lay **AGR** manager) pilnuje spójności sesji PPPoE między trzema światami:

| Warstwa | Źródło danych | Protokół |
|---|---|---|
| Routery sprzętowe | Huawei NE8000, `display access-user` | SSH |
| Soft-routery | accel-ppp, `show sessions` | Telnet/TCP |
| Stan oczekiwany | bazy ISAS / MMS / radius / wwnet / test / deny | MySQL / PgSQL |

Cykl pracy wątku `PPPoE_WATCH`:

1. odczyt sesji z routerów -> `cl_actual`
2. zapis do cache (Redis)
3. odczyt stanu oczekiwanego z baz -> `cl_isas`
4. uzupełnienie danych (client_id, band, abonament)
5. `DeepDiff(cl_actual, cl_isas)`
6. decyzje:
   - zmiana prędkości -> CoA (NE8000) lub `terminate` (accel)
   - zmiana IPv6 / IPv6-PD / login -> Disconnect (NE8000) lub `terminate` (accel)
   - sesja nieznana źródłom -> wg `orphan_policy`
   - pozostałe zmiany -> tylko raport
7. wykonanie akcji + wpis w logu akcji

Bezpieczniki: `dry_run`, `orphan_policy=report`, `missing_guard`, `action_cooldown`, tryb routera `monitor`, `safety.allow_router_cut=false`.

---

## 2. Architektura

```
przegladarka ---HTTP---> API + /ui  :8088
                            |
klient SSH ----SSH----> konsola SSH :55200
                            |
                        main.py run
                     /       |        \
          PPPoE_WATCH     JOBS     petla statusu
                |            |
         +------+------+     |
         |             |     |
      NE8000        accel    Redis (cache, jobs, historia, log)
      (SSH)        (TCP)
         |             |
         +------+------+
                |
        MySQL / PgSQL
```

Jeden proces `main.py run` uruchamia: API razem z `/ui`, serwer SSH (jeśli `ssh.enabled`), wątek `PPPoE_WATCH`, wątek `JOBS` oraz pętlę statusu. Dzięki temu jedno `systemctl restart mpagr` restartuje całość.

---

## 3. Wymagania systemowe

| Element | Minimum | Uwagi |
|---|---|---|
| System | Debian 12/13 | instalator sprawdza `/etc/debian_version` |
| Python | 3.10+ | w praktyce 3.13 w venv |
| RAM | 512 MB | ok. 7000 sesji zajmuje 300-500 MB |
| Dysk | 1 GB | logi rotowane przez aplikację |
| Redis | 5+ | lokalnie, usługa `redis-server` |
| PAM | `libpam0g`, `libpam-modules` | logowanie kontami systemowymi |
| Sieć | SSH do AGR, TCP 55200 do accel | z maszyny MPAGR |

### 3.1 Pakiety apt

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  python3 python3-venv python3-pip \
  git ca-certificates curl \
  redis-server \
  libpam0g libpam-modules \
  openssh-client sshpass \
  iproute2 procps jq
```

| Pakiet | Przeznaczenie |
|---|---|
| `python3-venv`, `python3-pip` | virtualenv i `pip install -r requirements.txt` |
| `git` | klonowanie i aktualizacja repozytorium |
| `ca-certificates` | TLS do GitLaba i do API |
| `curl` | testy API |
| `redis-server` | cache sesji, kolejka zadań, historia, log |
| `libpam0g`, `libpam-modules` | `pam_unix`, `unix_chkpwd` dla logowania ludzi |
| `openssh-client` | testy SSH do AGR, `ssh-keygen` dla klucza hosta |
| `sshpass` | opcjonalnie, testy haseł (nie do produkcji) |
| `iproute2`, `procps` | `ss`, `ps`, load average |
| `jq` | czytelne odpowiedzi API |

Opcjonalnie `nodejs` - wyłącznie do sprawdzania składni JS w `application/web.py` (`node --check`). Nie jest potrzebny w czasie działania.

---

## 4. Instalacja

### 4.1 Klucz deploy do GitLaba (zalecane)

```bash
sudo install -d -m 0700 /etc/mpagr
sudo ssh-keygen -t ed25519 -N "" -C "mpagr@$(hostname)" -f /etc/mpagr/deploy_key
sudo chmod 600 /etc/mpagr/deploy_key
sudo cat /etc/mpagr/deploy_key.pub
```

Klucz publiczny dodaj w GitLabie jako **Deploy Key** z prawem tylko do odczytu dla projektu `di/mpagry`.

### 4.2 Instalacja

```bash
# diagnostyka
sudo MPAGR_DEPLOY_KEY=/etc/mpagr/deploy_key ./deploy/install_mpagr.sh --check

# instalacja
sudo MPAGR_DEPLOY_KEY=/etc/mpagr/deploy_key ./deploy/install_mpagr.sh --install
```

Instalator wykonuje kolejno: pakiety apt, konto i grupa usługi, katalogi, `git clone`, `venv` + `pip install`, startowa konfiguracja (jeśli brak), `/etc/mpagr/mpagr.env` z wygenerowanym sekretem sesji, klucz hosta SSH, `/etc/pam.d/mpagr`, `redis-server`, unit systemd, weryfikacja, start.

### 4.3 Katalogi tworzone przez instalator

| Ścieżka | Właściciel | Prawa | Zawartość |
|---|---|---|---|
| `/opt/mpagr` | root:mpagr | 0755 | kod z Git + `.venv` |
| `/etc/mpagr` | root:mpagr | 0750 | konfiguracja i sekrety |
| `/etc/mpagr/data/config.json` | root:mpagr | 0640 | aktywna konfiguracja |
| `/etc/mpagr/mpagr.env` | root:root | 0600 | hasła i sekrety |
| `/etc/mpagr/ssh/` | root:mpagr | 0750 | klucz hosta konsoli SSH |
| `/var/lib/mpagr` | mpagr:mpagr | 0750 | historia konsoli, docs |
| `/var/log/mpagr` | mpagr:mpagr | 0750 | `mpagr.log` + rotacja |
| `/opt/mpagr/cache` | mpagr:mpagr | 0750 | lock procesu, pliki tymczasowe |

### 4.4 Kroki obowiązkowe po instalacji

```bash
# 1) sekrety
sudoedit /etc/mpagr/mpagr.env
sudo chmod 600 /etc/mpagr/mpagr.env

# 2) routery i soft-routery
sudoedit /etc/mpagr/data/config.json

# 3) weryfikacja
cd /opt/mpagr
sudo -u mpagr .venv/bin/python main.py status
sudo -u mpagr .venv/bin/python main.py poll

# 4) restart
sudo systemctl restart mpagr
```

Startowa konfiguracja ma `"dry_run": true` oraz `accel.mode: "monitor"`. Nic nie zostanie rozłączone, dopóki świadomie nie zmienisz tych wartości.

### 4.5 Aktualizacja

```bash
sudo MPAGR_DEPLOY_KEY=/etc/mpagr/deploy_key ./deploy/install_mpagr.sh --upgrade
```

Aktualizacja robi `git fetch` i `reset --hard`, reinstalację zależności, weryfikację i restart. Konfiguracja oraz plik env nie są ruszane. Jeśli w `/opt/mpagr` są lokalne zmiany, instalator przerwie pracę, żeby ich nie zgubić.

### 4.6 Deinstalacja

```bash
sudo ./deploy/install_mpagr.sh --uninstall          # dane zostaja
sudo ./deploy/install_mpagr.sh --uninstall --purge  # usuwa tez dane i konto
```

---

## 5. Użytkownicy, grupy, uprawnienia

### 5.1 Konto usługi

| Konto | Typ | Grupy | Przeznaczenie |
|---|---|---|---|
| `mpagr` | systemowe, `nologin` | `mpagr`, `shadow` | proces `main.py run`, konsola SSH, odczyt `/etc/shadow` dla PAM |

Konto nie ma praw roota ani shella. `CAP_DAC_OVERRIDE` w unicie systemd jest jedynym obejściem uprawnień i dotyczy wyłącznie odczytu plików przez `pam_unix`.

### 5.2 Grupy dla ludzi

Uprawnienia wynikają z grup systemowych Linux mapowanych na role w `auth.pam.role_map`.

| Grupa Linux | Rola MPAGR | Uprawnienia |
|---|---|---|
| `mpagr-admin` lub `wheel` | `admin` | wszystko, także `POST /mem/{key}` |
| `mpagr-operator` lub `sudo` | `operator` | odczyt, CoA, rozłączanie, konsola |
| `mpagr-noc` | `noc` | odczyt, CoA, rozłączanie |
| `mpagr-readonly` | `readonly` | tylko `GET` |
| brak dopasowania | `auth.pam.default_role` | domyślnie `readonly` |

```bash
sudo groupadd -f mpagr-admin
sudo groupadd -f mpagr-operator
sudo groupadd -f mpagr-noc
sudo groupadd -f mpagr-readonly

sudo usermod -aG mpagr-admin pkielech
```

Weryfikacja mapowania:

```bash
cd /opt/mpagr
.venv/bin/python -m application.auth --groups pkielech
.venv/bin/python -m application.auth --pam-test pkielech
```

### 5.3 Role i zakresy

| Rola | `scopes` |
|---|---|
| `admin` | read, coa, terminate, shell, admin |
| `operator` | read, coa, terminate, shell |
| `noc` | read, coa, terminate |
| `readonly` | read |

| Zakres | Endpointy |
|---|---|
| `read` | wszystkie `GET` |
| `terminate` | `POST /coa`, `/disconnect`, `/diag/terminate`, `/diag/terminate/bulk`, `/diag/refresh`, `/poll`, `/refresh` |
| `admin` | `POST /mem/{key}` |

### 5.4 Konta lokalne awaryjne

```bash
cd /opt/mpagr
.venv/bin/python -m application.auth --hash 'MojeHaslo'
.venv/bin/python -m application.auth --check-local admin 'MojeHaslo'
```

```json
"local_users": [
  { "user": "admin", "password_sha256": "<64 hex>", "role": "admin", "team": "ops" }
]
```

### 5.5 Klucze API

Klucze są niezależne od PAM - wystarczy nagłówek `X-API-Key`. Każdy ma własną rolę, zespół i opis.

```bash
openssl rand -hex 24
.venv/bin/python -m application.auth --hash '<klucz>'
```

```json
"api": {
  "keys": [
    { "id": "noc-automat", "key": "${MPAGR_KEY_NOC}", "team": "noc",
      "role": "operator", "description": "automat NOC", "enabled": true },
    { "id": "monitoring", "sha256": "${MPAGR_KEY_MON_SHA256}", "team": "monitoring",
      "role": "readonly", "description": "Grafana", "enabled": true }
  ]
}
```

Test klucza:

```bash
curl -s -H "X-API-Key: $MPAGR_KEY_NOC" http://127.0.0.1:8088/me | jq
```

---

## 6. Uruchamianie procesu

### 6.1 Podkomendy `main.py`

| Komenda | Działanie |
|---|---|
| `run` | proces główny: API + `/ui` + SSH + `PPPoE_WATCH` + `JOBS` + pętla statusu |
| `run --no-api` | bez API i web |
| `run --no-ssh` | bez serwera SSH |
| `api` | tylko API |
| `web` | wypisuje adres UI i trzyma API |
| `ssh` | tylko serwer SSH (blokuje terminal) |
| `shell [--plain]` | konsola lokalna (wymaga TTY) |
| `worker` | tylko worker kolejki zadań |
| `poll` | jeden cykl porównania, wynik w JSON |
| `status` | status w JSON (Redis, DB, routery, cache, wątki) |
| `coa LOGIN [DOWN UP]` | CoA na żądanie |
| `dis LOGIN` | Disconnect na żądanie |
| `version` | wersja |

`--config /ścieżka/config.json` działa dla każdej podkomendy.

### 6.2 Sterowanie usługą

```bash
sudo systemctl start mpagr
sudo systemctl stop mpagr
sudo systemctl restart mpagr
sudo systemctl status mpagr
journalctl -u mpagr -f
tail -f /var/log/mpagr/mpagr.log
```

### 6.3 Tryb serwisowy (blokada akcji)

```bash
curl -s -X POST -H "X-API-Key: $KEY" \
  "http://127.0.0.1:8088/mem/blocked?value=true"
curl -s -X POST -H "X-API-Key: $KEY" \
  "http://127.0.0.1:8088/mem/blocked?value=false"
```

### 6.4 Logi

| Miejsce | Zawartość |
|---|---|
| `/var/log/mpagr/mpagr.log` | pełny log, rotacja wg `log.max_bytes` i `log.backups` |
| `journalctl -u mpagr` | stdout procesu |
| `GET /log?limit=200` | ostatnie linie z pamięci |
| `GET /actions` | historia akcji CoA/Disconnect/Terminate |

Poziomy: `0`, `1`, `2`, `i`, `iv`, `1v`, `2v`, `p0`-`p3`, `e1`-`e3`, `err`, `x1`. Poziomy z literą `v` są widoczne tylko przy `"verbose": true`.

---

## 7. Konsola shell i SSH

### 7.1 Uruchomienie

```bash
# lokalnie (wymaga TTY)
cd /opt/mpagr && .venv/bin/python main.py shell

# zdalnie (port z ssh.port, domyslnie 55200)
ssh -p 55200 -l pkielech mpagr-host
ssh -p 55200 -l pkielech mpagr-host "pppoe stats"
```

Logowanie: konta systemowe (PAM) lub `auth.local_users`. Pasek dolny pokazuje sesje, wiek cache, liczbę zadań i ostatni cykl. `↑↓` historia, `Tab` dopełnianie, `Ctrl-R` szukanie, `exit` wyjście.

### 7.2 Komendy

| Komenda | Opis |
|---|---|
| `help` | lista komend |
| `status` | stan procesu, cache, DB, wątków |
| `whoami` | zalogowany użytkownik, rola, zespół |
| `router` | routery z konfiguracji (typ, grupa, tryb) |
| `refresh [router]` | wymuszony odczyt sesji z routerów |
| `pppoe stats` | statystyki: sesje, uptime, Top RX/TX, akcje |
| `pppoe show <pole> <fraza> [router]` | szukanie sesji |
| `pppoe show all [router]` | wszystkie sesje z cache |
| `pppoe terminate <pole> <fraza> [router] [--ssh] [--force]` | rozłączenie |
| `client show <ip|login> [--days N] [--raw]` | diagnostyka klienta |
| `client history <ip|login> [--days N] [--limit N] [--active]` | historia RADIUS |
| `client nat444 <ip> [--days N] [--active]` | NAT444: publiczne IP i porty |
| `client timeline <ip|login> [--days N]` | oś czasu |
| `actions [N]` | lista akcji |
| `action <id>` | szczegóły akcji |
| `log [N]` | ostatnie linie logu |
| `history [N]`, `!N`, `!!` | historia poleceń |
| `clear`, `exit` | wyczyść ekran, wyjście |

Pola dla `pppoe show` i `pppoe terminate`: `ip`, `login`, `username`, `client`, `ip6`, `pd`, `if`, `mac`, `band`, `state`, `all`.

Przykłady:

```
mpagr> pppoe stats
mpagr> pppoe show ip 10.30.0.
mpagr> pppoe show login h3ctest
mpagr> pppoe terminate login h3ctest@multiplay.pl --ssh
mpagr> client show 10.30.0.24 --raw
mpagr> client timeline h3ctest@multiplay.pl --days 30
```

---

## 8. Metody rozłączania

| Router | `method` | Realizacja |
|---|---|---|
| accel-ppp | `telnet` | jedno logowanie TCP do CLI, `terminate if <iface>` |
| NE8000 | `radius` | Disconnect-Request (UDP 3799) |
| NE8000 | `ssh` | `system-view` -> `aaa` -> `cut access-user username X all` -> `return` |
| dowolny | `auto` (domyślne) | accel -> telnet, NE8000 -> ssh |

`auto` jest domyślne w CLI, API i webie. `radius` dla accel jest ignorowane - accel nie obsługuje CoA/Disconnect, więc pakiet UDP kończy się timeoutem.

### 8.1 Tryb `monitor` i `enforce`

| Tryb | Odczyt sesji | Akcje |
|---|---|---|
| `monitor` | tak, co `monitor_interval` (domyślnie 300 s) | nie - wynik ma status `reported` |
| `enforce` | co `watch_interval` | tak |

Włączanie rozłączania dla jednego soft-routera:

```json
"accel": {
  "overrides": { "agr30": { "mode": "enforce" } }
}
```

Nie włączaj `enforce` dla wszystkich soft-routerów jednocześnie. Zacznij od jednego i sprawdź `GET /actions`.

---

## 9. Konfiguracja - referencja parametrów

Plik: `/etc/mpagr/data/config.json` (ścieżka wskazywana przez `MPAGR_CONFIG`).

Każda wartość tekstowa może używać interpolacji `${ZMIENNA}` lub `${ZMIENNA:-domyslna}`. Brak zmiennej bez wartości domyślnej daje pusty string.

Oznaczenia: **A** = aktywne, **R** = zarezerwowane (nie wpływa na działanie), **D** = przestarzałe.

### 9.1 Parametry główne

| Parametr | Typ | Domyslnie | St. | Opis |
|---|---|---|---|---|
| `verbose` | bool | true | A | logi szczegółowe i raport `ignored` w cyklu |
| `sleep_time` | int | 90 | A | interwał pętli statusu [s] |
| `compare_blocked_time` | int | 25 | R | historyczna blokada porównania |
| `dry_run` | bool | false | A | true = akcje tylko raportowane |

### 9.2 `redis`

| Parametr | Domyslnie | Opis |
|---|---|---|
| `host` | 127.0.0.1 | adres |
| `port` | 6379 | port |
| `db` | 0 | numer bazy |
| `password` | null | hasło |
| `prefix` | mpagr | prefiks kluczy |
| `socket_timeout` | 5 | timeout połączenia |
| `restart_cmd` | null | komenda restartu przy awarii |

### 9.3 `log`

| Parametr | Domyslnie | Opis |
|---|---|---|
| `dir` | log | katalog logów (względny = od katalogu aplikacji) |
| `file` | mpagr.log | nazwa pliku |
| `level` | INFO | DEBUG, INFO, WARNING, ERROR |
| `console` | true | log na stdout (systemd: false) |
| `colors` | true | kolory ANSI tylko na TTY |
| `max_bytes` | 10485760 | rozmiar przed rotacją |
| `backups` | 5 | liczba plików rotacji |
| `keep_recent` | 1000 | linie w pamięci dla `GET /log` |
| `target_width` | 14 | szerokość kolumny target |

### 9.4 `api`

| Parametr | Domyslnie | St. | Opis |
|---|---|---|---|
| `enable` | true | A | API razem z `/ui` |
| `host` | 127.0.0.1 | A | adres nasłuchu |
| `port` | 8088 | A | port API i konsoli web |
| `ui_port` | 8443 | R | wyświetlany przez `main.py web`; UI działa na `api.port` |
| `token` | null | D | stary token, użyj `api.keys[]` |
| `keys[]` | [] | A | lista kluczy API |
| `tls.enabled` | false | A | HTTPS |
| `tls.certfile` | - | A | certyfikat PEM |
| `tls.keyfile` | - | A | klucz prywatny |

Pola `api.keys[]`: `id`, `key`, `sha256`, `description`, `team`, `role`, `scopes`, `enabled`.

### 9.5 `auth`

| Parametr | Domyslnie | Opis |
|---|---|---|
| `enabled` | true | false = brak uwierzytelniania (tylko lab) |
| `mode` | pam | pam, chain, local, tacacs, both, auto |
| `fallback_local` | true | po błędzie PAM/TACACS próbuj kont lokalnych |
| `fallback_on_deny` | false | lokalne także po jawnej odmowie TACACS |
| `group` | null | grupa do TACACS i jako team |
| `session_secret` | - | sekret HMAC ciasteczka |
| `session_ttl` | 43200 | czas sesji web [s] |
| `cookie` | mpagr_sid | nazwa ciasteczka |
| `cookie_secure` | false | wymaga HTTPS |

`auth.pam`: `enabled`, `isolated` (domyślnie true - weryfikacja w subprocesie), `isolated_timeout`, `service`, `services[]`, `role_map`, `default_role`, `deny_users[]`, `require_group`.

`auth.local_users[]`: `user`, `password`, `password_sha256`, `role`, `team`, `scopes`, `enabled`, `description`.

### 9.6 `ssh`

| Parametr | Domyslnie | Opis |
|---|---|---|
| `enabled` | true | start razem z procesem |
| `host` | 0.0.0.0 | adres |
| `port` | 55200 | port konsoli |
| `host_key` | - | klucz hosta |
| `banner` | - | tekst powitalny |
| `allow_exec` | true | `ssh host "komenda"` |
| `max_sessions` | 10 | limit sesji |
| `status_bar` | true | pasek na dole |

### 9.7 `shell`

`history`, `vi_mode`, `clear`, `width` (0 = szerokość terminala).

### 9.8 `router.<NAZWA>`

| Parametr | Domyslnie | Opis |
|---|---|---|
| `type` | huawei | huawei (SSH) lub accel (telnet) |
| `host`, `port` | - | adres i port |
| `username`, `password`, `key_file` | - | dane logowania |
| `timeout`, `command_timeout` | 30, 300 | timeouty [s] |
| `group` | default | etykieta grupy |
| `mode` | enforce | enforce lub monitor |
| `poll_interval` | 0 | własny interwał (0 = każdy cykl) |
| `terminate.enter` | system-view, aaa | wejście przed rozłączeniem |
| `terminate.command` | cut access-user username {username} all | komenda |
| `terminate.leave` | return | wyjście |

### 9.9 `accel`

| Parametr | Domyslnie | Opis |
|---|---|---|
| `enabled` | false | pula soft-routerów |
| `port` | 55200 | domyślny port CLI |
| `ports` | [55200, 2001] | porty próbowane po kolei |
| `host_template` | 172.31.8.%s | szablon adresu |
| `username`, `password` | null | dane CLI |
| `timeout`, `command_timeout` | 10, 60 | timeouty |
| `mode` | monitor | tryb domyślny |
| `monitor_interval` | 300 | interwał odczytu w monitor |
| `terminate_prefer` | ifname | ifname lub username |
| `max_batch` | 5000 | limit sesji w jednym terminate |
| `groups` | knu, opo | grupa -> numery routerów |
| `overrides` | {} | ustawienia per router |

### 9.10 `pppoe`

| Parametr | Domyslnie | St. | Opis |
|---|---|---|---|
| `source` | router | A | router = pula SSH/telnet, accel = lokalny accel-cmd |
| `watch_interval` | null | A | interwał cyklu (null = sleep_time/4, min 10 s) |
| `min_uptime` | 300 | A | min. uptime dla disconnectu |
| `coa_min_uptime` | 0 | A | min. uptime dla CoA |
| `action_cooldown` | 600 | A | blokada powtórki akcji dla IP [s] |
| `orphan_policy` | report | A | report, terminate, ignore |
| `cache_raw` | true | A | pełne parametry w cache |
| `raw_exclude` | [User password, User account ID] | A | pola pomijane |
| `reconnect_on` | pppoe_ip6, pppoe_ip6_dp, username | A | zmiana -> disconnect |
| `sources` | isas, mms, wwnet, test, deny | A | źródła stanu oczekiwanego |
| `missing_guard` | enabled, max_actions 25, max_ratio 0.3 | A | ochrona przed masowym disconnect |
| `queues.max_per_loop` | 100 | A | limit akcji w cyklu |
| `disconnect.method` | auto | A | auto, telnet, ssh, radius |
| `actions_via_queue` | false | R | akcje synchroniczne w cyklu |
| `disconnect_missing` | - | D | zastąpione przez orphan_policy |
| `allow_router_terminate`, `terminate_command` | - | R | nieużywane |

`pppoe.history`: `enabled`, `days` (7), `max_samples` (5000), `heartbeat` (300 - dla wykresów transferu ustaw 60).

`pppoe.diagnostics`: `nat444_days`, `timeline_days`, `timeline_fallback_days`, `history_limit`, `max_targets`, `action_limit`, `offline_log` (debug lub off).

`pppoe.accel` (legacy): `enabled`, `host`, `port`, `binary`.

### 9.11 `radius`

| Parametr | Domyslnie | Opis |
|---|---|---|
| `secret` | - | shared secret |
| `dictionary` | data/dictionary | słownik atrybutów |
| `timeout`, `retries` | 30, 2 | UDP |
| `session_cache_ttl` | 120 | cache sesji RADIUS dla loginu |
| `active_session_days` | 30 | okno szukania aktywnej sesji |
| `history_days` | 30 | okno historii radacct |
| `allow_without_session_id` | true | wysyłka bez Acct-Session-Id |
| `nas_fallback` | true | NAS z configu, gdy brak w radacct |
| `coa_attributes` | Huawei-* | mapowanie prędkości |

### 9.12 Pozostałe sekcje

`nat444`: `default_days` (7), `max_rows` (500); `database` i `table` są zarezerwowane (nazwa zaszyta w zapytaniu).

`safety.allow_router_cut` (domyślnie false): blokuje masowe rozłączenie całego routera w API (403) i ukrywa je w UI.

`tacacs`: `enabled`, `servers[]` (host, port, key, timeout, secondary), `encrypt`, `allow_unencrypted`, `lenient_type`, `authen_type`, `authorization`, `accounting`, `service`, `source`, `debug`.

`mysql.*` i `pgsql.isas`: `driver`, `host`, `port`, `user`, `password`, `database`, `collation`, `charset`, `connect_timeout`, a dla PgSQL `dsn`.

---

## 10. Diagnostyka i typowe błędy

| Objaw | Przyczyna | Rozwiązanie |
|---|---|---|
| `timeout: brak odpowiedzi NAS (CoA/Disconnect UDP 3799)` | wybrano RADIUS dla sesji accel albo NAS nie odpowiada | sprawdź `router_kind`; accel -> telnet, NE8000 -> firewall i `radius-server coa-port` |
| `Unrecognized command found at '^'` przy `cut access-user` | brak wejścia w `system-view` i `aaa` | ustaw `router.<NAZWA>.terminate.enter` |
| `MySQL Connection not available` | zerwane połączenie (idle timeout) | auto-reconnect w `DBConn`; sprawdź `db` w `/health` |
| `free(): invalid pointer` lub exit 134 | dialog PAM alokowany pamięcią Pythona | `auth.pam.isolated: true` (domyślnie) |
| PAM `AUTHINFO_UNAVAIL` | brak dostępu do `/etc/shadow` | `SupplementaryGroups=shadow` + `CAP_DAC_OVERRIDE` |
| PAM `OPEN_ERR (brak /etc/pam.d/<usluga>)` | brak pliku PAM | `cp deploy/pam.d-mpagr /etc/pam.d/mpagr` |
| `NameError: name 'bands' is not defined` | brak inicjalizacji słowników w `stats()` | `bands = {}` i `states = {}` na początku `Diagnostics.stats()` |
| `Cannot set properties of null (setting 'onclick')` | handler dla usuniętego przycisku | usuń `$('#bulk-router').onclick` |
| `Unknown exception: ...check_channel_pty_request() takes 7 ... 8 were given` | sygnatura bez parametru `channel` | `check_channel_pty_request(self, channel=None, ...)` |
| `UnboundLocalError: cannot access local variable 'args'` | cień zmiennej w domknięciu | użyj `arg_list` zamiast `args` |
| `cannot import name 'create_web_router'` | brak fabryki routera web | `def create_web_router(ctx)` w `web.py` |
| `nieoczekiwany typ odpowiedzi 1` (TACACS) | tac_plus wysyła AUTHEN jako type=1 | `tacacs.lenient_type: true` |
| `Stray: packet (sequence number: N)` | dialog na wielu połączeniach | dialog musi iść po jednym sockecie (obsługiwane) |
| `SyntaxError: Unexpected token '<'` w JS | HTML poza template literal | `node --check` na `PAGE` przed wdrożeniem |
| sesje accel znikają z cache | router pominięty przez `poll_interval` bez podstawienia | `RouterPool._last` trzyma migawkę; sprawdź `/diag/refresh` |

### 10.1 Przydatne polecenia

```bash
# status bez API
cd /opt/mpagr && sudo -u mpagr .venv/bin/python main.py status | jq

# jeden cykl (przy dry_run=true zero akcji)
sudo -u mpagr .venv/bin/python main.py poll | jq '.summary'

# test CLI accel
.venv/bin/python -m application.accel --probe 172.31.8.30 --dump | head -30

# test TACACS
.venv/bin/python -m application.auth --probe 172.31.8.121 --user pkielech --authen ascii

# skladnia JS w web.py
python3 - <<'PY'
from pathlib import Path
from application.web import PAGE
Path("/tmp/w.js").write_text(PAGE.split("<script>",1)[1].split("</script>",1)[0])
PY
node --check /tmp/w.js
```

---

## 11. Bezpieczeństwo

1. `data/config.json` w repozytorium nie zawiera sekretów - używa `${ENV}`. Wartości trzymaj w `/etc/mpagr/mpagr.env` (0600).
2. Klucze API: preferuj `sha256` zamiast wartości jawnej; osobny klucz na zespół; `enabled: false` zamiast kasowania.
3. TLS API: `api.tls.enabled: true`. Jeśli API nasłuchuje na `0.0.0.0`, TLS jest obowiązkowe.
4. Port SSH 55200 ogranicz firewallem do sieci zarządzającej.
5. `ssh.allow_exec` można wyłączyć, jeśli `ssh host "komenda"` nie jest potrzebne.
6. `safety.allow_router_cut: false` blokuje masowe rozłączenie routera w UI i API.
7. `dry_run: true` do czasu akceptacji `/diff`.
8. `auth.pam.isolated: true` chroni proces przed awarią modułu PAM.
9. `raw_exclude` nie kopiuje do cache pól wrażliwych z routerów.
10. Po zmianie `MPAGR_SESSION_SECRET` wszyscy użytkownicy web zostaną wylogowani.

### 11.1 Checklist wdrożeniowy

- `--check` bez błędów, porty 8088 i 55200 wolne
- `mpagr.env` uzupełniony, `chmod 600`
- `config.json`: routery, accel, `dry_run: true`
- `application.auth --pam-test` i `--groups` działają
- `application.auth --check-local` dla konta awaryjnego
- co najmniej jeden klucz API z rolą `readonly` (monitoring)
- `main.py poll` - sesje w cache, `/diff` sensowny
- `/actions` puste (poza `reported` w trybie monitor)
- `dry_run: false` dopiero po akceptacji `/diff`
- `accel.overrides`: `enforce` na jednym routerze, reszta `monitor`
- backup `/etc/mpagr` oraz klucza hosta SSH
- monitoring: `/health`, `/ui/status`, `journalctl`

---

## 12. Backup i odtwarzanie

```bash
# konfiguracja i klucze
sudo tar czf /var/backups/mpagr-etc-$(date +%F).tgz /etc/mpagr

# kopia Redisa
redis-cli BGSAVE
```

Odtworzenie na nowej maszynie: instalacja, przywrócenie `/etc/mpagr`, `systemctl restart mpagr`. Klucz hosta SSH przywróć z backupu, inaczej klienci dostaną zmianę fingerprintu.

---

## 13. API - skrót

Auth: `X-API-Key` albo `Authorization: Bearer`, albo ciasteczko sesji (web).

| Metoda | Ścieżka | Zakres | Opis |
|---|---|---|---|
| GET | `/health` | read | pełny status |
| GET | `/ui/status` | read | lekki status paska |
| GET | `/routers` | read | stan routerów |
| GET | `/config/routers` | read | lista do wyboru |
| GET | `/me` | read | principal i auth |
| GET | `/sessions` | read | router, login, ip, include_raw, limit |
| GET | `/sessions/{ip}` | read | jedna sesja |
| GET | `/diag/stats` | read | statystyki |
| GET | `/diag/sessions` | read | field, match, router, limit |
| GET | `/diag/client/{ident}` | read | days, include_raw, history |
| GET | `/diag/history/{ident}` | read | radacct |
| GET | `/diag/timeline/{ident}` | read | oś czasu |
| GET | `/diff` | read | ostatnie porównanie |
| GET | `/nat444` | read | ip, days, limit, active_only |
| POST | `/coa` | terminate | login lub ip, down, up, wait |
| POST | `/disconnect` | terminate | login lub ip, wait |
| POST | `/diag/terminate` | terminate | field, match, router, method, force, dry_run, queue |
| POST | `/diag/terminate/bulk` | terminate | logins[], method, dry_run |
| POST | `/diag/refresh` | terminate | wymuszony odczyt |
| GET | `/actions` | read | limit |
| GET | `/actions/{id}` | read | szczegóły |
| POST | `/poll` | terminate | wait |
| GET | `/jobs` | read | ostatnie zadania |
| GET | `/jobs/{id}` | read | wynik zadania |
| GET | `/log` | read | ostatnie linie |
| GET | `/logs/meta` | read | pliki logów |
| GET | `/logs/search` | read | start, end, pattern, limit |
| GET | `/logs/download` | read | start, end, pattern, fmt |
| GET | `/mem`, POST `/mem/{key}` | read, admin | flagi procesu |
| GET | `/ui` | - | konsola web |

Kody: 401 brak klucza, 403 brak zakresu lub blokada `field=router`, 404 brak sesji, 422 zła fraza, 500 błąd wewnętrzny (szczegóły w logu).

Przykłady:

```bash
KEY="klucz"; URL="http://127.0.0.1:8088"

curl -s -H "X-API-Key: $KEY" $URL/health | jq '.cache, .redis'
curl -s -H "X-API-Key: $KEY" "$URL/sessions?login=h3ctest@multiplay.pl" | jq
curl -s -H "X-API-Key: $KEY" "$URL/diag/sessions?field=ip&match=10.30.&router=agr30" | jq '.count'

curl -s -X POST -H "X-API-Key: $KEY" -H 'content-type: application/json' \
  -d '{"login":"h3ctest@multiplay.pl","down":100000,"up":50000}' $URL/coa | jq

curl -s -X POST -H "X-API-Key: $KEY" -H 'content-type: application/json' \
  -d '{"login":"h3ctest@multiplay.pl","queue":true}' $URL/diag/terminate | jq
curl -s -H "X-API-Key: $KEY" $URL/jobs/<job_id> | jq '.status, .result'

curl -s -H "X-API-Key: $KEY" "$URL/logs/search?start=2026-10-30T08:00&pattern=ERROR" | jq '.count'
curl -s -H "X-API-Key: $KEY" -OJ "$URL/logs/download?start=2026-10-30T08:00&pattern=ERROR&fmt=txt"
```

---

## 14. Kolejność pierwszeństwa przy rozłączaniu

```
dry_run=true          -> akcja nie leci, status skipped
router.mode=monitor   -> akcja dla tego routera ma status reported
orphan_policy=report  -> sesje nieznane zrodlom sa tylko raportowane
allow_missing=false   -> przy padnietym zrodle brak disconnectow sierot
action_cooldown       -> ta sama akcja dla IP nie powtorzy sie w T
missing_guard         -> blokada, gdy sierot jest zbyt duzo
force                 -> pomija max_targets w shellu i API
```

Wybór metody: `auto` = accel -> telnet, NE8000 -> ssh. Jawne `radius` działa tylko dla NE8000.
