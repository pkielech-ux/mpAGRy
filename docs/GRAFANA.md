# Grafana + Prometheus dla MPAGR

## Metryki w `/metrics`

Metryki per login (etykiety: `login`, `router`, `router_kind`, `ip`):

| metryka | znaczenie |
|---|---|
| `mpagr_session_download_kbps` | aktualny download (kbps) |
| `mpagr_session_upload_kbps` | aktualny upload (kbps) |
| `mpagr_session_band_down_kbps` | **threshold** – limit z band (kbps) |
| `mpagr_session_band_up_kbps` | **threshold** – limit z band (kbps) |
| `mpagr_session_uptime_seconds` | czas sesji |
| `mpagr_session_rx_bytes` / `_tx_bytes` | liczniki |
| `mpagr_session_started` | 1 = umowa aktywna, 0 = zablokowana |
| `mpagr_session_info` | 1 (do join-ów w tabelach) |

Agregaty: `mpagr_up`, `mpagr_cache_sessions`, `mpagr_cache_age_seconds`,
`mpagr_jobs_queued`, `mpagr_blocked`,
`mpagr_router_up{router,kind,group,mode}`.

Wartości `*_kbps` są w kilobitach – w Grafanie ustaw unit `kbps`.

## Kardynalność

`per_login: true` = ~1 seria na sesję na metrykę. Przy 25 000 sesji i 10 metrykach
to ~250 000 serii. Ustaw `scrape_interval: 30s` i retencję 90 dni.
Jeśli za dużo: `"per_login": false` (zostają agregaty).

## 1. Prometheus

```bash
sudo mkdir -p /etc/prometheus/scrape.d
sudo cp docs/prometheus/mpagr-scrape.yml /etc/prometheus/scrape.d/
# w /etc/prometheus/prometheus.yml upewnij się, że jest:
#   scrape_configs:
#     - job_name: mpagr ...   (wklej sekcję z mpagr-scrape.yml)
sudo promtool check config /etc/prometheus/prometheus.yml
sudo systemctl reload prometheus
```

Weryfikacja: `http://prometheus:9090/targets` – job `mpagr` = UP,
`http://prometheus:9090/graph` – `mpagr_cache_sessions` pokazuje wartość.

## 2. Grafana

1. Configuration → Data sources → Add Prometheus (URL twojej instancji).
2. Dashboards → Import → Upload JSON → `docs/grafana/mpagr-dashboard.json`.
3. Zmienne: `DS` (datasource), `login` (wielokrotny wybór).

Dashboard zawiera:
- **download / upload** per login (linia ciągła),
- **limit z band** (linia kreskowana) – natychmiast widać kto siedzi na maksie,
- kafelki: sesje w cache, wiek cache, routery UP, kolejka jobów,
- tabelę aktywnych sesji.

## 3. Alerty – przykład

```yaml
groups:
  - name: mpagr
    rules:
      - alert: MpagrCacheStale
        expr: mpagr_cache_age_seconds > 300
        for: 5m
        labels: { severity: warning }
        annotations: { summary: "Cache sesji MPAGR nie odświeża się" }

      - alert: MpagrRouterDown
        expr: mpagr_router_up == 0
        for: 2m
        labels: { severity: critical }
        annotations: { summary: "Router {{ $labels.router }} nie odpowiada" }

      - alert: MpagrSaturationHigh
        expr: |
          mpagr_session_download_kbps
            / on(login) group_left mpagr_session_band_down_kbps > 0.95
        for: 10m
        labels: { severity: info }
        annotations: { summary: "{{ $labels.login }} na 95% limitu download" }
```

## 4. Dwie historie, dwa cele

| potrzeba | narzędzie | gdzie |
|---|---|---|
| dokładne próbki sesji, timeline, audyt „kiedy miał jakie IP" | MySQL `agry.session_history` | `application/history.py` |
| trendy metryk, alerty, wykresy w Grafanie | Prometheus TSDB | ten dokument |

MySQL tworzy tabelę sam przy pierwszym zapisie próbki (po pierwszym cyklu watch).

Ręcznie:

```bash
python3 - <<'PY'
import json
from application.history import HistoryDB
store = HistoryDB(json.load(open("data/config.json")))
print("tabela:", store.ensure_table() or store.last_error)
PY
```

Retencja: `history_db.retention_days` (domyślnie 30 dni), czyszczona co
`prune_every` sekund automatycznie.