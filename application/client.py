"""Model sesji PPPoE: pełne dane z routera (raw) + dane z baz (db) + NAT."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta


def human_duration(seconds):
    """3600 -> '01:00:00', 90061 -> '1d 01:01:01'."""
    if seconds is None:
        return None
    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        return None
    days, rest = divmod(abs(seconds), 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    sign = "-" if seconds < 0 else ""
    if days:
        return f"{sign}{days}d {hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{sign}{hours:02d}:{minutes:02d}:{secs:02d}"


def human_bytes(value):
    try:
        value = float(value or 0)
    except (TypeError, ValueError):
        return "0 B"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(value) < 1024.0:
            return f"{value:,.1f} {unit}"
        value /= 1024.0
    return f"{value:,.1f} PiB"


@dataclass
class ClientPPPoE:
    # identyfikacja
    id: object = None
    client_id: object = None
    username: str = ""
    pppoe_ip: str = ""
    pppoe_ip6: str | None = None
    pppoe_ip6_dp: str | None = None
    mac: str = ""
    iface: str = ""
    # QoS: KANONICZNIE "down/up" w kbps
    band: str | None = None
    # stan
    state: str | None = None
    started: bool | None = None
    canceled: bool | None = None
    renounced: bool | None = None
    # liczniki
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_pkts: int = 0
    tx_pkts: int = 0
    uptime: int | None = None
    # opis
    description: str | None = None
    firewall: list = field(default_factory=list)
    # pochodzenie
    router: str | None = None
    src: str | None = None

    # ---------------- NOWE: pełne dane zapamiętane w całości ----------------
    raw: dict = field(default_factory=dict)        # wszystkie parametry z "display access-user"
    db: dict = field(default_factory=dict)         # scalone dane z ISAS/MMS (client_id, opis, band...)
    nat444: list = field(default_factory=list)     # sesje NAT444 (porty!) - dociągane na żądanie
    nat1n: list = field(default_factory=list)      # historia NAT 1:1/1:N
    collected_at: float | None = None               # kiedy pobrano z routera
    seen_at: float | None = None                    # ostatnio widziana w cyklu

    # ------------------------------------------------------------------ pomocnicze
    def band_pair(self):
        """'100000/50000' -> (100000, 50000) = (down, up)."""
        if not self.band:
            return None, None
        try:
            down, up = str(self.band).split("/")[:2]
            return int(float(down)), int(float(up))
        except (ValueError, AttributeError):
            return None, None

    def param(self, name, default=None):
        """Dowolny parametr z routera: c.param('Outbound cir')."""
        return self.raw.get(name, default)

    def params(self):
        return dict(self.raw)

    def raw_rows(self):
        """[[parametr, wartość]] bez kluczy technicznych (_router, _iface)."""
        return [[k, v] for k, v in sorted(self.raw.items()) if not str(k).startswith("_")]

    def uptime_human(self):
        return human_duration(self.uptime)

    def connected_at(self):
        if not self.uptime:
            return None
        return (datetime.now() - timedelta(seconds=int(self.uptime))).strftime("%Y-%m-%d %H:%M:%S")

    def counters(self):
        return {
            "rx": human_bytes(self.rx_bytes), "tx": human_bytes(self.tx_bytes),
            "rx_pkts": self.rx_pkts, "tx_pkts": self.tx_pkts,
        }

    def nat_active(self):
        """Aktualne mapowanie NAT444: public_ip:port_start-port_end."""
        active = [n for n in self.nat444 if n.get("active")]
        if not active:
            return None
        item = active[0]
        return f"{item.get('public_ip')}:{item.get('port_start')}-{item.get('port_end')}"

    def merge_db(self, other):
        """Uzupełnia braki danymi z bazy (MMS/ISAS)."""
        if other is None:
            return self
        self.client_id = self.client_id if self.client_id is not None else other.client_id
        self.description = self.description or other.description
        if not self.band:
            self.band = other.band
        if self.started is None:
            self.started = other.started
        self.db = {
            "id": other.id,
            "client_id": other.client_id,
            "username": other.username,
            "description": other.description,
            "band": other.band,
            "started": other.started,
            "src": other.src,
        }
        return self

    # ------------------------------------------------------------------ serializacja
    def to_dict(self, include_raw: bool = True) -> dict:
        data = asdict(self)
        data["band"] = self.band
        data["firewall"] = list(self.firewall or [])
        data["uptime_human"] = self.uptime_human()
        if not include_raw:
            data["raw"] = {}
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "ClientPPPoE":
        known = set(cls.__dataclass_fields__)
        payload = {k: v for k, v in (data or {}).items() if k in known}
        return cls(**payload)

    def short(self) -> str:
        return f"{self.username}@{self.pppoe_ip} band={self.band} src={self.src}"

    def __repr__(self) -> str:
        return f"<ClientPPPoE {self.short()}>"