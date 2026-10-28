"""Wspólny model sesji PPPoE - używany przez router.py, db.py, compare.py, api.py."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict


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
    # liczniki / volatile
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_pkts: int = 0
    tx_pkts: int = 0
    uptime: int | None = None
    # opis
    description: str | None = None
    firewall: list = field(default_factory=list)
    # pochodzenie
    router: str | None = None      # nazwa routera z config.json ("AGR34")
    src: str | None = None         # źródło danych: "AGR34" | "isas" | "mms" | ...

    # ------------------------------------------------------------------
    def band_pair(self):
        """'100000/50000' -> (100000, 50000) czyli (down, up); None gdy brak/niepoprawne."""
        if not self.band:
            return None, None
        try:
            down, up = str(self.band).split("/")[:2]
            return int(float(down)), int(float(up))
        except (ValueError, AttributeError):
            return None, None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["band"] = self.band
        data["firewall"] = list(self.firewall or [])
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "ClientPPPoE":
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in (data or {}).items() if k in known})

    def short(self) -> str:
        return f"{self.username}@{self.pppoe_ip} band={self.band} src={self.src}"

    def __repr__(self) -> str:
        return f"<ClientPPPoE {self.short()}>"