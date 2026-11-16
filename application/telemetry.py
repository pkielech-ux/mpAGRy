"""Kolektor telemetrii gRPC dla Huawei NE8000-M8 + bufor AccessUsers.

Obsługuje:
  1. Natywny Huawei gRPC Dial-Out (/huawei_dialout.gRPCDataservice/dataPublish)
  2. Cisco/MDT Dial-Out (/mdt_dialout.gRPCMdtDialout/MdtDialout)
  3. HTTP ingest z Telegrafa (POST /telemetry/ingest)

Nie wymaga generowania plikow *_pb2.py przez protoc (wlasny dekoder wire-formatu
Protobuf + obsluga encoding=json z VRP8).
"""
from __future__ import annotations

import json
import re
import threading
import time
from concurrent import futures

from .logger import Logger

try:
    import grpc
except ImportError:
    grpc = None


# ------------------------------------------------------------------ protobuf wire
def _read_varint(buf: bytes, pos: int):
    result = 0
    shift = 0
    size = len(buf)
    while pos < size:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
    raise ValueError("ucięty varint")


def _encode_varint(value: int) -> bytes:
    out = bytearray()
    val = int(value)
    while val >= 0x80:
        out.append((val & 0x7F) | 0x80)
        val >>= 7
    out.append(val & 0x7F)
    return bytes(out)


def _decode_proto_fields(buf: bytes) -> dict[int, list]:
    """Minimalny dekoder protobuf wire -> {field_number: [wartosci...]}."""
    fields: dict[int, list] = {}
    pos, size = 0, len(buf)
    while pos < size:
        tag, pos = _read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:  # varint
            val, pos = _read_varint(buf, pos)
        elif wire_type == 1:  # 64-bit
            val = int.from_bytes(buf[pos:pos + 8], "little")
            pos += 8
        elif wire_type == 2:  # length-delimited
            length, pos = _read_varint(buf, pos)
            val = buf[pos:pos + length]
            pos += length
        elif wire_type == 5:  # 32-bit
            val = int.from_bytes(buf[pos:pos + 4], "little")
            pos += 4
        else:
            break
        fields.setdefault(field_num, []).append(val)
    return fields


def _encode_ack(req_id: int) -> bytes:
    if not req_id:
        return b""
    return b"\x08" + _encode_varint(req_id)


def _as_str(val) -> str:
    if isinstance(val, bytes):
        return val.decode("utf-8", "replace")
    return str(val or "")


# ------------------------------------------------------------------ mapowanie YANG -> AccessUsers
_YANG_KEY_MAP = {
    "userindex": "User access index",
    "useraccessindex": "User access index",
    "userid": "User access index",
    "cid": "User access index",
    "accessindex": "User access index",
    "username": "User name",
    "state": "State",
    "userstate": "State",
    "domainname": "Domain name",
    "accessinterface": "User access interface",
    "useraccessinterface": "User access interface",
    "ifname": "User access interface",
    "macaddress": "User MAC",
    "usermac": "User MAC",
    "callingstationid": "Calling-station-id",
    "ipv4address": "User IP address",
    "useripaddress": "User IP address",
    "ipaddress": "User IP address",
    "framedipaddress": "User IP address",
    "ipv6ndraprefix": "User IPv6 NDRA Prefix",
    "useripv6ndraprefix": "User IPv6 NDRA Prefix",
    "ndraprefix": "User IPv6 NDRA Prefix",
    "ipv6pdprefix": "User IPv6 PD Prefix",
    "useripv6pdprefix": "User IPv6 PD Prefix",
    "pdprefix": "User IPv6 PD Prefix",
    "inboundcir": "Inbound cir",
    "upcir": "Inbound cir",
    "outboundcir": "Outbound cir",
    "downcir": "Outbound cir",
    "inboundpir": "Inbound pir",
    "outboundpir": "Outbound pir",
    "usergroup": "User-Group",
    "acctsessionid": "Accounting session ID",
    "accountingsessionid": "Accounting session ID",
    "onlinetime": "Online time (h:min:sec)",
    "onlineseconds": "Online time (h:min:sec)",
    "accesstype": "User access type",
    "useraccesstype": "User access type",
    "pevlan": "User access PeVlan",
    "cevlan": "User access CeVlan",
    "natipaddress": "NAT IP address",
    "natstartport": "NAT Start Port",
    "natendport": "NAT End Port",
    "ipv4realtimespeedinbound": "Ipv4 Realtime speed inbound",
    "ipv4realtimespeedoutbound": "Ipv4 Realtime speed outbound",
    "ipv6realtimespeedinbound": "Ipv6 Realtime speed inbound",
    "ipv6realtimespeedoutbound": "Ipv6 Realtime speed outbound",
    "sessiontimelimit": "Session time limit",
    "timeremained": "Time remained(s)",
    "vpninstance": "Vpn-Instance",
}

_HMS_CHECK = re.compile(r"^\d+:\d{1,2}:\d{1,2}$")


def _seconds_to_hms(val) -> str:
    text = str(val).strip()
    if _HMS_CHECK.match(text):
        return text
    try:
        sec = int(float(text))
    except (TypeError, ValueError):
        return text
    h, rem = divmod(max(0, sec), 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def _flatten_dict(obj: dict, out: dict | None = None) -> dict:
    """Spłaszcza zagnieżdżone obiekty YANG do płaskiego słownika parametrów."""
    out = out if out is not None else {}
    for k, v in (obj or {}).items():
        if isinstance(v, dict):
            _flatten_dict(v, out)
        elif not isinstance(v, list):
            out[k] = v
    return out


def _extract_records(node) -> list[dict]:
    """Wyciąga listę płaskich rekordów użytkowników z zagnieżdżonego JSON YANG/Telegraf."""
    found: list[dict] = []

    def walk(item):
        if isinstance(item, list):
            for sub in item:
                walk(sub)
            return
        if not isinstance(item, dict):
            return

        # Format Telegraf HTTP JSON: {"metrics": [{"fields": {...}, "tags": {...}}]}
        if "metrics" in item and isinstance(item["metrics"], list):
            for m in item["metrics"]:
                if isinstance(m, dict):
                    merged = {}
                    merged.update(m.get("tags") or {})
                    merged.update(m.get("fields") or {})
                    if merged:
                        found.append(merged)
            return

        flat = _flatten_dict(item)
        norm_keys = {_norm_key(k) for k in flat}
        if norm_keys & {"username", "useripaddress", "ipv4address", "userindex",
                        "useraccessindex", "userid"}:
            found.append(flat)
            # Rekurencyjnie szukaj też głębszych pod-list, jeśli ten obiekt to kontener
        for val in item.values():
            if isinstance(val, (list, dict)):
                walk(val)

    walk(node)
    # Deduplikacja płytkich kontenerów, jeśli wystąpiły powtórki
    unique: list[dict] = []
    seen = set()
    for rec in found:
        marker = (
            str(rec.get("user-name") or rec.get("User name") or rec.get("username") or ""),
            str(rec.get("ipv4-address") or rec.get("User IP address") or rec.get("ip") or ""),
            str(rec.get("user-id") or rec.get("User access index") or ""),
        )
        if not any(marker):
            continue
        if marker in seen:
            continue
        seen.add(marker)
        unique.append(rec)
    return unique


def yang_record_to_params(record: dict) -> dict:
    """Konwertuje rekord YANG / Telegraf na format parametrów AccessUsers."""
    params = {}
    for raw_k, raw_v in (record or {}).items():
        if raw_v is None:
            continue
        nk = _norm_key(raw_k)
        mapped = _YANG_KEY_MAP.get(nk)
        val_str = str(raw_v)
        if mapped == "Online time (h:min:sec)":
            val_str = _seconds_to_hms(val_str)
        if mapped:
            params[mapped] = val_str
        # Zachowaj także oryginalny klucz, żeby trafił do client.raw
        params.setdefault(str(raw_k), val_str)

    # Normalizacja liczników 64-bitowych do formatu "(high,low)" używanego w router.py
    counter_map = {
        "upbytes": "Up bytes number(high,low)",
        "downbytes": "Down bytes number(high,low)",
        "uppackets": "Up packets number(high,low)",
        "downpackets": "Down packets number(high,low)",
        "ipv6upbytes": "IPV6 Up bytes number(high,low)",
        "ipv6downbytes": "IPV6 Down bytes number(high,low)",
        "ipv6uppackets": "IPV6 Up packets number(high,low)",
        "ipv6downpackets": "IPV6 Down packets number(high,low)",
    }
    for raw_k, raw_v in (record or {}).items():
        nk = _norm_key(raw_k)
        target = counter_map.get(nk)
        if target and target not in params:
            try:
                num = int(float(raw_v))
                params[target] = f"({num >> 32},{num & 0xFFFFFFFF})"
            except (TypeError, ValueError):
                pass

    # Normalizacja prędkości realtime (kbps -> kbyte/min dla kbyte_per_min_to_kbps lub bezpośrednio)
    if "User access type" not in params:
        params["User access type"] = "PPPoE"
    if "State" not in params:
        params["State"] = "Used"
    return params


# ------------------------------------------------------------------ magazyn w pamięci
class TelemetryStore:
    """Przechowuje najnowsze sesje z telemetrii per router (gotowe dla AccessUsers)."""

    def __init__(self, config=None, logger=None):
        self.logger = logger or Logger()
        cfg = (config or {}).get("telemetry", {}) or {}
        self.stale_ttl = int(cfg.get("stale_ttl", 180))
        self.max_age = int(cfg.get("max_age", 180))
        self.router_aliases = {
            str(k).lower(): str(v)
            for k, v in (cfg.get("node_map") or {}).items()
        }
        # Dodaj też hosty routerów z sekcji router jako aliasy
        for name, entry in ((config or {}).get("router") or {}).items():
            if isinstance(entry, dict) and entry.get("host"):
                self.router_aliases.setdefault(str(entry["host"]).lower(), str(name))
            self.router_aliases.setdefault(str(name).lower(), str(name))

        self._lock = threading.RLock()
        # {router_name: {ip_or_key: {"params": {...}, "ts": float, "username": str}}}
        self._sessions: dict[str, dict[str, dict]] = {}
        self._last_rx: dict[str, float] = {}
        self._packets = 0
        self._records = 0

    def resolve_router(self, hint: str | None, peer_ip: str | None = None) -> str:
        for cand in (hint, peer_ip):
            if not cand:
                continue
            key = str(cand).strip().lower()
            if key in self.router_aliases:
                return self.router_aliases[key]
        return str(hint or peer_ip or "telemetry")

    def ingest_json(self, payload, router_hint=None, peer_ip=None, sensor_path=None) -> int:
        if isinstance(payload, (bytes, str)):
            text = _as_str(payload).strip()
            if not text:
                return 0
            data = json.loads(text)
        else:
            data = payload

        records = _extract_records(data)
        if not records:
            return 0

        router_name = self.resolve_router(router_hint, peer_ip)
        now = time.time()
        count = 0

        with self._lock:
            bucket = self._sessions.setdefault(router_name, {})
            for rec in records:
                params = yang_record_to_params(rec)
                uname = (params.get("User name") or "").strip().lower()
                if not uname:
                    continue
                atype = (params.get("User access type") or "pppoe").lower()
                if "pppoe" not in atype:
                    continue

                state = (params.get("State") or "").lower()
                ip = (params.get("User IP address") or "").split("(")[0].strip()
                key = ip or uname

                if state in ("offline", "deleted", "down", "stop", "unused"):
                    bucket.pop(key, None)
                    continue

                existing = bucket.get(key)
                if existing and existing.get("username") == uname:
                    merged = dict(existing["params"])
                    merged.update(params)
                    params = merged

                bucket[key] = {"params": params, "ts": now, "username": uname}
                count += 1

            self._last_rx[router_name] = now
            self._packets += 1
            self._records += count
        return count

    def ingest_proto_message(self, raw_bytes: bytes, peer_ip: str | None = None) -> int:
        """Dekoduje surowy komunikat gRPC (serviceArgs / MdtDialoutArgs / Telemetry)."""
        if not raw_bytes:
            return 0

        stripped = raw_bytes.lstrip()
        if stripped.startswith((b"{", b"[")):
            return self.ingest_json(stripped, peer_ip=peer_ip)

        outer = _decode_proto_fields(raw_bytes)
        # serviceArgs: field 2 = data (bytes), field 4 = data_json (string)
        total = 0
        for json_blob in outer.get(4, []):
            total += self.ingest_json(json_blob, peer_ip=peer_ip)

        for inner_blob in outer.get(2, []):
            if not isinstance(inner_blob, bytes):
                continue
            if inner_blob.lstrip().startswith((b"{", b"[")):
                total += self.ingest_json(inner_blob, peer_ip=peer_ip)
                continue

            telem = _decode_proto_fields(inner_blob)
            node_id = _as_str((telem.get(1) or [b""])[0])
            sensor = _as_str((telem.get(3) or [b""])[0])
            # field 14 = data_str (encoding json w Huawei Telemetry)
            for ds in telem.get(14, []):
                total += self.ingest_json(ds, router_hint=node_id,
                                          peer_ip=peer_ip, sensor_path=sensor)
            # field 7 = data_gpb (wiersze content mogą również zawierać JSON lub KV)
            for gpb in telem.get(7, []):
                if not isinstance(gpb, bytes):
                    continue
                table = _decode_proto_fields(gpb)
                for row_blob in table.get(1, []):
                    if not isinstance(row_blob, bytes):
                        continue
                    row = _decode_proto_fields(row_blob)
                    for content in row.get(2, []):
                        if isinstance(content, bytes) and content.lstrip().startswith((b"{", b"[")):
                            total += self.ingest_json(content, router_hint=node_id,
                                                      peer_ip=peer_ip, sensor_path=sensor)
        return total

    def prune(self, router_name: str | None = None) -> int:
        cutoff = time.time() - self.stale_ttl
        removed = 0
        with self._lock:
            targets = [router_name] if router_name else list(self._sessions)
            for name in targets:
                bucket = self._sessions.get(name) or {}
                stale = [k for k, v in bucket.items() if v["ts"] < cutoff]
                for k in stale:
                    bucket.pop(k, None)
                    removed += 1
        return removed

    def get_access_users(self, router_name: str, username: str | None = None,
                         max_age: int | None = None):
        """Zwraca (AccessUsers, fresh_bool) dla danego routera."""
        from .router import AccessUsers

        self.prune(router_name)
        limit = int(max_age if max_age is not None else self.max_age)
        now = time.time()
        with self._lock:
            last = self._last_rx.get(router_name)
            fresh = last is not None and (now - last) <= limit
            bucket = self._sessions.get(router_name) or {}

            result = AccessUsers()
            wanted = str(username).strip().lower() if username else None
            for item in bucket.values():
                uname = item["username"]
                if wanted and uname != wanted:
                    continue
                params = dict(item["params"])
                name = params.get("User name") or uname
                if name in result:
                    result.duplicates.setdefault(name, []).append(params)
                else:
                    result[name] = params
            return result, fresh

    def status(self) -> dict:
        self.prune()
        now = time.time()
        with self._lock:
            return {
                "packets": self._packets,
                "records_ingested": self._records,
                "stale_ttl": self.stale_ttl,
                "routers": {
                    name: {
                        "sessions": len(bucket),
                        "age_s": round(now - self._last_rx[name], 1)
                        if name in self._last_rx else None,
                    }
                    for name, bucket in self._sessions.items()
                },
            }


# ------------------------------------------------------------------ serwer gRPC
class TelemetryServer:
    """Lekki serwer gRPC (dial-out) dla Huawei NE8000-M8 bez plikow *_pb2.py."""

    def __init__(self, store: TelemetryStore, config: dict | None = None, logger=None):
        self.store = store
        self.logger = logger or Logger()
        cfg = (config or {}).get("telemetry", {}) or {}
        self.enabled = bool(cfg.get("enabled", False))
        self.host = str(cfg.get("host", "0.0.0.0"))
        self.port = int(cfg.get("port", 57400))
        self.max_workers = int(cfg.get("max_workers", 8))
        self.max_msg_mb = int(cfg.get("max_message_mb", 64))
        self.tls = cfg.get("tls") or {}
        self._server = None
        self.last_error = None

    def _peer_ip(self, context) -> str | None:
        try:
            peer = context.peer() or ""
            # format: ipv4:172.31.8.34:12345
            parts = peer.split(":")
            if len(parts) >= 2:
                return parts[1]
        except Exception:
            pass
        return None

    def _stream_handler(self, request_iterator, context):
        peer_ip = self._peer_ip(context)
        self.logger.display("1v", f"gRPC dial-out polaczenie z {peer_ip or '?'}", "TELEMETRY")
        for raw_msg in request_iterator:
            try:
                outer = _decode_proto_fields(raw_msg)
                req_id = int((outer.get(1) or [0])[0])
                cnt = self.store.ingest_proto_message(raw_msg, peer_ip=peer_ip)
                if cnt:
                    self.logger.display("2v", f"gRPC {peer_ip}: +{cnt} rekordow", "TELEMETRY")
                yield _encode_ack(req_id)
            except Exception as exc:
                self.logger.display("e1", f"gRPC decode ({peer_ip}): {exc}", "TELEMETRY")

    def start(self) -> bool:
        if not self.enabled:
            self.logger.display("2v", "Telemetria gRPC wylaczona (telemetry.enabled=false)", "TELEMETRY")
            return False
        if grpc is None:
            self.last_error = "brak biblioteki grpcio (pip install grpcio)"
            self.logger.display("e1", f"Telemetria gRPC: {self.last_error}", "TELEMETRY")
            return False

        limit_bytes = self.max_msg_mb * 1024 * 1024
        server = grpc.server(
            futures.ThreadPoolExecutor(max_workers=self.max_workers),
            options=[
                ("grpc.max_receive_message_length", limit_bytes),
                ("grpc.max_send_message_length", limit_bytes),
            ],
        )

        rpc_handler = grpc.stream_stream_rpc_method_handler(
            self._stream_handler,
            request_deserializer=lambda b: b,
            response_serializer=lambda b: b,
        )

        # Obsługa obu nazw serwisów (Huawei dial-out + Cisco/Telegraf MDT)
        server.add_generic_rpc_handlers((
            grpc.method_handlers_generic_handler(
                "huawei_dialout.gRPCDataservice", {"dataPublish": rpc_handler}
            ),
            grpc.method_handlers_generic_handler(
                "mdt_dialout.gRPCMdtDialout", {"MdtDialout": rpc_handler}
            ),
        ))

        bind = f"{self.host}:{self.port}"
        if self.tls.get("enabled"):
            with open(self.tls["certfile"], "rb") as f:
                cert = f.read()
            with open(self.tls["keyfile"], "rb") as f:
                key = f.read()
            creds = grpc.ssl_server_credentials([(key, cert)])
            server.add_secure_port(bind, creds)
        else:
            server.add_insecure_port(bind)

        server.start()
        self._server = server
        self.logger.display("p2", f"Telemetria gRPC slucha na {bind}", "TELEMETRY")
        return True

    def stop(self):
        if self._server is not None:
            self._server.stop(grace=2)
            self._server = None

    def status(self) -> dict:
        return {
            "enabled": self.enabled,
            "running": self._server is not None,
            "bind": f"{self.host}:{self.port}",
            "last_error": self.last_error,
            **self.store.status(),
        }