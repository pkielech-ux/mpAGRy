"""Normalizacja danych sieciowych używanych przez accela, NE8000 i compare."""
from __future__ import annotations

import ipaddress
import re
from typing import Any


EMPTY = {"", "-", "none", "null", "n/a", "invalid", "unknown"}


def clean_ip4(value: Any) -> str | None:
    """10.0.0.1/32 -> 10.0.0.1. Inne wartości -> None."""
    if value is None:
        return None
    text = str(value).strip()
    if text.lower() in EMPTY:
        return None
    text = text.split("/", 1)[0]
    try:
        return str(ipaddress.IPv4Address(text))
    except (ipaddress.AddressValueError, ValueError):
        return None


"""Re-export helperów sieciowych dla starszych modułów."""
from .client import (
    clean_ip4,
    extract_session_id,
    first_int,
    hms_to_seconds,
    human_bytes,
    human_duration,
    human_duration_long,
    iface_vlan,
    kbyte_per_min_to_kbps,
    norm_mac,
    norm_prefix,
    parse_bytes_value,
)

__all__ = [
    "clean_ip4", "extract_session_id", "first_int", "hms_to_seconds",
    "human_bytes", "human_duration", "human_duration_long", "iface_vlan",
    "kbyte_per_min_to_kbps", "norm_mac", "norm_prefix", "parse_bytes_value",
]


def norm6(value: Any, released_to_none=True, zero_to_64=True) -> str | None:
    """Sieć IPv6 w postaci kanonicznej.

    puste/invalid/::/0/Released -> None
    X::Y/0 -> X::Y/64 (gNMI zwraca /0 dla wydania Released)
    adres z hostowymi bitami -> adres sieci
    """
    if value is None:
        return None
    text = str(value).strip().lower()
    if text.lower() in EMPTY or "released" in text:
        return None

    # Usuwamy dopisek Radius/Released itp., ale sam adres zostawiamy.
    text = re.sub(r"\(.*?\)", "", text).strip()
    if text in EMPTY or text == "::" or text == "::/0":
        return None

    try:
        addr, sep, plen = text.rpartition("/")
        if not sep:
            return str(ipaddress.IPv6Network(text + "/128", strict=False))
        if plen == "0" and zero_to_64:
            plen = "64"
        return str(ipaddress.IPv6Network(addr + "/" + plen, strict=False))
    except ValueError:
        return None


def parse_bytes_value(value: Any) -> int:
    """int, '1234', '(hi,lo)', {'high':hi,'low':lo}, '1.5 GiB' -> bajty."""
    if value is None or isinstance(value, bool):
        return int(value or 0)
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, dict):
        for hi in ("high", "High", "hi"):
            if hi in value:
                low = value.get("low", value.get("Low", 0)) or 0
                try:
                    return (int(value[hi]) << 32) + int(low)
                except (TypeError, ValueError):
                    return 0
        for key in ("value", "bytes", "count"):
            if key in value:
                return parse_bytes_value(value[key])
        return 0

    text = str(value).strip()
    match = re.fullmatch(r"\((\d+),(\d+)\)", text)
    if match:
        return (int(match.group(1)) << 32) + int(match.group(2))

    match = re.match(r"^([\d.,]+)\s*([kmgtp]?i?b)?", text.lower())
    if not match:
        return 0
    try:
        number = float(match.group(1).replace(",", "."))
    except ValueError:
        return 0
    unit = match.group(2) or "b"
    mult = {
        "b": 1, "kb": 1000, "mb": 1000**2, "gb": 1000**3, "tb": 1000**4,
        "kib": 1024, "mib": 1024**2, "gib": 1024**3, "tib": 1024**4,
    }.get(unit, 1)
    return int(number * mult)


def hms_to_seconds(value: Any) -> int | None:
    """'58.12:41:32', '12:41:32', '3600', '1d 02:03:04' -> sekundy."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or text in EMPTY:
        return None

    m = re.fullmatch(r"(\d+)\.(\d{1,2}):(\d{1,2}):(\d{1,2})", text)
    if m:
        d, h, mi, s = (int(x) for x in m.groups())
        return d * 86400 + h * 3600 + mi * 60 + s

    m = re.fullmatch(r"(\d+)\s*d(?:ay)?s?[, ]\s*(\d{1,2}):(\d{1,2}):(\d{1,2})",
                     text, re.I)
    if m:
        d, h, mi, s = (int(x) for x in m.groups())
        return d * 86400 + h * 3600 + mi * 60 + s

    m = re.fullmatch(r"(\d{1,4}):(\d{1,2}):(\d{1,2})", text)
    if m:
        h, mi, s = (int(x) for x in m.groups())
        return h * 3600 + mi * 60 + s

    m = re.fullmatch(r"(\d{1,4}):(\d{1,2})", text)
    if m:
        mi, s = (int(x) for x in m.groups())
        return mi * 60 + s

    try:
        return int(text)
    except ValueError:
        return None


def norm_band(value: Any) -> str | None:
    """'614400/102400' albo '614400/102400(kbps)(Radius)' -> '614400/102400'."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in EMPTY:
        return None
    nums = re.findall(r"\d+(?:\.\d+)?", text)
    if len(nums) >= 2:
        return "%s/%s" % (int(float(nums[0])), int(float(nums[1])))
    if len(nums) == 1:
        return "%s/%s" % (int(float(nums[0])), int(float(nums[0])))
    return None


def norm_mac(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip().lower()
    digits = re.sub(r"[^0-9a-f]", "", text)
    return digits if len(digits) == 12 else text


def group_interface(client: Any) -> str:
    """Interfejs dla statystyk: accel inbound-if; NE pełny access-interface."""
    for key in ("inbound_if", "inbound-if", "inbound_interface"):
        value = getattr(client, key, None)
        if value:
            return str(value).strip().lower()
    raw = getattr(client, "raw", {}) or {}
    for key in ("inbound-if", "inbound_if", "inbound-interface"):
        value = raw.get(key)
        if value:
            return str(value).strip().lower()
    return str(getattr(client, "iface", "") or "").strip().lower()


class AccessUsers(dict):
    """Wynik 'display access-user ...': login -> parametry sesji."""

    def __init__(self):
        super().__init__()
        self.duplicates = {}

    def get_param(self, username, param, default=None):
        return self.get(username, {}).get(param, default)

    def column(self, param):
        return {
            user: params.get(param)
            for user, params in self.items()
        }

    def find(self, param, value):
        return [
            user
            for user, params in self.items()
            if params.get(param) == value
        ]

    def parameters(self):
        names = {}
        for params in self.values():
            names.update(dict.fromkeys(params))
        return list(names)

