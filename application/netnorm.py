"""Normalizacja danych sieciowych uzywanych przez accela, NE8000 i compare."""
from __future__ import annotations

import ipaddress
import re
from typing import Any

EMPTY = {"", "-", "none", "null", "n/a", "invalid", "unknown"}


def clean_ip4(value: Any) -> str | None:
    """10.0.0.1/32 -> 10.0.0.1. Inne wartosci -> None."""
    if value is None:
        return None

    text = str(value).strip()
    if text.lower() in EMPTY:
        return None

    text = text.split("/", 1)[0]
    try:
        address = ipaddress.IPv4Address(text)
    except (ipaddress.AddressValueError, ValueError):
        return None

    if str(address) in ("0.0.0.0", "255.255.255.255"):
        return None
    return str(address)


def norm6(value: Any, released_to_none=True, zero_to_64=True) -> str | None:
    """Siec IPv6 w postaci kanonicznej.

    puste/invalid/::/0/Released -> None
    X::Y/0 -> X::Y/64 (gNMI dla leasingu Released zwraca /0)
    adres z hostowymi bitami -> adres sieci
    """
    if value is None:
        return None

    text = str(value).strip().lower()
    if text in EMPTY:
        return None
    if released_to_none and "released" in text:
        return None

    # Usuwamy dopisek Radius/Released itp., ale sam adres zostawiamy.
    text = re.sub(r"\(.*?\)", "", text).strip()
    if text in EMPTY or text in ("::", "::/0"):
        return None

    try:
        addr, separator, prefix_len = text.rpartition("/")
        if not separator:
            return str(ipaddress.IPv6Network(text + "/128", strict=False))

        if prefix_len == "0" and zero_to_64:
            prefix_len = "64"
        return str(ipaddress.IPv6Network(addr + "/" + prefix_len, strict=False))
    except ValueError:
        return None


def parse_bytes_value(value: Any) -> int:
    """int, '1234', '(hi,lo)', {'high':hi,'low':lo}, '1.5 GiB' -> bajty."""
    if value is None:
        return 0
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)

    if isinstance(value, dict):
        for high in ("high", "High", "hi"):
            if high in value:
                low = value.get("low", value.get("Low", 0)) or 0
                try:
                    return (int(value[high]) << 32) + int(low)
                except (TypeError, ValueError):
                    return 0
        for key in ("value", "bytes", "packets", "count"):
            if key in value:
                return parse_bytes_value(value[key])
        return 0

    text = str(value).strip()
    match = re.fullmatch(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)", text)
    if match:
        return (int(match.group(1)) << 32) + int(match.group(2))

    match = re.match(
        r"^([\d.,]+)\s*"
        r"(B|KB|KiB|MB|MiB|GB|GiB|TB|TiB|PB|PiB|K|M|G|T|P)?",
        text,
        re.I,
    )
    if not match:
        return 0

    try:
        number = float(match.group(1).replace(",", "."))
    except ValueError:
        return 0

    unit = (match.group(2) or "B").lower()
    multipliers = {
        "b": 1,
        "k": 1024, "kb": 1024, "kib": 1024,
        "m": 1024 ** 2, "mb": 1024 ** 2, "mib": 1024 ** 2,
        "g": 1024 ** 3, "gb": 1024 ** 3, "gib": 1024 ** 3,
        "t": 1024 ** 4, "tb": 1024 ** 4, "tib": 1024 ** 4,
        "p": 1024 ** 5, "pb": 1024 ** 5, "pib": 1024 ** 5,
    }
    return int(number * multipliers.get(unit, 1))


def hms_to_seconds(value: Any) -> int | None:
    """'58.12:41:32', '12:41:32', '3600', '1d 02:03:04' -> sekundy."""
    if value is None:
        return None

    text = str(value).strip()
    if not text or text in EMPTY:
        return None

    match = re.fullmatch(
        r"(\d+)\.(\d{1,2}):(\d{1,2}):(\d{1,2})",
        text,
    )
    if match:
        days, hours, minutes, seconds = (
            int(part) for part in match.groups()
        )
        return days * 86400 + hours * 3600 + minutes * 60 + seconds

    match = re.fullmatch(
        r"(\d+)\s*d(?:ay)?s?[, ]\s*"
        r"(\d{1,2}):(\d{1,2}):(\d{1,2})",
        text,
        re.I,
    )
    if match:
        days, hours, minutes, seconds = (
            int(part) for part in match.groups()
        )
        return days * 86400 + hours * 3600 + minutes * 60 + seconds

    match = re.fullmatch(r"(\d{1,4}):(\d{1,2}):(\d{1,2})", text)
    if match:
        hours, minutes, seconds = (
            int(part) for part in match.groups()
        )
        return hours * 3600 + minutes * 60 + seconds

    match = re.fullmatch(r"(\d{1,4}):(\d{1,2})", text)
    if match:
        minutes, seconds = (
            int(part) for part in match.groups()
        )
        return minutes * 60 + seconds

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

    numbers = re.findall(r"\d+(?:\.\d+)?", text)
    if len(numbers) >= 2:
        return "%s/%s" % (
            int(float(numbers[0])),
            int(float(numbers[1])),
        )
    if len(numbers) == 1:
        return "%s/%s" % (
            int(float(numbers[0])),
            int(float(numbers[0])),
        )
    return None


def norm_mac(value: Any) -> str:
    if value is None:
        return ""

    text = str(value).strip().lower()
    digits = re.sub(r"[^0-9a-f]", "", text)
    return digits if len(digits) == 12 else text


def group_interface(client: Any) -> str:
    """Interfejs dla statystyk: accel inbound-if; NE pelny access-interface."""
    for key in ("inbound_if", "inbound-if", "inbound_interface"):
        value = getattr(client, key, None)
        if value:
            return str(value).strip().lower()

    raw = getattr(client, "raw", {}) or {}
    if isinstance(raw, dict):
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