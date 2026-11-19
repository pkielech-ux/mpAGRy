"""application/telemetry.py - warstwa zgodnosci (single source of truth).

Magazyn, normalizacja i endpoint zyja w application.gnmi_dialin
(obsluguje i dial-in gnmic, i POST z Telegrafa). Ten plik utrzymuje
stare importy, zeby nie ruszac reszty kodu.
"""
from .gnmi_dialin import (  # noqa: F401
    STORE, TelemetryAccessUsers, TelemetryStore, create_telemetry_router,
    extract_from_gnmic, extract_user_nodes, flatten_leaves, to_params,
)

__all__ = ["STORE", "TelemetryStore", "TelemetryAccessUsers",
           "create_telemetry_router", "to_params", "extract_from_gnmic",
           "extract_user_nodes", "flatten_leaves", "get_store"]


def get_store(ctx=None):
    return getattr(ctx, "telemetry_store", None) or STORE