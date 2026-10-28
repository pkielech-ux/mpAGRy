from application.client import ClientPPPoE
from application.compare import Comparator

cfg = {"verbose": False, "pppoe": {
    "reconnect_on": ["pppoe_ip6", "pppoe_ip6_dp", "username"],
    "missing_guard": {"enabled": True, "max_actions": 2, "max_ratio": 0.5},
    "disconnect_missing": True, "min_uptime": 300,
}}


def client(**kw):
    base = dict(username="a@multiplay.pl", pppoe_ip="10.0.0.1", band="100000/100000",
                pppoe_ip6="2001:db8:1::/64", uptime=1000, src="isas")
    base.update(kw)
    return ClientPPPoE(**base)


def test_band_change_poa():
    diff = Comparator(cfg).compare({"10.0.0.1": client(band="100000/100000")},
                                   {"10.0.0.1": client(band="50000/20000")})
    assert len(diff.actions) == 1
    action = diff.actions[0]
    assert action.kind == "coa"
    assert (action.down, action.up) == (50000, 20000)


def test_ipv6_change_disconnect():
    diff = Comparator(cfg).compare({"10.0.0.1": client(pppoe_ip6="2001:db8:1::/64")},
                                   {"10.0.0.1": client(pppoe_ip6="2001:db8:2::/64")})
    assert [a.kind for a in diff.actions] == ["disconnect"]


def test_ipv6_norm_no_false_positive():
    diff = Comparator(cfg).compare({"10.0.0.1": client(pppoe_ip6="2001:DB8:1:0::/64")},
                                   {"10.0.0.1": client(pppoe_ip6="2001:db8:1::/64")})
    assert diff.actions == []


def test_missing_session_guard():
    actual = {f"10.0.0.{i}": client(pppoe_ip=f"10.0.0.{i}") for i in range(1, 6)}
    diff = Comparator(cfg).compare(actual, {}, allow_missing=True)
    assert diff.actions == []          # guard zadziałał
    assert diff.blocked_reason


def test_missing_session_disconnect_when_small():
    actual = {"10.0.0.1": client()}
    diff = Comparator(cfg).compare(actual, {}, allow_missing=True)
    assert [a.kind for a in diff.actions] == ["disconnect"]


def test_no_disconnect_on_incomplete_data():
    actual = {"10.0.0.1": client()}
    diff = Comparator(cfg).compare(actual, {}, allow_missing=False)
    assert diff.actions == []


def test_counters_ignored():
    diff = Comparator(cfg).compare({"10.0.0.1": client(rx_bytes=1)},
                                   {"10.0.0.1": client(rx_bytes=999)})
    assert diff.actions == [] and diff.ignored == []