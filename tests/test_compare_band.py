from application.client import ClientPPPoE
from application.compare import Comparator


CFG = {
    "verbose": False,
    "pppoe": {
        "reconnect_on": ["pppoe_ip6", "pppoe_ip6_dp", "username"],
        "min_uptime": 300,
        "coa_min_uptime": 0,
        "orphan_policy": "report",
    },
}

IP = "10.16.64.115"


def client(band, kind="huawei", mode="enforce", started=True):
    return ClientPPPoE(
        username="testtest@multiplay.pl",
        pppoe_ip=IP,
        band=band,
        router="AGR34",
        router_kind=kind,
        router_mode=mode,
        started=started,
        uptime=1000,
        src="test",
    )


def test_band_difference_generates_coa():
    diff = Comparator(CFG).compare(
        {IP: client("16/1")},
        {IP: client("6144/1024")},
    )
    assert len(diff.actions) == 1
    action = diff.actions[0]
    assert action.kind == "coa"
    assert action.router == "AGR34"
    assert (action.down, action.up) == (6144, 1024)
    assert diff.ignored == []


def test_monitor_only_reports_without_action():
    diff = Comparator(CFG).compare(
        {IP: client("16/1", kind="accel", mode="monitor")},
        {IP: client("6144/1024", kind="accel", mode="monitor")},
    )
    assert diff.actions == []
    assert len(diff.monitored) == 1


def test_accel_enforce_generates_action_for_telnet_executor():
    diff = Comparator(CFG).compare(
        {IP: client("16/1", kind="accel", mode="enforce")},
        {IP: client("6144/1024", kind="accel", mode="enforce")},
    )
    assert len(diff.actions) == 1
    assert diff.actions[0].kind == "coa"


def test_ipv4_with_and_without_mask_is_the_same_session():
    desired = client("6144/1024")
    diff = Comparator(CFG).compare(
        {IP: client("16/1")},
        {IP + "/32": desired},
    )
    assert len(diff.actions) == 1
    assert diff.actions[0].kind == "coa"


def test_identical_band_does_nothing():
    diff = Comparator(CFG).compare(
        {IP: client("6144/1024")},
        {IP: client("6144/1024")},
    )
    assert diff.actions == []
    assert diff.changed == []