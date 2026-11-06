def test_transient_metadata_does_not_hide_band_change():
    old = client(band="600/100")
    new = client(band="50/10")

    old.router = "AGR34"
    old.router_kind = "huawei"
    old.router_group = "default"
    old.router_mode = "enforce"
    old.collected_at = 100
    old.seen_at = 100

    new.router = None
    new.router_kind = None
    new.router_group = None
    new.router_mode = None
    new.collected_at = None
    new.seen_at = None

    diff = Comparator(cfg).compare(
        {"10.16.64.115/32": old},
        {"10.16.64.115": new},
    )

    assert len(diff.actions) == 1
    assert diff.actions[0].kind == "coa"
    assert (diff.actions[0].down, diff.actions[0].up) == (50, 10)