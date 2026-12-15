from detector import parse_log, flag_ips


def make_logs(ip, times, user="admin"):
    return [f"2026-12-15 {t} FAILED_LOGIN user={user} ip={ip}" for t in times]


def test_burst_is_flagged():
    lines = make_logs("1.1.1.1", ["10:00:00", "10:00:10", "10:00:20", "10:00:30", "10:00:40"])
    assert "1.1.1.1" in flag_ips(parse_log(lines), threshold=5, window_minutes=2)


def test_spread_over_hour_not_flagged():
    lines = make_logs("2.2.2.2", ["10:00:00", "10:12:00", "10:24:00", "10:36:00", "10:48:00"])
    assert "2.2.2.2" not in flag_ips(parse_log(lines), threshold=5, window_minutes=2)


def test_below_threshold_not_flagged():
    lines = make_logs("3.3.3.3", ["10:00:00", "10:00:10", "10:00:20", "10:00:30"])
    assert "3.3.3.3" not in flag_ips(parse_log(lines), threshold=5, window_minutes=2)


def test_config_is_changeable():
    lines = make_logs("4.4.4.4", ["10:00:00", "10:00:10", "10:00:20"])
    assert "4.4.4.4" in flag_ips(parse_log(lines), threshold=3, window_minutes=1)
