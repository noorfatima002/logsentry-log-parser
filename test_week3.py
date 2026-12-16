from detector import parse_log, parse_lines, load_events, build_alerts

LINUX = "Dec 15 10:00:01 vm sshd[1]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2"


def test_linux_line_parsed():
    events = parse_log([LINUX], fmt="linux")
    assert len(events) == 1
    assert events[0][1] == "admin" and events[0][2] == "1.2.3.4"


def test_bad_line_ignored():
    events, ignored = parse_lines([LINUX, "garbage line"], fmt="linux")
    assert len(events) == 1 and ignored == 1


def test_missing_file_message(capsys):
    assert load_events("no_such_file.log", "simple") is None
    assert "not found" in capsys.readouterr().out


def test_empty_file_message(tmp_path, capsys):
    f = tmp_path / "empty.log"
    f.write_text("")
    assert load_events(str(f), "simple") is None
    assert "empty" in capsys.readouterr().out


def test_alert_has_fields():
    lines = [f"Dec 15 10:00:0{i} vm sshd[1]: Failed password for root from 9.9.9.9 port 22 ssh2" for i in range(5)]
    alerts = build_alerts(parse_log(lines, fmt="linux"), threshold=5, window_minutes=2)
    assert len(alerts) == 1
    assert alerts[0]["ip"] == "9.9.9.9" and alerts[0]["count"] == 5
