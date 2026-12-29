import pytest

from yaqith import alerts, monitor, report
from yaqith.checks import Certificate, Result, Scan
from yaqith.config import Config, PortScan, Service, load

NOW = 1_800_000_000
A, B = Service("a", "Site A", "https://a.test/"), Service("b", "Site B", "https://b.test/")
DRILL = Service("d", "Drill", "https://d.test/", drill=True)
SCAN = PortScan("s", "Server", "s.test", expected=(22,), ports=(22, 3306))
CONFIG = Config((A, B, DRILL), (SCAN,), names={"a": "Site A", "b": "Site B", "d": "Drill",
                                               "s": "Server"})


def up(service):
    return Result(service, True, 100, 200)


def down(service, why="No answer in time"):
    return Result(service, False, error=why)


def messages(store):
    return [a["message"] for a in store.waiting_alerts()]


def test_an_outage_from_start_to_end(store):
    monitor.record_results(store, CONFIG, [up("a"), up("b")], NOW)
    assert messages(store) == []
    for minute in (5, 10, 15):
        monitor.record_results(store, CONFIG, [down("a"), up("b")], NOW + minute * 60)
    assert messages(store) == ["DOWN: Site A. No answer in time."]
    monitor.record_results(store, CONFIG, [up("a"), up("b")], NOW + 45 * 60)
    assert messages(store)[1:] == ["UP: Site A is back after about 40 min."]
    incident, = store.incidents()
    assert incident["ended_at"] - incident["started_at"] == 40 * 60


def test_everything_down_means_we_are_offline(store):
    assert not monitor.record_results(store, CONFIG, [down("a"), down("b"), down("d")], NOW)
    assert store.first_check() is None and messages(store) == []


def test_a_drill_never_alerts_and_is_not_an_outage(store):
    monitor.record_results(store, CONFIG, [up("a"), up("b"), down("d")], NOW)
    assert messages(store) == []
    data = report.build(store, CONFIG, NOW)
    assert data["incidents"] == [] and data["services"][2]["up"] is False


def test_a_certificate_warns_once_and_again_after_renewal(store):
    def round_(expires, now):
        monitor.record_security(store, CONFIG, [up("a")], {"a": Certificate(True, expires)}, now)
    day = 86400
    round_(NOW + 20 * day, NOW)
    assert messages(store) == []
    round_(NOW + 20 * day, NOW + 8 * day)
    round_(NOW + 20 * day, NOW + 9 * day)
    assert messages(store) == ["CERTIFICATE: Site A's certificate expires in 12 days."]
    round_(NOW + 100 * day, NOW + 10 * day)
    round_(NOW + 100 * day, NOW + 99 * day)
    assert len(messages(store)) == 2


def test_a_new_open_port_alerts_once(store):
    monitor.record_scan(store, SCAN, Scan([22], [22, 3306]), NOW)
    assert messages(store) == []
    for _ in range(2):
        monitor.record_scan(store, SCAN, Scan([22, 3306], [22, 3306]), NOW)
    assert messages(store) == ["PORT: 3306 (MySQL) is now open on Server."]


def test_alerts_wait_until_they_are_delivered(store):
    store.add_alert("a", NOW, "one")
    store.add_alert("a", NOW, "two")

    def broken(_):
        raise OSError
    inbox = []
    assert alerts.deliver(store, [broken]) == 0
    assert alerts.deliver(store, [broken, inbox.append]) == 2
    assert alerts.deliver(store, [inbox.append]) == 0
    assert inbox == ["one\ntwo"]


def test_the_report_counts_correctly(store):
    for i in range(10):
        monitor.record_results(
            store, CONFIG, [down("a") if i == 3 else up("a"), up("b")], NOW - 3000 + i * 300)
    data = report.build(store, CONFIG, NOW)
    day = data["services"][0]["views"]["day"]
    assert day["checks"] == 10 and day["uptime"] == 90 and day["typical"] == 100
    assert sum(p[3] for p in day["points"]) == 10 and sum(p[2] for p in day["points"]) == 1
    assert data["checked"] == NOW - 300 and data["services"][0]["up"] is True


def test_the_incident_log_and_the_calendar(store):
    for i, ok in enumerate([True, False, False, True]):
        monitor.record_results(
            store, CONFIG, [up("a") if ok else down("a"), up("b")], NOW - 2 * 86400 + i * 600)
    data = report.build(store, CONFIG, NOW)
    incident, = data["incidents"]
    assert incident["failed"] == 2 and data["recovery"] == 1200
    days = data["services"][0]["days"]
    assert len(days) == 30 and days[-1][0] <= NOW < days[-1][0] + 86400
    assert sum(d[1] for d in days) == 2 and sum(d[2] for d in days) == 4
    assert (days[0][0] + 3 * 3600) % 86400 == 0


def test_old_checks_are_deleted(store):
    monitor.record_results(store, CONFIG, [up("a"), up("b")], NOW - 100 * 86400)
    monitor.record_results(store, CONFIG, [up("a"), up("b")], NOW)
    store.forget_before(NOW - 90 * 86400)
    assert store.first_check() == NOW


def test_the_login_can_touch_nothing_else(store):
    if not store.postgres:
        pytest.skip("PostgreSQL only")
    import psycopg

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        store.run("SELECT * FROM public.private_things")
    store.db.rollback()


def test_the_real_targets_file_is_valid():
    config = load()
    assert any(s.drill for s in config.services) and config.names["wasl"]


def test_mistakes_in_targets_are_refused(tmp_path):
    path = tmp_path / "t.toml"
    for text in ("", '[[service]]\nid="a"\nname="A"\nurl="ftp://x"',
                 '[[service]]\nid="a"\nname="A"\nurl="tcp://x"',
                 '[[service]]\nid="a"\nname="A"\nurl="https://x"\n' * 2):
        path.write_text(text)
        with pytest.raises(ValueError):
            load(path)
