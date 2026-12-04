import json
import time

from app.classes.shared.auth_tracker import (
    ANTI_LOCKOUT_REQUEST,
    LOGIN_FAILURE,
    AuthTracker,
)

IP = "198.51.100.20"


def make_tracker(tmp_path, **kwargs):
    tracker = AuthTracker(str(tmp_path / "auth_tracker.log"), **kwargs)
    tracker.load_from_file()
    return tracker


def test_failures_are_counted_per_ip(tmp_path):
    tracker = make_tracker(tmp_path)
    for _ in range(3):
        tracker.record_auth_event(IP, LOGIN_FAILURE, "admin")
    tracker.record_auth_event("203.0.113.7", LOGIN_FAILURE, "admin")

    assert tracker.recent_login_failures(IP) == 3
    assert tracker.recent_login_failures("203.0.113.7") == 1
    assert tracker.recent_login_failures("192.0.2.1") == 0


def test_anti_lockout_requests_do_not_count_as_failures(tmp_path):
    tracker = make_tracker(tmp_path)
    tracker.record_auth_event(IP, ANTI_LOCKOUT_REQUEST)
    assert tracker.recent_login_failures(IP) == 0


def test_cooldown_survives_save_and_reload(tmp_path):
    tracker = make_tracker(tmp_path)
    tracker.record_auth_event(IP, LOGIN_FAILURE, "admin")
    tracker.start_cooldown(IP, 300)
    tracker.save_to_file()

    reloaded = make_tracker(tmp_path)
    assert 290 < reloaded.cooldown_seconds_left(IP) <= 300
    assert reloaded.recent_login_failures(IP) == 1


def test_saved_file_is_valid_json_after_cooldown(tmp_path):
    tracker = make_tracker(tmp_path)
    tracker.start_cooldown(IP, 300)
    tracker.save_to_file()

    data = json.loads((tmp_path / "auth_tracker.log").read_text(encoding="utf-8"))
    assert isinstance(data[IP]["cooldown_until"], float)
    assert not (tmp_path / "auth_tracker.log.tmp").exists()


def test_expired_entries_are_pruned_on_save(tmp_path):
    tracker = make_tracker(tmp_path, window=0)
    for i in range(500):
        tracker.record_auth_event(f"198.51.100.{i % 250}", LOGIN_FAILURE, "admin")
    tracker.start_cooldown(IP, -1)
    tracker.save_to_file()

    assert not tracker.copy_tracked_entries()
    assert json.loads((tmp_path / "auth_tracker.log").read_text()) == {}


def test_old_entries_are_dropped_on_load(tmp_path):
    old = time.time() - 3600
    recent = time.time()
    (tmp_path / "auth_tracker.log").write_text(
        json.dumps(
            {
                "192.0.2.1": {
                    "login": {"names": ["a"], "times": [old]},
                    "cooldown_until": old,
                },
                IP: {"login": {"names": ["a", "b"], "times": [old, recent]}},
            }
        ),
        encoding="utf-8",
    )

    tracker = make_tracker(tmp_path)
    assert tracker.copy_tracked_entries() == {
        IP: {LOGIN_FAILURE: {"names": ["b"], "times": [recent]}}
    }


def test_old_string_timestamps_are_ignored_on_load(tmp_path):
    (tmp_path / "auth_tracker.log").write_text(
        json.dumps(
            {
                IP: {
                    "login": {
                        "names": ["admin"],
                        "attempts": 1,
                        "times": ["17/11/2026 10:00:00"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    tracker = make_tracker(tmp_path)
    assert tracker.copy_tracked_entries() == {}


def test_truncated_file_from_older_versions_loads_empty(tmp_path):
    (tmp_path / "auth_tracker.log").write_text(
        '{\n    "198.51.100.20": {\n        "cooldown_until": ', encoding="utf-8"
    )
    assert make_tracker(tmp_path).copy_tracked_entries() == {}


def test_missing_or_empty_file_loads_empty(tmp_path):
    assert make_tracker(tmp_path).copy_tracked_entries() == {}
    (tmp_path / "auth_tracker.log").write_text("", encoding="utf-8")
    assert make_tracker(tmp_path).copy_tracked_entries() == {}
