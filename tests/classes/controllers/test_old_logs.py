import os
import time
from pathlib import Path

import pytest

from app.classes.models.servers import Servers


def _make_old(path: Path) -> Path:
    path.write_text("old\n", encoding="utf-8")
    old = time.time() - 10 * 86400
    os.utime(path, (old, old))
    return path


@pytest.mark.parametrize("log_path", ["", ".", "logs"], ids=["empty", "dot", "dir"])
def test_old_log_cleanup_ignores_directory_log_path(
    crafty_controller, make_server, log_path
):
    server_id = make_server()
    server_dir = Path(Servers.get_by_id(server_id).path)
    (server_dir / "logs").mkdir()
    shared_file = _make_old(server_dir.parent / "shared.txt")
    server_file = _make_old(server_dir / "server.properties")
    Servers.update(log_path=log_path, logs_delete_after=1).where(
        Servers.server_id == server_id
    ).execute()

    crafty_controller.servers.check_for_old_logs()

    assert shared_file.exists()
    assert server_file.exists()


def test_old_log_cleanup_removes_old_rotated_logs(crafty_controller, make_server):
    server_id = make_server()
    logs_dir = Path(Servers.get_by_id(server_id).path) / "logs"
    logs_dir.mkdir()
    active = _make_old(logs_dir / "latest.log")
    rotated = _make_old(logs_dir / "2026-01-01-1.log.gz")
    Servers.update(logs_delete_after=1).where(Servers.server_id == server_id).execute()

    crafty_controller.servers.check_for_old_logs()

    assert active.exists()
    assert not rotated.exists()
