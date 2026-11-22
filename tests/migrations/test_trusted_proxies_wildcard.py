import json

import peewee
import pytest

from app.classes.helpers.helpers import Helpers
from app.classes.shared.migration import MigrationManager

MIGRATION = "20261118_trusted_proxies_wildcard"


@pytest.fixture(name="config_file")
def fixture_config_file(tmp_path):
    return tmp_path / "config.json"


@pytest.fixture(name="database")
def fixture_database():
    database = peewee.SqliteDatabase(":memory:")
    # Just enough of the users table for the fresh install check
    database.execute_sql("CREATE TABLE users (user_id INTEGER PRIMARY KEY)")
    database.execute_sql("INSERT INTO users (user_id) VALUES (1)")
    return database


@pytest.fixture(name="run_migration")
def fixture_run_migration(config_file, database):
    helper = Helpers()
    helper.settings_file = str(config_file)
    manager = MigrationManager(database, helper)

    def run(rollback=False):
        manager.up_one(MIGRATION, manager.migrator, rollback=rollback)

    return run


def write_config(config_file, **settings):
    config_file.write_text(json.dumps({"https_port": 8443, **settings}))


def read_proxies(config_file):
    return json.loads(config_file.read_text())["trusted_proxies"]


@pytest.mark.parametrize("old", [[], [""], ["", " "]])
def test_empty_list_becomes_wildcard(config_file, run_migration, old):
    write_config(config_file, trusted_proxies=old)
    run_migration()
    assert read_proxies(config_file) == ["*"]
    assert json.loads(config_file.read_text())["https_port"] == 8443


@pytest.mark.parametrize("old", [["10.0.0.1"], ["*"], ["", "10.0.0.0/8"]])
def test_configured_list_is_left_alone(config_file, run_migration, old):
    write_config(config_file, trusted_proxies=old)
    run_migration()
    assert read_proxies(config_file) == old


def test_missing_key_is_left_for_config_defaults(config_file, run_migration):
    write_config(config_file)
    run_migration()
    assert "trusted_proxies" not in json.loads(config_file.read_text())


def test_missing_or_broken_config_is_skipped(config_file, run_migration):
    run_migration()
    assert not config_file.exists()
    config_file.write_text("{not json")
    run_migration()
    assert config_file.read_text() == "{not json"


def test_rollback_restores_empty_list(config_file, run_migration):
    write_config(config_file, trusted_proxies=[])
    run_migration()
    run_migration(rollback=True)
    assert read_proxies(config_file) == []


def test_fresh_install_keeps_empty_list(config_file, run_migration, database):
    database.execute_sql("DELETE FROM users")
    write_config(config_file, trusted_proxies=[])
    run_migration()
    assert read_proxies(config_file) == []


def test_replay_keeps_list_emptied_after_upgrade(config_file, run_migration, database):
    write_config(config_file, trusted_proxies=[])
    run_migration()
    write_config(config_file, trusted_proxies=[])
    helper = Helpers()
    helper.settings_file = str(config_file)
    # Building the migrator replays every finished migration, as the next
    # upgrade with a new pending migration does
    _ = MigrationManager(database, helper).migrator
    assert read_proxies(config_file) == []
