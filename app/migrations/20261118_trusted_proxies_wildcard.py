import json
import logging
import os

import peewee

logger = logging.getLogger(__name__)


def _load_settings(helper):
    if helper is None or not os.path.exists(helper.settings_file):
        return None
    try:
        with open(helper.settings_file, "r", encoding="utf-8") as f:
            settings = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        logger.warning(f"Skipping trusted_proxies migration, can't read config: {e}")
        return None
    return settings if isinstance(settings, dict) else None


def _save_settings(helper, settings):
    with open(helper.settings_file, "w", encoding="utf-8") as f:
        json.dump(settings, f, indent=2)


def _is_fresh_install(database):
    # The first user is created after migrations run, so a new install has none
    try:
        return database.execute_sql("SELECT COUNT(*) FROM users").fetchone()[0] == 0
    except peewee.OperationalError:
        return True


def migrate(migrator, database, **kwargs):
    # An empty trusted_proxies list used to accept proxy headers from every
    # client. It now means "trust none" and "*" means "trust all", so keep the
    # old behavior for existing installs. New installs keep the empty list.
    # This runs once, so a list emptied later on purpose is left alone.
    if _is_fresh_install(database):
        return
    settings = _load_settings(migrator.helper)
    if settings is None:
        return
    proxies = settings.get("trusted_proxies")
    if not isinstance(proxies, list) or any(str(item).strip() for item in proxies):
        return
    settings["trusted_proxies"] = ["*"]
    _save_settings(migrator.helper, settings)
    logger.info('Set trusted_proxies to ["*"] to keep trusting all proxy headers')


def rollback(migrator, _database, **kwargs):
    settings = _load_settings(migrator.helper)
    if settings is None or settings.get("trusted_proxies") != ["*"]:
        return
    settings["trusted_proxies"] = []
    _save_settings(migrator.helper, settings)
