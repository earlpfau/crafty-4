from datetime import datetime, timedelta, timezone

import peewee
import pytest

from app.classes.shared import authentication as auth_module
from app.classes.shared.authentication import Authentication

PAST = datetime.now(timezone.utc) - timedelta(hours=1)
FUTURE = datetime.now(timezone.utc) + timedelta(minutes=1)


class _StubManagementController:
    """Keeps Authentication away from the database during tests."""

    @staticmethod
    def get_crafty_api_key():
        return "test-secret"


class _StubHelper:
    @staticmethod
    def random_string_generator(length):
        return "x" * length


class _StubKey:
    def __init__(self, valid_tokens_from=None):
        self.token_id = 5
        self.valid_tokens_from = valid_tokens_from


@pytest.fixture(name="auth")
def _auth(monkeypatch) -> Authentication:
    monkeypatch.setattr(auth_module, "ManagementController", _StubManagementController)
    return Authentication(_StubHelper())


def _install(monkeypatch, user_valid_from, key=None, key_exists=True) -> None:
    """Points the auth module at a user with the given session cutoff and at
    an API key that either exists (with its own cutoff) or has been deleted."""
    user = {"user_id": 1, "valid_tokens_from": user_valid_from}
    monkeypatch.setattr(
        auth_module.HelperUsers, "get_user", staticmethod(lambda _user_id: user)
    )

    def _get_key(_key_id):
        if not key_exists:
            raise peewee.DoesNotExist()
        return key if key is not None else _StubKey()

    monkeypatch.setattr(
        auth_module.HelperUsers, "get_user_api_key", staticmethod(_get_key)
    )


def test_api_tokens_ignore_the_session_cutoff(auth, monkeypatch) -> None:
    """A password change bumps the user's cutoff, ending sessions. An
    unrevoked key's tokens are judged on their own cutoff, so they survive."""
    session_token = auth.generate(1)
    api_token = auth.generate(1, {"token_id": 5})

    _install(monkeypatch, FUTURE, key=_StubKey(valid_tokens_from=None))

    assert auth.check(session_token) is None
    assert auth.check(api_token) is not None


def test_revoking_a_key_rejects_its_tokens(auth, monkeypatch) -> None:
    """Revoke stamps the key's cutoff; tokens issued before it stop working
    while the key itself stays around to mint new ones."""
    api_token = auth.generate(1, {"token_id": 5})

    _install(monkeypatch, PAST, key=_StubKey(valid_tokens_from=FUTURE))

    assert auth.check(api_token) is None


def test_a_token_minted_after_a_revoke_works(auth, monkeypatch) -> None:
    """The point of revoke over delete: the key still mints usable tokens."""
    api_token = auth.generate(1, {"token_id": 5})

    _install(monkeypatch, PAST, key=_StubKey(valid_tokens_from=PAST))

    assert auth.check(api_token) is not None


def test_deleting_a_key_rejects_its_tokens(auth, monkeypatch) -> None:
    """Delete is the other revocation path, and must not raise out of
    check()."""
    api_token = auth.generate(1, {"token_id": 5})

    _install(monkeypatch, PAST, key_exists=False)

    assert auth.check(api_token) is None


def test_one_key_can_be_revoked_without_touching_another(auth, monkeypatch) -> None:
    """The whole point of the per-key cutoff."""
    api_token = auth.generate(1, {"token_id": 5})

    _install(monkeypatch, PAST, key=_StubKey(valid_tokens_from=FUTURE))
    assert auth.check(api_token) is None

    _install(monkeypatch, PAST, key=_StubKey(valid_tokens_from=None))
    assert auth.check(api_token) is not None


def test_session_tokens_issued_after_the_cutoff_still_work(auth, monkeypatch) -> None:
    session_token = auth.generate(1)

    _install(monkeypatch, PAST)

    assert auth.check(session_token) is not None


def test_string_cutoffs_from_the_database_are_parsed(auth, monkeypatch) -> None:
    """Depending on the driver these columns come back as strings."""
    fmt = "%Y-%m-%d %H:%M:%S.%f%z"
    session_token = auth.generate(1)
    api_token = auth.generate(1, {"token_id": 5})

    _install(
        monkeypatch,
        PAST.strftime(fmt),
        key=_StubKey(valid_tokens_from=FUTURE.strftime(fmt)),
    )

    assert auth.check(session_token) is not None
    assert auth.check(api_token) is None
