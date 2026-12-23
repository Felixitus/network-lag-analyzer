"""Passwords from the web UI are stored encrypted; the key never travels with the database."""
import os
import stat
import sys

import pytest

from backend.util import secretbox

SETTINGS = {"fritzbox": {"host": "auto", "password": "fritz-secret"}, "pihole": {"api_password": "ph-secret"},
            "notify": {"smtp_password": "smtp-secret", "ntfy_token": "", "telegram_bot_token": "tg-secret"},
            "thresholds": {"ping_warning": 60}}


def test_stored_settings_hold_no_password_in_clear_text(tmp_path):
    key = secretbox.load_key(str(tmp_path))
    sealed = secretbox.seal(SETTINGS, key)
    text = repr(sealed)
    assert all(s not in text for s in ("fritz-secret", "ph-secret", "smtp-secret", "tg-secret"))
    assert sealed["thresholds"] == {"ping_warning": 60} and sealed["notify"]["ntfy_token"] == ""
    back, plain = secretbox.unseal(sealed, key)
    assert back == SETTINGS and plain is False
    assert secretbox.seal(sealed, key) == sealed            # sealing twice does not wrap twice


def test_the_key_is_made_once_and_kept(tmp_path):
    k1 = secretbox.load_key(str(tmp_path))
    assert secretbox.load_key(str(tmp_path)) == k1 and len(k1) == 32
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(tmp_path / secretbox.KEY_FILE).st_mode) == 0o600
    (tmp_path / secretbox.KEY_FILE).write_bytes(b"short")
    with pytest.raises(ValueError):
        secretbox.load_key(str(tmp_path))


def test_a_database_without_its_key_yields_empty_passwords_not_an_error(tmp_path):
    sealed = secretbox.seal(SETTINGS, secretbox.load_key(str(tmp_path / "a")))
    back, _ = secretbox.unseal(sealed, secretbox.load_key(str(tmp_path / "b")))
    assert back["fritzbox"] == {"host": "auto", "password": ""} and back["thresholds"] == {"ping_warning": 60}


def test_a_value_moved_to_another_field_does_not_open(tmp_path):
    key = secretbox.load_key(str(tmp_path))
    sealed = secretbox.seal(SETTINGS, key)
    sealed["fritzbox"]["password"] = sealed["notify"]["smtp_password"]
    back, _ = secretbox.unseal(sealed, key)
    assert back["fritzbox"]["password"] == ""


def test_plain_passwords_from_an_older_version_are_reported_for_sealing(tmp_path):
    back, plain = secretbox.unseal(SETTINGS, secretbox.load_key(str(tmp_path)))
    assert plain is True and back == SETTINGS
