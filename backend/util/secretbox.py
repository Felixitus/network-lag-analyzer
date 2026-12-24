"""Passwords and tokens entered in the web UI, encrypted where the settings are stored.

The settings live in the database, and the database is copied: automatic backups, a copy for a
bug report, a card read in another computer. The key stays in data_dir/secret.key (0600) and is
not part of any backup, so a copied database alone gives away no FRITZ!Box, Pi-hole, SMTP or
messenger login.

A database restored without its key cannot open the values any more. That is logged and the
value is left empty: the user enters it once again, nothing else breaks.
"""
from __future__ import annotations

import base64
import binascii
import copy
import logging
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

log = logging.getLogger("nla.secrets")

KEY_FILE = "secret.key"
PREFIX = "enc:v1:"                  # AES-256-GCM, 12-byte nonce, base64(nonce + ciphertext + tag)
KEY_BYTES = 32
# (section, field) of every secret that can be set in the web UI
SECRET_FIELDS = (("fritzbox", "password"), ("pihole", "api_password"), ("notify", "ntfy_token"),
                 ("notify", "telegram_bot_token"), ("notify", "smtp_password"))


def load_key(data_dir: str) -> bytes:
    """The key of this installation; made on first use, readable by the service user only."""
    path = os.path.join(data_dir, KEY_FILE)
    try:
        with open(path, "rb") as fh:
            key = fh.read()
        if len(key) != KEY_BYTES:                     # a damaged file must not pass silently
            raise ValueError(f"{path} is damaged: {len(key)} bytes instead of {KEY_BYTES}")
        return key
    except FileNotFoundError:
        pass
    key = os.urandom(KEY_BYTES)
    os.makedirs(data_dir, exist_ok=True)
    # O_EXCL: two starts at once must not each write their own key
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return load_key(data_dir)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key)
    return key


def _fields(overrides: dict):
    for section, field in SECRET_FIELDS:
        sec = overrides.get(section)
        if isinstance(sec, dict) and isinstance(sec.get(field), str) and sec[field]:
            yield section, sec, field


def _aad(section: str, field: str) -> bytes:
    # bound to its place: an encrypted SMTP password copied into the FRITZ!Box field does not open
    return f"{section}.{field}".encode()


def seal(overrides: dict, key: bytes) -> dict:
    """A copy with every secret encrypted, for storing."""
    out = copy.deepcopy(overrides)
    box = AESGCM(key)
    for section, sec, field in _fields(out):
        if not sec[field].startswith(PREFIX):
            nonce = os.urandom(12)
            ct = box.encrypt(nonce, sec[field].encode("utf-8"), _aad(section, field))
            sec[field] = PREFIX + base64.b64encode(nonce + ct).decode("ascii")
    return out


def unseal(overrides: dict, key: bytes) -> tuple[dict, bool]:
    """A copy with every secret readable again. The flag says whether a plain value was found,
    i.e. the stored settings still need to be sealed."""
    out = copy.deepcopy(overrides)
    box = AESGCM(key)
    plain = False
    failed = 0
    for section, sec, field in _fields(out):
        v = sec[field]
        if not v.startswith(PREFIX):
            plain = True
            continue
        try:
            raw = base64.b64decode(v[len(PREFIX):], validate=True)
            sec[field] = box.decrypt(raw[:12], raw[12:], _aad(section, field)).decode("utf-8")
        except (InvalidTag, ValueError, binascii.Error):
            failed += 1
            sec[field] = ""
    if failed:
        # a count only: nothing about the stored values belongs in the journal
        log.error("%d stored password(s) cannot be decrypted (database restored without its %s?) - "
                  "please enter them again in the settings", failed, KEY_FILE)
    return out, plain
