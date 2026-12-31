"""Optional HTTPS: a certificate the Pi makes once, cookies that then only travel encrypted."""
import os

import pytest
from starlette.responses import Response

pytest.importorskip("cryptography")
from cryptography import x509  # noqa: E402

from backend.api import auth  # noqa: E402
from backend.util import tls_cert  # noqa: E402


def test_the_certificate_is_made_once_and_names_the_pi(tmp_path):
    d = str(tmp_path / "tls")
    cert, key, fp = tls_cert.ensure(d, ["192.0.2.55"])
    with open(cert, "rb") as fh:
        c = x509.load_pem_x509_certificate(fh.read())
    san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "192.0.2.55" in {str(ip) for ip in san.get_values_for_type(x509.IPAddress)}
    assert "localhost" in san.get_values_for_type(x509.DNSName)
    # a new one at every start would bring the browser warning back each time
    assert tls_cert.ensure(d, ["192.0.2.99"])[2] == fp
    if os.name != "nt":
        assert os.stat(key).st_mode & 0o777 == 0o600


def test_with_https_the_session_cookie_is_secure_and_without_it_is_not():
    r = Response()
    auth._set_cookie(r, "tok", 1, secure=True)
    assert "secure" in r.headers["set-cookie"].lower()
    r = Response()
    auth._set_cookie(r, "tok", 1)
    assert "secure" not in r.headers["set-cookie"].lower()


def test_links_in_notifications_follow_the_scheme(monkeypatch):
    from backend.core import Core

    class C:
        pi_ip = "192.0.2.55"
    c = C()
    c.cfg = type("Cfg", (), {})()
    c.cfg.server = type("S", (), {"host": "auto", "port": 8088, "https": True})()
    assert Core.ui_url(c, "#/line") == "https://192.0.2.55:8088/#/line"
    c.cfg.server.https = False
    assert Core.ui_url(c) == "http://192.0.2.55:8088/"


def _load(p):
    with open(p, "rb") as fh:
        return x509.load_pem_x509_certificate(fh.read())


def test_the_server_certificate_is_signed_by_a_root_that_an_iphone_can_trust(tmp_path):
    from cryptography.x509.oid import ExtendedKeyUsageOID
    d = str(tmp_path / "tls")
    cert, _key, fp = tls_cert.ensure(d, ["192.0.2.55"])
    ca, leaf = _load(os.path.join(d, tls_cert.CA_CERT)), _load(cert)
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True
    assert leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    leaf.verify_directly_issued_by(ca)
    # iOS: at most 825 days, and "server authentication" named
    assert (leaf.not_valid_after_utc - leaf.not_valid_before_utc).days <= 825
    assert ExtendedKeyUsageOID.SERVER_AUTH in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert tls_cert.ca_der(d)[:1] == b"\x30" and fp == tls_cert.fingerprint(d)


def test_a_new_address_renews_the_server_certificate_but_keeps_the_root(tmp_path):
    d = str(tmp_path / "tls")
    cert, _k, fp = tls_cert.ensure(d, ["192.0.2.55"])
    first = _load(cert).serial_number
    assert _load(tls_cert.ensure(d, ["192.0.2.55"])[0]).serial_number == first      # nothing to do
    cert, _k, fp2 = tls_cert.ensure(d, ["192.0.2.77"])
    san = _load(cert).extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "192.0.2.77" in {str(ip) for ip in san.get_values_for_type(x509.IPAddress)}
    assert _load(cert).serial_number != first and fp2 == fp     # the phone's trust stays valid


def test_the_self_signed_certificate_of_an_older_version_is_replaced(tmp_path):
    import datetime as dt

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    d = tmp_path / "tls"
    d.mkdir()
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "old")])
    now = dt.datetime.now(dt.timezone.utc)
    old = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
           .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=3650))
           .add_extension(x509.SubjectAlternativeName([x509.IPAddress(__import__("ipaddress").ip_address("192.0.2.55"))]), False)
           .sign(key, hashes.SHA256()))
    (d / "cert.pem").write_bytes(old.public_bytes(serialization.Encoding.PEM))
    (d / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
    cert, _k, _fp = tls_cert.ensure(str(d), ["192.0.2.55"])
    assert _load(cert).issuer != name and (_load(cert).not_valid_after_utc - now).days <= 825


def test_the_root_can_vouch_only_for_the_home_network(tmp_path):
    # A root on the phone could otherwise vouch for any site: with its key a bank could be faked
    import datetime as dt
    import ipaddress

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    verification = pytest.importorskip("cryptography.x509.verification")
    d = str(tmp_path / "tls")
    cert, _k, _fp = tls_cert.ensure(d, ["192.0.2.55"])
    ca = _load(os.path.join(d, tls_cert.CA_CERT))
    store = verification.Store([ca])
    leaf = _load(cert)
    for name in (x509.IPAddress(ipaddress.ip_address("192.0.2.55")), x509.DNSName("localhost")):
        verification.PolicyBuilder().store(store).build_server_verifier(name).verify(leaf, [])
    with open(os.path.join(d, tls_cert.CA_KEY), "rb") as fh:
        ca_key = serialization.load_pem_private_key(fh.read(), None)
    now = dt.datetime.now(dt.timezone.utc)
    k = ec.generate_private_key(ec.SECP256R1())
    fake = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bank.example")]))
            .issuer_name(ca.subject).public_key(k.public_key()).serial_number(7)
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("bank.example")]), False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
            .sign(ca_key, hashes.SHA256()))
    with pytest.raises(verification.VerificationError):
        verification.PolicyBuilder().store(store).build_server_verifier(x509.DNSName("bank.example")).verify(fake, [])
    # a public address outside the Pi's network is left out instead of breaking the whole certificate
    cert, _k, _fp = tls_cert.ensure(d, ["203.0.113.9"])
    san = _load(cert).extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "203.0.113.9" not in {str(ip) for ip in san.get_values_for_type(x509.IPAddress)}
