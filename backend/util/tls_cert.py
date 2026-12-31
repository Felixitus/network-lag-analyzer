"""Certificates for the optional HTTPS of the web UI (`server.https: true`).

The Pi makes a small root of its own (ca.pem, ten years) and signs the server certificate with it
(cert.pem). Install the root once on a phone or PC and trust it: from then on the web UI, the
home-screen app and the iPhone widget open without a warning, also after the server certificate
is renewed. Both keys never leave the Pi.

Why not one self-signed certificate, as up to 1.9: iOS trusts a certificate you install only if
it is a root (CA:TRUE), and a server certificate only if it is valid for at most 825 days and
names "server authentication". The old ten-year certificate met neither - Safari warned at every
start, and a widget could not fetch anything at all. An old one is replaced at the next start.

The server certificate is renewed at the start when it runs out within 30 days or no longer names
the Pi's address. Delete the whole tls directory to start over with a new root.

The root is limited by name constraints to the home network: private addresses, the network the Pi
was in when it was made, the Pi's host name, ".local" and localhost. A root installed on a phone
may otherwise vouch for any web site - should its key ever leave the Pi, it could then be used to
fake a bank's site on that phone. With the constraints it cannot sign anything outside the LAN.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import logging
import os
import socket

log = logging.getLogger("nla.tls")

CERT, KEY = "cert.pem", "key.pem"
CA_CERT, CA_KEY = "ca.pem", "ca-key.pem"
CA_DAYS = 3650
DAYS = 800                      # iOS: at most 825 days for a server certificate
RENEW_DAYS = 30
# Private, link-local, CGNAT/VPN and loopback ranges: what a home network and its VPN use
PRIVATE_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
                "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128")


def _write_key(path: str, key) -> None:
    from cryptography.hazmat.primitives import serialization
    # written with 0600 from the start: only the service may read it
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))


def _write_cert(path: str, cert) -> None:
    from cryptography.hazmat.primitives import serialization
    with open(path, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))


def _load(path: str):
    from cryptography import x509
    with open(path, "rb") as fh:
        return x509.load_pem_x509_certificate(fh.read())


def _names(ips: list[str]) -> list:
    from cryptography import x509
    host = socket.gethostname() or "raspberrypi"
    names: list[x509.GeneralName] = [x509.DNSName(host), x509.DNSName(f"{host}.local"), x509.DNSName("localhost")]
    for ip in dict.fromkeys(ips + ["127.0.0.1"]):
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(ip)))
        except ValueError:
            continue
    return names


def _ensure_ca(directory: str, ips: list[str]):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    cert_path, key_path = os.path.join(directory, CA_CERT), os.path.join(directory, CA_KEY)
    if os.path.exists(cert_path) and os.path.exists(key_path):
        with open(key_path, "rb") as fh:
            return _load(cert_path), serialization.load_pem_private_key(fh.read(), None)
    key = ec.generate_private_key(ec.SECP256R1())
    host = socket.gethostname() or "raspberrypi"
    nets = list(dict.fromkeys(ipaddress.ip_network(n) for n in PRIVATE_NETS))
    for ip in ips:      # the Pi's own network, also if it is not a private one
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        net = ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 64}", strict=False)
        if not any(net.subnet_of(n) for n in nets if n.version == net.version):
            nets.append(net)
    permitted = [x509.DNSName(host), x509.DNSName("local"), x509.DNSName("localhost")] + [x509.IPAddress(n) for n in nets]
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Network Lag Analyzer root ({host})"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Network Lag Analyzer")])
    now = dt.datetime.now(dt.timezone.utc)
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=CA_DAYS))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                       crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
          .add_extension(ski, critical=False)
          .add_extension(x509.NameConstraints(permitted_subtrees=permitted, excluded_subtrees=None), critical=True)
          .sign(key, hashes.SHA256()))
    _write_key(key_path, key)
    _write_cert(cert_path, ca)
    log.info("Created the root certificate of this Pi (install it on your devices to trust the web UI)")
    return ca, key


def allowed(ca, name) -> bool:
    """Whether the root's name constraints let it vouch for this name of the server certificate."""
    from cryptography import x509
    try:
        nc = ca.extensions.get_extension_for_class(x509.NameConstraints).value
    except x509.ExtensionNotFound:
        return True
    for sub in nc.permitted_subtrees or []:
        if isinstance(name, x509.IPAddress) and isinstance(sub, x509.IPAddress):
            if name.value.version == sub.value.version and name.value in sub.value:
                return True
        elif isinstance(name, x509.DNSName) and isinstance(sub, x509.DNSName):
            n, c = name.value.lower().rstrip("."), sub.value.lower().lstrip(".")
            if n == c or n.endswith("." + c):
                return True
    return False


def _needs_new_leaf(cert_path: str, ca, ips: list[str], now: dt.datetime) -> str | None:
    from cryptography import x509
    if not os.path.exists(cert_path):
        return "none yet"
    c = _load(cert_path)
    if c.issuer != ca.subject:
        return "self-signed certificate of an older version"
    if c.not_valid_after_utc - now < dt.timedelta(days=RENEW_DAYS):
        return "runs out soon"
    have = {str(v) for v in c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            .get_values_for_type(x509.IPAddress)}
    missing = [ip for ip in ips if ip not in have and _is_ip(ip)
               and allowed(ca, x509.IPAddress(ipaddress.ip_address(ip)))]
    if missing:
        return f"does not name {', '.join(missing)}"
    return None


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def ensure(directory: str, ips: list[str]) -> tuple[str, str, str]:
    """→ (cert path, key path, SHA-256 fingerprint of the root), creating or renewing what is needed."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    os.makedirs(directory, mode=0o700, exist_ok=True)
    cert_path, key_path = os.path.join(directory, CERT), os.path.join(directory, KEY)
    ca, ca_key = _ensure_ca(directory, ips)
    now = dt.datetime.now(dt.timezone.utc)
    why = _needs_new_leaf(cert_path, ca, ips, now)
    if why or not os.path.exists(key_path):
        names = [n for n in _names(ips) if allowed(ca, n)]
        left_out = [str(n.value) for n in _names(ips) if not allowed(ca, n)]
        if left_out:
            # e.g. a new host name: the root may not vouch for it - delete tls/ for a new root
            log.warning("Left out of the certificate, outside what the root may sign: %s", ", ".join(left_out))
        key = ec.generate_private_key(ec.SECP256R1())
        host = socket.gethostname() or "raspberrypi"
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host),
                                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Network Lag Analyzer")]))
                .issuer_name(ca.subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=DAYS))
                .add_extension(x509.SubjectAlternativeName(names), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                             data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                             crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
                .sign(ca_key, hashes.SHA256()))
        _write_key(key_path, key)
        # the chain: a client that has only the root installed still gets a path to it
        with open(cert_path, "wb") as fh:
            from cryptography.hazmat.primitives import serialization
            fh.write(cert.public_bytes(serialization.Encoding.PEM) + ca.public_bytes(serialization.Encoding.PEM))
        log.info("New server certificate (%s) for %s", why or "key missing", ", ".join(str(n.value) for n in names))
    return cert_path, key_path, fingerprint(directory)


def fingerprint(directory: str) -> str:
    from cryptography.hazmat.primitives import hashes
    return _load(os.path.join(directory, CA_CERT)).fingerprint(hashes.SHA256()).hex(":").upper()


def ca_der(directory: str) -> bytes | None:
    """The root in DER - what iOS and Android install as a profile. None while there is none."""
    from cryptography.hazmat.primitives import serialization
    path = os.path.join(directory, CA_CERT)
    if not os.path.exists(path):
        return None
    return _load(path).public_bytes(serialization.Encoding.DER)
