"""Network transports against in-process stand-in collectors on 127.0.0.1 (UDP datagrams, TCP with
RFC 6587 octet counting, TLS with RFC 5425 octet counting and a throwaway CA made in tmp_path).

These are local stand-ins: they show the bytes on the wire are framed as the RFCs describe, not
that any particular SIEM accepts them.
"""
from __future__ import annotations

import datetime
import ipaddress
import socket
import ssl
import threading
from pathlib import Path

import pytest

from argus_ledger.siem import main
from argus_ledger.siem.syslog import SyslogFormatter
from argus_ledger.siem.transport import TcpSender, TlsSender, UdpSender, UDP_MAX_PAYLOAD
from siem_support import build_mixed_ledger, file_fingerprint, make_event
from test_siem_syslog import parse as parse_syslog

TIMEOUT = 10.0


@pytest.fixture(autouse=True)
def _no_ambient_ledger(monkeypatch):
    monkeypatch.delenv("ARGUS_LEDGER_PATH", raising=False)


def read_octet_counted(stream) -> list:
    """Parse ``LEN SP MSG`` frames until EOF (RFC 6587 section 3.4.1)."""
    buf, frames = b"", []
    while True:
        chunk = stream.recv(65536)
        if not chunk:
            break
        buf += chunk
    while buf:
        length, sep, rest = buf.partition(b" ")
        assert sep == b" " and length.isdigit() and not length.startswith(b"0"), buf[:40]
        n = int(length)
        assert len(rest) >= n, "truncated frame"
        frames.append(rest[:n])
        buf = rest[n:]
    return frames


class Collector:
    """A one-shot loopback receiver run on a thread; join() is bounded."""

    def __init__(self, kind: str, expected: int = 0, tls_context: ssl.SSLContext = None):
        self.kind, self.expected, self.tls_context = kind, expected, tls_context
        self.messages, self.error = [], None
        family_type = socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM
        self.sock = socket.socket(socket.AF_INET, family_type)
        self.sock.settimeout(TIMEOUT)
        self.sock.bind(("127.0.0.1", 0))
        if kind != "udp":
            self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        try:
            if self.kind == "udp":
                while len(self.messages) < self.expected:
                    data, _ = self.sock.recvfrom(65535)
                    self.messages.append(data)
                return
            conn, _ = self.sock.accept()
            conn.settimeout(TIMEOUT)
            try:
                if self.tls_context is not None:
                    conn = self.tls_context.wrap_socket(conn, server_side=True)
                self.messages = read_octet_counted(conn)
            finally:
                conn.close()
        except Exception as exc:  # surfaced by join()
            self.error = exc

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.join()

    def join(self):
        self.thread.join(TIMEOUT + 5)
        self.sock.close()
        assert not self.thread.is_alive(), "collector thread did not finish"


def make_tls_material(tmp_path: Path) -> dict:
    """A throwaway CA and a server certificate for localhost/127.0.0.1, written to tmp_path."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "argus-siem test CA")])
    ca_cert = (
        x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                     content_commitment=False, key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                    x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    paths = {"ca": tmp_path / "ca.pem", "cert": tmp_path / "server.pem", "key": tmp_path / "server.key"}
    paths["ca"].write_bytes(ca_cert.public_bytes(pem))
    paths["cert"].write_bytes(cert.public_bytes(pem))
    paths["key"].write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    other_ca_key = ec.generate_private_key(ec.SECP256R1())
    other = (
        x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(other_ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(other_ca_key, hashes.SHA256())
    )
    paths["other_ca"] = tmp_path / "other-ca.pem"
    paths["other_ca"].write_bytes(other.public_bytes(pem))
    return {k: str(v) for k, v in paths.items()}


def server_context(material: dict) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(material["cert"], material["key"])
    return ctx


@pytest.fixture
def ledger(tmp_path):
    path = tmp_path / "audit.jsonl"
    info = build_mixed_ledger(str(path))
    return path, info


def _check_messages(messages, total):
    parsed = [parse_syslog(m) for m in messages]
    assert [p["params"]["seq"] for p in parsed] == [str(i) for i in range(1, total + 1)]
    assert parsed[3]["msg"].startswith("\ufeff")  # BOM kept on the wire
    return parsed


def test_udp_one_message_per_datagram_via_cli(ledger):
    path, info = ledger
    before = file_fingerprint(str(path))
    with Collector("udp", expected=info["total"]) as collector:
        rc = main(["--ledger", str(path), "--format", "syslog", "--transport", "udp",
                   "--host", "127.0.0.1", "--port", str(collector.port), "--hostname", "h"])
    assert rc == 0 and collector.error is None
    _check_messages(collector.messages, info["total"])
    assert file_fingerprint(str(path)) == before


def test_tcp_octet_counting_via_cli(ledger):
    path, info = ledger
    with Collector("tcp") as collector:
        rc = main(["--ledger", str(path), "--format", "syslog", "--transport", "tcp",
                   "--host", "127.0.0.1", "--port", str(collector.port), "--verify"])
    assert rc == 0 and collector.error is None
    _check_messages(collector.messages, info["total"])


def test_octet_counting_carries_raw_line_breaks_without_line_escaping():
    """Line escaping is for file/stdout only; a framed message keeps an SD value's raw LF."""
    msg = SyslogFormatter(hostname="h").format(make_event(actor="a\nb"))
    with Collector("tcp") as tcp:
        with TcpSender("127.0.0.1", tcp.port, timeout=TIMEOUT) as sender:
            sender.send(msg)
    assert tcp.messages == [msg]
    assert parse_syslog(tcp.messages[0])["params"]["actor"] == "a\nb"


def test_tls_octet_counting_with_caller_ca_via_cli(ledger, tmp_path):
    path, info = ledger
    material = make_tls_material(tmp_path)
    with Collector("tls", tls_context=server_context(material)) as collector:
        rc = main(["--ledger", str(path), "--format", "syslog", "--transport", "tls",
                   "--host", "127.0.0.1", "--port", str(collector.port),
                   "--ca-file", material["ca"], "--server-name", "localhost"])
    assert rc == 0 and collector.error is None
    _check_messages(collector.messages, info["total"])


def test_tls_refuses_a_server_the_ca_did_not_sign(ledger, tmp_path, capsys):
    path, _ = ledger
    material = make_tls_material(tmp_path)
    with Collector("tls", tls_context=server_context(material)) as collector:
        rc = main(["--ledger", str(path), "--format", "syslog", "--transport", "tls",
                   "--host", "127.0.0.1", "--port", str(collector.port),
                   "--ca-file", material["other_ca"], "--server-name", "localhost"])
    assert rc == 2
    assert collector.messages == []
    assert "certificate" in capsys.readouterr().err.lower()


def test_tls_refuses_a_name_mismatch(ledger, tmp_path):
    path, _ = ledger
    material = make_tls_material(tmp_path)
    with Collector("tls", tls_context=server_context(material)) as collector:
        rc = main(["--ledger", str(path), "--format", "syslog", "--transport", "tls",
                   "--host", "127.0.0.1", "--port", str(collector.port),
                   "--ca-file", material["ca"], "--server-name", "not-the-server.example"])
    assert rc == 2 and collector.messages == []


def test_connection_refused_is_reported_not_raised(ledger, capsys):
    path, _ = ledger
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()  # nothing listens on it now
    rc = main(["--ledger", str(path), "--format", "syslog", "--transport", "tcp",
               "--host", "127.0.0.1", "--port", str(port), "--timeout", "3"])
    assert rc == 2
    assert "argus-export:" in capsys.readouterr().err


def test_senders_directly():
    msg = SyslogFormatter(hostname="h").format(make_event())
    with Collector("udp", expected=1) as udp:
        with UdpSender("127.0.0.1", udp.port, timeout=TIMEOUT) as sender:
            sender.send(msg)
    assert udp.messages == [msg]
    with Collector("tcp") as tcp:
        with TcpSender("127.0.0.1", tcp.port, timeout=TIMEOUT) as sender:
            sender.send(msg)
            sender.send(msg + b" second")
    assert tcp.messages == [msg, msg + b" second"]


def test_oversized_udp_message_is_refused_not_truncated():
    with UdpSender("127.0.0.1", 9, timeout=TIMEOUT) as sender:
        with pytest.raises(ValueError, match="UDP"):
            sender.send(b"x" * (UDP_MAX_PAYLOAD + 1))


def test_tls_sender_needs_a_ca_file(tmp_path):
    with pytest.raises(ValueError):
        TlsSender("127.0.0.1", 6514, ca_file=None)
