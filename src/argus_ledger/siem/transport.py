"""Senders for RFC 5424 messages: UDP (RFC 5426), TCP with octet counting (RFC 6587 section 3.4.1)
and TLS with octet counting (RFC 5425), plus a line writer for files and stdout.

Every socket operation has a timeout. Nothing is retried, queued or buffered to disk: a failed send
raises ``OSError`` (``ssl.SSLError`` for TLS) and the caller decides.
"""
from __future__ import annotations

import socket
import ssl
from typing import BinaryIO, Optional

from .syslog import octet_counting_frame

#: Largest UDP payload over IPv4 (65535 - 8 byte UDP header - 20 byte IP header).
UDP_MAX_PAYLOAD = 65507
DEFAULT_TIMEOUT = 10.0


class _Sender:
    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def send(self, message: bytes) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def close(self) -> None:  # pragma: no cover - interface
        raise NotImplementedError


class UdpSender(_Sender):
    """One message per datagram (RFC 5426). A message larger than one datagram is refused, not cut."""

    def __init__(self, host: str, port: int, *, timeout: float = DEFAULT_TIMEOUT) -> None:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
        family, socktype, proto, _, self.address = infos[0]
        self.sock = socket.socket(family, socktype, proto)
        self.sock.settimeout(timeout)

    def send(self, message: bytes) -> None:
        if len(message) > UDP_MAX_PAYLOAD:
            raise ValueError(f"message of {len(message)} bytes does not fit one UDP datagram ({UDP_MAX_PAYLOAD})")
        self.sock.sendto(message, self.address)

    def close(self) -> None:
        self.sock.close()


class TcpSender(_Sender):
    """A stream of ``LEN SP MSG`` frames (octet counting) over one TCP connection."""

    def __init__(self, host: str, port: int, *, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.sock = self._connect(host, port, timeout)

    @staticmethod
    def _connect(host: str, port: int, timeout: float) -> socket.socket:
        return socket.create_connection((host, port), timeout=timeout)

    def send(self, message: bytes) -> None:
        self.sock.sendall(octet_counting_frame(message))

    def close(self) -> None:
        try:
            try:
                self.sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        finally:
            self.sock.close()


class TlsSender(TcpSender):
    """Octet-counted frames over TLS (RFC 5425). The server certificate must chain to ``ca_file`` and
    match ``server_name`` (default: ``host``); TLS 1.2 is the minimum. ``client_cert``/``client_key``
    present a client certificate when the collector asks for one."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        ca_file: Optional[str],
        server_name: Optional[str] = None,
        client_cert: Optional[str] = None,
        client_key: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        if not ca_file:
            raise ValueError("TLS needs ca_file: the CA bundle that signed the collector's certificate")
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_file)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        if client_cert:
            context.load_cert_chain(client_cert, client_key)
        raw = self._connect(host, port, timeout)
        try:
            self.sock = context.wrap_socket(raw, server_hostname=server_name or host)
        except BaseException:
            raw.close()
            raise

    def close(self) -> None:
        try:
            try:
                self.sock.unwrap()
            except (OSError, ValueError):
                pass
        finally:
            self.sock.close()


class LineWriter(_Sender):
    """One record per line (``\\n``-terminated) to a binary stream; the caller owns the stream."""

    def __init__(self, stream: BinaryIO) -> None:
        self.stream = stream

    def send(self, message: bytes) -> None:
        self.stream.write(message + b"\n")

    def close(self) -> None:
        self.stream.flush()
