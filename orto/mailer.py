"""Sending the dashboard's emails (backup login code, forgot-password link) through the
business's OWN mail server (SMTP settings in the config). Standard library only.

- SmtpMailer: STARTTLS (or TLS on port 465) with certificate checks; refuses to send the
  password over a plain connection.
- MemoryMailer: keeps the messages in a list and sends nothing (for checks and trying out).
- NoMailer: email is not set up; sending raises MailError (the page says so in plain words).
"""

from __future__ import annotations

import smtplib
import ssl
import threading
from email.message import EmailMessage
from typing import Any


class MailError(RuntimeError):
    """The email could not be sent (not set up, or the mail server refused)."""


class NoMailer:
    configured = False

    def send(self, to: str, subject: str, body: str) -> None:
        raise MailError("Email is not set up (dashboard smtp settings in the config).")


class MemoryMailer:
    """Sends nothing: keeps (to, subject, body) in `sent`."""

    configured = True

    def __init__(self) -> None:
        self.sent: list[tuple[str, str, str]] = []
        self._lock = threading.Lock()

    def send(self, to: str, subject: str, body: str) -> None:
        with self._lock:
            self.sent.append((to, subject, body))


class SmtpMailer:
    configured = True

    def __init__(
        self,
        host: str,
        port: int = 587,
        username: str | None = None,
        password: str | None = None,
        from_address: str = "",
        security: str = "starttls",  # "starttls" (port 587) or "tls" (port 465)
        timeout: float = 10.0,
        smtp_factory: Any = None,
    ) -> None:
        if security not in ("starttls", "tls"):
            raise ValueError("dashboard smtp security must be 'starttls' or 'tls'")
        if not host or not from_address:
            raise ValueError("dashboard smtp needs host and from_address")
        self.host, self.port, self.username, self.password = host, port, username, password
        self.from_address, self.security, self.timeout = from_address, security, timeout
        self._factory = smtp_factory  # checks pass a fake here

    def send(self, to: str, subject: str, body: str) -> None:
        msg = EmailMessage()
        msg["From"] = self.from_address
        msg["To"] = to
        msg["Subject"] = subject
        msg.set_content(body)
        context = ssl.create_default_context()
        try:
            if self._factory is not None:
                server = self._factory(self.host, self.port, self.timeout, self.security, context)
            elif self.security == "tls":
                server = smtplib.SMTP_SSL(
                    self.host, self.port, timeout=self.timeout, context=context
                )
            else:
                server = smtplib.SMTP(self.host, self.port, timeout=self.timeout)
            with server:
                if self.security == "starttls":
                    server.starttls(context=context)  # raises if the server cannot
                if self.username:
                    server.login(self.username, self.password or "")
                server.send_message(msg)
        except (OSError, smtplib.SMTPException, ssl.SSLError) as exc:
            raise MailError(f"The mail server did not accept the email ({type(exc).__name__}).")
