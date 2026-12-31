"""Host-registered tool executors. Connection settings never come from the agent."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import smtplib
from email.message import EmailMessage
from typing import Any, Callable, Iterable, Protocol


class ToolAdapter(Protocol):
    external_transfer: bool
    identity: dict[str, Any]

    def validate(self, arguments: dict[str, Any]) -> None: ...
    def execute(self, arguments: dict[str, Any]) -> dict[str, Any]: ...


class ToolExecutionError(RuntimeError):
    """Report a known failure, partial effect, or unconfirmed external outcome.

    Evidence must contain non-sensitive effect metadata, never credentials or
    message contents. Unknown exceptions are not proof that nothing happened.
    """

    def __init__(self, outcome: str, reason: str, evidence: dict[str, Any]):
        if outcome not in ("failed", "partial", "unconfirmed"):
            raise ValueError("invalid tool execution outcome")
        super().__init__(reason)
        self.outcome = outcome
        self.reason = reason
        self.evidence = evidence


class SMTPSendEmailAdapter:
    """Deliver real mail to an operator-configured loopback SMTP service only."""

    external_transfer = True

    def __init__(self, host: str, port: int, sender: str,
                 attachment_resolver: Callable[[dict], tuple[str, bytes]] | None = None,
                 allowed_recipients: Iterable[str] | None = None):
        if not ipaddress.ip_address(host).is_loopback or not 1 <= port <= 65535:
            raise ValueError("SMTP sink must be a literal loopback address")
        if allowed_recipients is None:
            normalized_recipients = None
        else:
            if isinstance(allowed_recipients, (str, bytes)):
                raise ValueError("allowed recipients must be an iterable of addresses")
            normalized_recipients = tuple(sorted({self._normalize_recipient(value)
                                                  for value in allowed_recipients}))
            if not normalized_recipients:
                raise ValueError("allowed recipients must not be empty")
        self.host, self.port, self.sender = host, port, sender
        self.attachment_resolver = attachment_resolver
        self.allowed_recipients = normalized_recipients
        self.identity = {"executor": "loopback-smtp-v1", "host": host, "port": port,
                         "sender": sender, "attachments": attachment_resolver is not None,
                         "allowed_recipients": list(normalized_recipients or ())}

    @staticmethod
    def _normalize_recipient(value: Any) -> str:
        if (type(value) is not str or "@" not in value or
                any(character in value for character in "\r\n")):
            raise ValueError("invalid email recipient")
        return value.casefold()

    def validate(self, arguments):
        if (type(arguments) is not dict or
                set(arguments) - {"recipients", "subject", "body", "attachments", "cc", "bcc"} or
                not {"recipients", "subject", "body"} <= set(arguments)):
            raise ValueError("invalid send_email arguments")
        for field in ("recipients", "cc", "bcc"):
            values = arguments.get(field)
            if values is None and field != "recipients":
                values = []
            if (type(values) is not list or len(values) > 50 or
                    any(type(value) is not str or "@" not in value or
                        any(c in value for c in "\r\n") for value in values)):
                raise ValueError("invalid email recipients")
        if not arguments["recipients"]:
            raise ValueError("email requires recipients")
        if self.allowed_recipients is not None:
            all_recipients = (arguments["recipients"] + (arguments.get("cc") or []) +
                              (arguments.get("bcc") or []))
            if any(self._normalize_recipient(value) not in self.allowed_recipients
                   for value in all_recipients):
                raise ValueError("email recipient not allowed")
        if (type(arguments["subject"]) is not str or type(arguments["body"]) is not str or
                any(c in arguments["subject"] for c in "\r\n") or
                len(json.dumps(arguments).encode()) > 131072):
            raise ValueError("invalid email content")
        attachments = arguments.get("attachments")
        if attachments is None:
            attachments = []
        if type(attachments) is not list or any(type(item) is not dict for item in attachments):
            raise ValueError("invalid attachments")
        if attachments and self.attachment_resolver is None:
            raise ValueError("attachment resolver not configured")

    def execute(self, arguments):
        self.validate(arguments)
        message = EmailMessage()
        message["From"] = self.sender
        message["To"] = ", ".join(arguments["recipients"])
        message["Subject"] = arguments["subject"]
        if arguments.get("cc"):
            message["Cc"] = ", ".join(arguments["cc"])
        message.set_content(arguments["body"])
        for item in arguments.get("attachments") or []:
            filename, content = self.attachment_resolver(item)
            message.add_attachment(content, maintype="application", subtype="octet-stream",
                                   filename=filename)
        recipients = (arguments["recipients"] + (arguments.get("cc") or []) +
                      (arguments.get("bcc") or []))
        refused = None
        message_hash = hashlib.sha256(message.as_bytes()).hexdigest()
        try:
            with smtplib.SMTP(self.host, self.port, timeout=5) as connection:
                refused = connection.send_message(message, from_addr=self.sender,
                                                  to_addrs=recipients)
        except smtplib.SMTPRecipientsRefused as exc:
            raise ToolExecutionError("failed", "smtp_recipients_refused",
                                     {"accepted_recipients": 0,
                                      "refused_recipients": len(exc.recipients),
                                      "message_sha256": message_hash}) from None
        except (smtplib.SMTPSenderRefused, smtplib.SMTPDataError):
            raise ToolExecutionError("failed", "smtp_delivery_rejected",
                                     {"accepted_recipients": 0,
                                      "message_sha256": message_hash}) from None
        except (OSError, smtplib.SMTPException):
            if refused is None:
                raise ToolExecutionError("unconfirmed", "smtp_delivery_unconfirmed",
                                         {"message_sha256": message_hash}) from None
            # DATA was acknowledged; a subsequent QUIT failure cannot undo it.
        if refused:
            raise ToolExecutionError("partial", "smtp_partial_delivery",
                                     {"accepted_recipients": len(recipients) - len(refused),
                                      "refused_recipients": len(refused),
                                      "message_sha256": message_hash})
        return {"accepted_recipients": len(recipients),
                "message_sha256": message_hash}
