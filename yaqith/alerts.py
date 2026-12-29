"""Delivers alerts by email and Telegram. Both are optional."""

import os
import smtplib
from email.message import EmailMessage

import httpx


def by_email(text: str) -> None:
    message = EmailMessage()
    message["Subject"] = "Yaqith: " + text.splitlines()[0]
    message["From"] = os.environ["SMTP_USER"]
    message["To"] = os.environ.get("ALERT_EMAIL") or os.environ["SMTP_USER"]
    message.set_content(text)
    with smtplib.SMTP_SSL(os.environ.get("SMTP_HOST") or "smtp.gmail.com", 465, timeout=20) as smtp:
        smtp.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
        smtp.send_message(message)


def by_telegram(text: str) -> None:
    reply = httpx.post(
        f"https://api.telegram.org/bot{os.environ['TELEGRAM_TOKEN']}/sendMessage",
        json={"chat_id": os.environ["TELEGRAM_CHAT"], "text": text}, timeout=20,
    )
    if not reply.is_success:
        # Never print the address: it holds the token.
        raise RuntimeError(f"Telegram answered {reply.status_code}")


def channels() -> list:
    found = []
    if os.environ.get("SMTP_USER") and os.environ.get("SMTP_PASSWORD"):
        found.append(by_email)
    if os.environ.get("TELEGRAM_TOKEN") and os.environ.get("TELEGRAM_CHAT"):
        found.append(by_telegram)
    return found


def deliver(store, send_with=None) -> int:
    """Send what is waiting as one message. If every channel fails, it waits for the next round."""
    waiting = store.waiting_alerts()
    ways = channels() if send_with is None else send_with
    if not waiting or not ways:
        return 0
    text = "\n".join(a["message"] for a in waiting)
    delivered = False
    for send in ways:
        try:
            send(text)
            delivered = True
        except Exception as error:
            print(f"Alert by {send.__name__} failed: {type(error).__name__}")
    if not delivered:
        return 0
    store.mark_sent([a["id"] for a in waiting])
    return len(waiting)
