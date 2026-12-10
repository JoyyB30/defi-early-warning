"""Send alerts by Telegram and e-mail. Settings come from the environment (see .env.example)."""
import html, json, os, smtplib, ssl, time
from email.message import EmailMessage
import requests

TG_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
def smtp():
    """E-mail settings, read at send time (Gmail defaults: only SMTP_USER and SMTP_PASSWORD are needed)."""
    g = os.environ.get
    user = g("SMTP_USER", "")
    return dict(host=g("SMTP_HOST", "") or "smtp.gmail.com", port=int(g("SMTP_PORT", "") or 465), user=user,
                password=g("SMTP_PASSWORD", "").replace(" ", ""), sender=g("SMTP_FROM", "") or user)


def brevo():
    """Brevo (free, 300 e-mails a day) sends over HTTPS, so it also works where mail ports are blocked (e.g. Colab)."""
    return os.environ.get("BREVO_API_KEY", "").strip()


def email_ready(): return bool((brevo() and smtp()["sender"]) or (smtp()["user"] and smtp()["password"]))


def _brevo_send(key, sender, to, subject, text):
    r = requests.post("https://api.brevo.com/v3/smtp/email", timeout=30,
                      headers={"api-key": key, "accept": "application/json", "content-type": "application/json"},
                      json=dict(sender=dict(name="DeFi Early Warning", email=sender), to=[dict(email=to)], subject=subject, textContent=text))
    if r.status_code >= 300:
        raise RuntimeError(f"Brevo {r.status_code}: {r.text[:200]}")
FN = ["Age (days)", "Funding burst", "Failed share", "Contracts deployed (24 h)", "Flash-loan callback", "DeFi functions"]
ES = "https://etherscan.io"


def tg(chat, text, token=None):
    token = token or TG_TOKEN
    if not token: return False
    try:
        r = requests.post(f"https://api.telegram.org/bot{token}/sendMessage", timeout=20,
                          json=dict(chat_id=chat, text=text, parse_mode="HTML", disable_web_page_preview=True))
        if r.status_code == 429:  # Telegram rate limit: wait as told, then retry once
            time.sleep(int(r.json().get("parameters", {}).get("retry_after", 2))); return tg(chat, text, token)
        return r.ok
    except Exception:
        return False


def _send(S, m, port):
    """Gmail accepts port 465 (SSL) and port 587 (STARTTLS); some networks block one of them."""
    ctx = ssl.create_default_context()
    if port == 465:
        with smtplib.SMTP_SSL(S["host"], 465, context=ctx, timeout=30) as s:
            s.login(S["user"], S["password"]); s.send_message(m)
    else:
        with smtplib.SMTP(S["host"], port, timeout=30) as s:
            s.ehlo(); s.starttls(context=ctx); s.ehlo(); s.login(S["user"], S["password"]); s.send_message(m)


def email(to, subject, text, raise_errors=False):
    S = smtp()
    if brevo():
        try:
            if not S["sender"]: raise RuntimeError("set SMTP_USER (or SMTP_FROM) to the sender address verified in Brevo")
            _brevo_send(brevo(), S["sender"], to, subject, text); return True
        except Exception as e:
            if raise_errors: raise
            return False
    if not (S["user"] and S["password"]):
        if raise_errors: raise RuntimeError("SMTP_USER / SMTP_PASSWORD are not set")
        return False
    m = EmailMessage(); m["From"], m["To"], m["Subject"] = f"DeFi Early Warning <{S['sender']}>", to, subject; m.set_content(text)
    errs = []
    for port in dict.fromkeys([S["port"], 587, 465]):  # the configured port first, then the other one
        try:
            _send(S, m, port); return True
        except smtplib.SMTPAuthenticationError as e:  # wrong user or app password: the other port will not help
            errs.append(f"port {port}: login refused ({e.smtp_code})"); break
        except Exception as e:
            errs.append(f"port {port}: {type(e).__name__}: {e}")
    if raise_errors: raise RuntimeError("; ".join(errs))
    return False


WELCOME = ("You are subscribed to DeFi Early Warning alerts ({level}).\n\n"
           "high  = wallets that own a contract with a flash-loan callback (the strongest attacker pattern in the study)\n"
           "all   = every wallet whose anomaly score passes the frozen threshold 0.0120\n"
           "watch = only the wallets you listed{watch}\n\n"
           "An alert means unusual on-chain behaviour on six public features, not proof of an attack.\n"
           "Research prototype from the bachelor thesis 'Early Warning for DeFi Exploits' (Joy Bassem, GIU).")


def sample_telegram(tau):
    a = dict(address="0x0000000000000000000000000000000000000000", kind="wallet", level="high", block=0, score=448.8,
             label="New wallet", features=json.dumps([0.2, 1e9, 0, 1, 1, 3]), tx_hash="", detail="")
    return "<b>TEST MESSAGE</b> (example values; not a real alert)\n\n" + fmt(a, tau)[1]


def sample_alert(tau):
    """A made-up alert with the shape of a real one (EXP036's features), for the test e-mail."""
    a = dict(address="0x0000000000000000000000000000000000000000", kind="wallet", level="high", block=0, score=448.8,
             label="New wallet", features=json.dumps([0.2, 1e9, 0, 1, 1, 3]), tx_hash="", detail="")
    subj, _, plain = fmt(a, tau)
    return "[TEST] " + subj, "This is a TEST e-mail with example values, not a real alert.\n\n" + plain


def fmt(a, tau):
    """(subject, telegram html, plain text) for one alert row."""
    addr = a["address"]; short = f"{addr[:8]}…{addr[-6:]}"
    if a["kind"] == "wallet":
        f = json.loads(a["features"] or "[0,0,0,0,0,0]")
        head = "High-priority alert" if a["level"] == "high" else "Alert"
        val = lambda i, v: "first funding" if i == 1 and v >= 1e8 else ("yes" if i == 4 else f"{v:,.1f}" if i == 0 else f"{v:g}")
        lines = [f"{FN[i]}: {val(i, v)}" for i, v in enumerate(f) if (i == 0 or v)]
        why = "owns a contract with a flash-loan callback" if f[4] else "unusual on-chain behaviour"
        subj = f"[DeFi Early Warning] {head}: {short} ({why})"
        plain = (f"{head}: wallet {addr} is anomalous ({a['label']}).\nScore {a['score']:.3g} = {a['score'] / tau:,.0f}x the threshold, block {a['block']}.\n"
                 + "\n".join(lines) + f"\n{ES}/address/{addr}\n\nAn alert indicates anomalous behaviour; it does not establish malicious intent.")
        tgt = (f"<b>{'🔴' if a['level'] == 'high' else '🟠'} {head}</b> · {html.escape(a['label'])}\n<a href=\"{ES}/address/{addr}\">{short}</a>"
               f"\nscore <b>{a['score']:.3g}</b> ({a['score'] / tau:,.0f}× threshold) · block {a['block']}\n" + "\n".join(html.escape(l) for l in lines)
               + "\n<i>Anomalous behaviour; not evidence of malicious intent.</i>")
    else:  # activity of a flagged or watched wallet (pending in the mempool, or just mined)
        where = "in the mempool (pending)" if a["kind"] == "pending" else f"in block {a['block']}"
        subj = f"[DeFi Early Warning] Flagged wallet {short} sent a transaction {where}"
        plain = f"Wallet {addr} ({a['detail']}) sent a transaction {where}.\n{ES}/tx/{a['tx_hash']}"
        tgt = (f"<b>⚡ Transaction {where}</b>\n<a href=\"{ES}/address/{addr}\">{short}</a> · {html.escape(a['detail'] or '')}"
               f"\n<a href=\"{ES}/tx/{a['tx_hash']}\">open transaction</a>")
    return subj, tgt, plain


def deliver(store, alert_id, tau):
    """Send one alert to everyone who should get it. Returns the number of messages sent."""
    a = store.q("SELECT * FROM alerts WHERE id=?", (alert_id,), one=True)
    subj, tgt, plain = fmt(a, tau); n = 0
    for u in store.recipients(a["address"], a["level"]):
        if u["telegram_chat"]:
            ok = tg(u["telegram_chat"], tgt); store.delivered(alert_id, u["id"], "telegram", ok); n += ok
        if u["email"]:
            ok = email(u["email"], subj, plain); store.delivered(alert_id, u["id"], "email", ok); n += ok
    return n
