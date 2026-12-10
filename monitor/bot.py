"""Telegram bot: each person who writes to the bot becomes a user with their own settings and watch list.

/start                 register and see the commands
/level high|all|watch  high = only alerts with a flash-loan contract (default) · all = every alert · watch = only my watch list
/watch 0x…             alert me about this wallet (any alert, and every transaction it sends)
/unwatch 0x…           stop watching it
/list                  my watch list and settings
/check 0x…             score a wallet now with the frozen model
/email you@mail.com    also send my alerts by e-mail
/status                what the monitor has done so far
/stop                  pause my alerts (/start resumes)
/help                  this list
"""
import html, json, logging, re, time
import requests
import engine as E
from . import notify as N

log = logging.getLogger("bot")
ADDR = re.compile(r"0x[0-9a-fA-F]{40}")
HELP = __doc__.split("\n\n", 1)[1].strip()
WELCOME = ("<b>DeFi Early Warning</b>\n"
           "You are subscribed. Ethereum wallets are scored block by block with the frozen anomaly model of the study, "
           "and you will be notified when a wallet behaves anomalously.\n\n"
           "Current level: <b>{level}</b>\n"
           "• <b>high</b>: wallets owning a contract with a flash-loan callback\n"
           "• <b>all</b>: every wallet above the threshold\n"
           "• <b>watch</b>: only the wallets on your watch list\n\n"
           "/level all · /watch 0x… · /check 0x… · /list · /status · /stop · /help\n\n"
           "<i>Research prototype (GIU bachelor thesis). An alert indicates anomalous on-chain behaviour; it does not establish malicious intent.</i>")
COMMANDS = [("start", "Subscribe and show the introduction"), ("level", "Alert level: high, all or watch"),
            ("watch", "Add a wallet to your watch list"), ("unwatch", "Remove a wallet from your watch list"),
            ("check", "Score a wallet now with the frozen model"), ("list", "Your settings and watch list"),
            ("status", "Monitoring service status"), ("stop", "Pause your alerts"), ("help", "All commands")]
DESCRIPTION = ("Early-warning alerts for DeFi exploits on Ethereum. Wallets are scored in real time with a semi-supervised anomaly "
               "model (bachelor thesis, German International University). Press Start to subscribe.")


class Bot:
    def __init__(self, store, client, model, token=None):
        self.st, self.cl, self.M = store, client, model
        self.token = token or N.TG_TOKEN

    def say(self, chat, text): N.tg(chat, text, self.token)

    def handle(self, chat, name, text):
        u = self.st.user_by_chat(chat, name); cmd, _, arg = text.strip().partition(" "); cmd = cmd.split("@")[0].lower(); arg = arg.strip()
        m = ADDR.search(arg); addr = m.group(0).lower() if m else None
        if cmd == "/start":
            self.st.set_user(u["id"], active=1)
            return self.say(chat, WELCOME.format(level=u["level"]))
        if cmd == "/help":
            return self.say(chat, html.escape(HELP))
        if cmd == "/stop":
            self.st.set_user(u["id"], active=0); return self.say(chat, "Alerts paused. Send /start to resume.")
        if cmd == "/level" and arg in ("high", "all", "watch"):
            self.st.set_user(u["id"], level=arg); return self.say(chat, f"Level set to <b>{arg}</b>.")
        if cmd in ("/watch", "/unwatch") and addr:
            (self.st.watch if cmd == "/watch" else self.st.unwatch)(u["id"], addr)
            return self.say(chat, f"{'Watching' if cmd == '/watch' else 'Stopped watching'} <code>{addr}</code>.")
        if cmd == "/list":
            w = self.st.watched_by(u["id"])
            return self.say(chat, f"Level: <b>{u['level']}</b> · e-mail: {html.escape(u['email'] or 'none')}\nWatch list ({len(w)}):\n" + ("\n".join(f"<code>{a}</code>" for a in w) or "empty"))
        if cmd == "/email" and "@" in arg:
            self.st.set_user(u["id"], email=arg.lower()); return self.say(chat, "E-mail saved.")
        if cmd == "/status":
            s = json.loads(self.st.get("stats", "{}") or "{}")
            n_today = len(self.st.q("SELECT id FROM alerts WHERE kind='wallet' AND ts>?", (time.time() - 86400,)))
            n_users = len(self.st.q("SELECT id FROM users WHERE active=1"))
            return self.say(chat, f"Last block {self.st.get('last_block', '–')} · {s.get('blocks', 0)} blocks and {s.get('scored', 0)} wallets scored · "
                                  f"{n_today} alerts in 24 h · {n_users} active users")
        if cmd == "/check" and addr:
            self.say(chat, f"Checking <code>{addr}</code>…")
            try:
                out = E.check_wallet(addr, int(time.time()) - 60, self.cl, self.M)
                r = out["result"]; lab = E.alert_label(r, int(min(out["hist"]["ts"])), out["as_of_ts"])
                return self.say(chat, f"<b>{html.escape(lab)}</b> · score {r['hscore']:.3g} ({r['hscore'] / self.M.tau:.2g}× threshold) · "
                                      f"{r['n_alert']} of 24 hourly checks above · {out['n_tx']:,} transactions read")
            except E.Rejected as e:
                return self.say(chat, html.escape(str(e)))
            except Exception as e:
                return self.say(chat, "Could not check it now: " + html.escape(str(e)[:120]))
        return self.say(chat, html.escape(HELP))

    def announce(self):
        """Tell the dashboard the bot's name, so the dashboard never needs the token itself."""
        try:
            me = requests.get(f"https://api.telegram.org/bot{self.token}/getMe", timeout=15).json()
            if me.get("ok"):
                self.st.set("tg_bot", me["result"]["username"]); self.st.set("tg_bot_error", "")
                self.profile(); return True
            self.st.set("tg_bot_error", str(me.get("description", "token refused"))[:120])
        except Exception as e:
            self.st.set("tg_bot_error", str(e)[:120])
        return False

    def profile(self):
        """Command menu and profile texts shown in Telegram (set once at start; failures are ignored)."""
        api = f"https://api.telegram.org/bot{self.token}"
        for method, body in (("setMyCommands", {"commands": [{"command": c, "description": d} for c, d in COMMANDS]}),
                             ("setMyDescription", {"description": DESCRIPTION}),
                             ("setMyShortDescription", {"short_description": "Real-time early-warning alerts for DeFi exploits on Ethereum."})):
            try: requests.post(f"{api}/{method}", json=body, timeout=15)
            except Exception: pass

    def test_requests(self):
        """The dashboard's 'Send a test alert' button writes a request; the bot sends it to all active subscribers."""
        req = self.st.get("tg_test_request")
        if not req or req == self.st.get("tg_test_done"): return
        users = self.st.q("SELECT * FROM users WHERE telegram_chat IS NOT NULL AND active=1")
        ok = sum(N.tg(u["telegram_chat"], N.sample_telegram(self.M.tau), self.token) for u in users)
        self.st.set("tg_test_done", req); self.st.set("tg_test_result", f"{ok}/{len(users)}|{time.time():.0f}")

    def run(self, stop):
        if not self.token: log.warning("no TELEGRAM_BOT_TOKEN: bot not started"); return
        self.announce()
        off = int(self.st.get("tg_offset", 0))
        while not stop.is_set():
            try:
                self.test_requests()
                r = requests.get(f"https://api.telegram.org/bot{self.token}/getUpdates", params=dict(offset=off, timeout=3), timeout=15).json()
                for u in r.get("result", []):
                    off = u["update_id"] + 1; self.st.set("tg_offset", off)
                    m = u.get("message") or {}
                    if m.get("text"):
                        self.handle(m["chat"]["id"], m.get("from", {}).get("first_name", ""), m["text"])
            except Exception as e:
                log.warning("bot: %s", e); stop.wait(5)
