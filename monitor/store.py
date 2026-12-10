"""SQLite storage shared by the monitor and the dashboard: users, watch lists, wallet cache, alerts, deliveries.
One file (MONITOR_DB, default data/monitor.db). WAL mode lets the dashboard read while the monitor writes."""
import json, os, sqlite3, threading, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.environ.get("MONITOR_DB", os.path.join(HERE, "data", "monitor.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT, telegram_chat TEXT UNIQUE, email TEXT UNIQUE,
    level TEXT DEFAULT 'high', active INTEGER DEFAULT 1, created REAL);
CREATE TABLE IF NOT EXISTS watch (user_id INTEGER, address TEXT, PRIMARY KEY (user_id, address));
CREATE TABLE IF NOT EXISTS wallets (address TEXT PRIMARY KEY, is_contract INTEGER, heavy INTEGER DEFAULT 0,
    last_block INTEGER DEFAULT -1, rows TEXT, updated REAL);
CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, address TEXT, kind TEXT, level TEXT, block INTEGER, ts INTEGER,
    score REAL, label TEXT, features TEXT, tx_hash TEXT, detail TEXT, created REAL);
CREATE INDEX IF NOT EXISTS alerts_addr ON alerts(address, ts);
CREATE TABLE IF NOT EXISTS deliveries (alert_id INTEGER, user_id INTEGER, channel TEXT, ok INTEGER, at REAL,
    PRIMARY KEY (alert_id, user_id, channel));
CREATE TABLE IF NOT EXISTS state (k TEXT PRIMARY KEY, v TEXT);
"""


class Store:
    def __init__(self, path=None):
        self.path = path or DB_PATH
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        self.db = sqlite3.connect(self.path, check_same_thread=False, timeout=30)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL"); self.db.executescript(SCHEMA); self.db.commit()

    def q(self, sql, args=(), one=False):
        with self.lock:
            cur = self.db.execute(sql, args); rows = cur.fetchall()
        return (rows[0] if rows else None) if one else rows

    def x(self, sql, args=()):
        with self.lock:
            cur = self.db.execute(sql, args); self.db.commit(); return cur.lastrowid

    # ---- state
    def get(self, k, default=None):
        r = self.q("SELECT v FROM state WHERE k=?", (k,), one=True); return r["v"] if r else default

    def set(self, k, v): self.x("INSERT OR REPLACE INTO state VALUES (?,?)", (k, str(v)))

    # ---- users
    def user_by_chat(self, chat, name=""):
        r = self.q("SELECT * FROM users WHERE telegram_chat=?", (str(chat),), one=True)
        if r: return r
        self.x("INSERT INTO users (name, telegram_chat, created) VALUES (?,?,?)", (name, str(chat), time.time()))
        return self.q("SELECT * FROM users WHERE telegram_chat=?", (str(chat),), one=True)

    def user_by_email(self, email, name=""):
        email = email.strip().lower()
        r = self.q("SELECT * FROM users WHERE email=?", (email,), one=True)
        if r: return r
        self.x("INSERT INTO users (name, email, created) VALUES (?,?,?)", (name, email, time.time()))
        return self.q("SELECT * FROM users WHERE email=?", (email,), one=True)

    def set_user(self, uid, **kw):
        for k, v in kw.items():
            if k in ("level", "active", "email", "name"): self.x(f"UPDATE users SET {k}=? WHERE id=?", (v, uid))

    def watch(self, uid, addr): self.x("INSERT OR IGNORE INTO watch VALUES (?,?)", (uid, addr.lower()))
    def unwatch(self, uid, addr): self.x("DELETE FROM watch WHERE user_id=? AND address=?", (uid, addr.lower()))
    def watched_by(self, uid): return [r["address"] for r in self.q("SELECT address FROM watch WHERE user_id=?", (uid,))]
    def all_watched(self): return {r["address"] for r in self.q("SELECT DISTINCT address FROM watch w JOIN users u ON u.id=w.user_id WHERE u.active=1")}

    def recipients(self, address, level):
        """Active users who get this alert: everyone watching the address, plus users whose level accepts it."""
        levels = {"high": ("all", "high"), "all": ("all",)}.get(level, ())
        cond = f" OR u.level IN ({','.join('?' * len(levels))})" if levels else ""
        return self.q(f"SELECT DISTINCT u.* FROM users u LEFT JOIN watch w ON w.user_id=u.id AND w.address=? "
                      f"WHERE u.active=1 AND (w.address IS NOT NULL{cond})", (address, *levels))

    # ---- wallet cache (raw Etherscan rows, so a wallet is re-read incrementally)
    def wallet(self, addr):
        r = self.q("SELECT * FROM wallets WHERE address=?", (addr,), one=True)
        return None if r is None else dict(r, rows=json.loads(r["rows"] or "[]"))

    def save_wallet(self, addr, is_contract, rows, last_block, heavy=0):
        self.x("INSERT OR REPLACE INTO wallets VALUES (?,?,?,?,?,?)", (addr, int(is_contract), int(heavy), last_block, json.dumps(rows), time.time()))

    # ---- alerts
    def recent_alert(self, addr, kind, within_s, now):
        return self.q("SELECT * FROM alerts WHERE address=? AND kind=? AND ts>?", (addr, kind, now - within_s), one=True)

    def add_alert(self, **a):
        a.setdefault("created", time.time())
        cols = ",".join(a); return self.x(f"INSERT INTO alerts ({cols}) VALUES ({','.join('?' * len(a))})", tuple(a.values()))

    def flagged_since(self, ts, level=None):
        sql = "SELECT DISTINCT address FROM alerts WHERE kind='wallet' AND ts>?" + (" AND level=?" if level else "")
        return {r["address"] for r in self.q(sql, (ts, level) if level else (ts,))}

    def delivered(self, alert_id, uid, channel, ok):
        self.x("INSERT OR REPLACE INTO deliveries VALUES (?,?,?,?,?)", (alert_id, uid, channel, int(ok), time.time()))
