"""Block scanner: reads every new Ethereum block, scores the wallets in it with the frozen model, stores alerts and
sends them. One scanner serves all users: wallets are fetched once and cached, users only choose what they receive.

Which wallets are scored in a block (most important first, up to MAX_WALLETS_PER_BLOCK):
  0. wallets on any user's watch list
  1. wallets that deploy a contract (the study found contract activity drives the anomaly score)
  2. wallets that use one of the study's DeFi contracts (Uniswap, Aave, Compound)
The features and model are the study's, unchanged. The 24 hourly checks end at the current block
(the newest check sees the block itself), so an alert can fire in the same block as a suspicious deployment.
"""
import json, logging, time
import numpy as np
import engine as E

log = logging.getLogger("scanner")
DAY = 86400


def level_of(res, tau):
    """'high' when the wallet owns a contract with a flash-loan callback (F5) at an alerting hour, else 'all'.
    From the extension analysis: 14 of 19 caught attackers vs 1 of 15 false warnings had F5. Not a thesis result."""
    al = res["scores"] >= tau
    return "high" if (res["features"][al, 4] > 0).any() else "all"


class Scanner:
    def __init__(self, client, model, store, notify=None, max_wallets=15, max_lag=30):
        self.cl, self.M, self.st, self.notify = client, model, store, notify
        self.max_wallets, self.max_lag = max_wallets, max_lag
        self.stats = dict(blocks=0, scored=0, alerts=0, skipped_wallets=0, skipped_blocks=0)

    # ---------------------------------------------------------------- wallet history, cached and read incrementally
    def _fetch(self, addr, start, end):
        out, s = {}, start
        while True:
            r = self.cl.call(module="account", action="txlist", address=addr, startblock=s, endblock=end,
                             page=1, offset=E.PAGE, sort="asc").get("result")
            if not isinstance(r, list) or not r: break
            for x in r:  # keep only what the feature code reads; bytecode only for contract creations
                out[x["hash"]] = {k: x.get(k, "") for k in ("hash", "from", "to", "value", "isError", "timeStamp", "blockNumber")}
                out[x["hash"]]["input"] = x.get("input", "0x") if not x.get("to") else "0x"
            if len(r) < E.PAGE or len(out) > E.MAX_TX_NORMAL: break
            nb = int(r[-1]["blockNumber"])
            if nb == s: break
            s = nb
        return list(out.values())

    def history(self, addr, block):
        w = self.st.wallet(addr)
        if w is None:
            ic = self.cl.is_contract(addr)
            if ic: self.st.save_wallet(addr, True, [], block); return None
            w = dict(is_contract=0, heavy=0, last_block=-1, rows=[])
        if w["is_contract"] or w["heavy"]: return None
        if block > w["last_block"]:
            new = self._fetch(addr, w["last_block"] + 1, block)
            seen = {x["hash"] for x in w["rows"]}; rows = w["rows"] + [x for x in new if x["hash"] not in seen]
            heavy = len(rows) > E.MAX_TX_NORMAL
            self.st.save_wallet(addr, False, [] if heavy else rows, block, heavy)
            if heavy: return None
            w["rows"] = rows
        return E.compact(addr, w["rows"])

    # ---------------------------------------------------------------- scoring
    def score(self, addr, block, ts):
        h = self.history(addr, block)
        if h is None or not h["ts"]: return None
        anchor = ts + 3601  # checks at ts+1 s, ts+1 s-1 h, ... : the newest one includes this block
        res = E.horizon_result(h, anchor, None, self.M)
        self.stats["scored"] += 1
        return h, res, anchor

    def maybe_alert(self, addr, block, ts, h, res, anchor):
        if not res["alert"]: return None
        lvl = level_of(res, self.M.tau)
        prev = self.st.recent_alert(addr, "wallet", DAY, ts)
        if prev and not (prev["level"] == "all" and lvl == "high"): return None  # one alert a day, unless it becomes high
        i = int(np.argmax(res["scores"])); f = [float(v) for v in res["features"][i]]
        aid = self.st.add_alert(address=addr, kind="wallet", level=lvl, block=block, ts=ts, score=float(res["hscore"]),
                                label=E.alert_label(res, int(min(h["ts"])), anchor), features=json.dumps(f), tx_hash="", detail="")
        self.stats["alerts"] += 1
        log.info("ALERT %s %s score=%.3g block=%d", lvl, addr, res["hscore"], block)
        if self.notify: self.notify(aid)
        return aid

    def activity(self, x, block, ts, flagged, watched):
        """A flagged or watched wallet sent a transaction that was just mined."""
        a = x["from"].lower()
        if self.st.q("SELECT 1 FROM alerts WHERE address=? AND kind IN ('mined','pending') AND ts>?", (a, ts - 600), one=True): return
        lvl = "high" if a in flagged else "watch"
        aid = self.st.add_alert(address=a, kind="mined", level=lvl, block=block, ts=ts, score=None, label="", features="",
                                tx_hash=x["hash"], detail=("flagged wallet" if a in flagged else "on your watch list") + f", to {(x.get('to') or 'new contract')[:10]}")
        if self.notify: self.notify(aid)

    def process_block(self, b):
        B = self.cl.call(module="proxy", action="eth_getBlockByNumber", tag=hex(b), boolean="true").get("result") or {}
        ts = int(B.get("timestamp", "0x0"), 16)
        watched, flagged = self.st.all_watched(), self.st.flagged_since(ts - 3 * DAY, "high")
        prio = {}
        for x in B.get("transactions", []):
            a = (x.get("from") or "").lower(); to = (x.get("to") or "").lower()
            if not a: continue
            if a in flagged or a in watched: self.activity(x, b, ts, flagged, watched)
            p = 0 if a in watched else 1 if not to else 2 if to in E.P_INDEX else None
            if p is not None: prio[a] = min(p, prio.get(a, 9))
        order = sorted(prio, key=prio.get)
        self.stats["skipped_wallets"] += max(0, len(order) - self.max_wallets)
        for a in order[: self.max_wallets]:
            try:
                r = self.score(a, b, ts)
                if r: self.maybe_alert(a, b, ts, *r)
            except E.EtherscanError as e:
                log.warning("etherscan %s: %s", a, e)
        self.stats["blocks"] += 1
        self.st.set("last_block", b); self.st.set("last_block_ts", ts); self.st.set("stats", json.dumps(self.stats))

    def head(self):
        return int(self.cl.call(module="proxy", action="eth_blockNumber").get("result"), 16)

    def run(self, stop, poll_s=4):
        while not stop.is_set():
            try:
                head = self.head(); last = int(self.st.get("last_block", head - 1))
                if head - last > self.max_lag:  # fell behind (restart, outage): jump ahead and say so
                    self.stats["skipped_blocks"] += head - last - 1; last = head - 1
                for b in range(last + 1, head + 1):
                    if stop.is_set(): break
                    self.process_block(b)
            except Exception as e:
                log.exception("scanner loop: %s", e); time.sleep(10)
            stop.wait(poll_s)
