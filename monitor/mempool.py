"""Optional mempool watch (needs ALCHEMY_WSS, e.g. wss://eth-mainnet.g.alchemy.com/v2/<key>).

It listens for PENDING transactions sent by wallets that the scanner flagged (high level, last 3 days) or that a
user watches, and alerts at once, before the transaction is mined. Limits: attackers often send through private
relays (e.g. Flashbots), which never reach the public mempool, and an exploit transaction is usually mined within
seconds. The main early warning is therefore the wallet alert from the block scanner, often hours before.
"""
import asyncio, json, logging, time

log = logging.getLogger("mempool")


class Mempool:
    def __init__(self, store, wss, notify=None, refresh_s=300):
        self.st, self.wss, self.notify, self.refresh_s = store, wss, notify, refresh_s

    def addresses(self):
        return sorted(self.st.flagged_since(time.time() - 3 * 86400, "high") | self.st.all_watched())[:1000]

    def on_pending(self, tx):
        a = (tx.get("from") or "").lower(); h = tx.get("hash", "")
        if not a or self.st.q("SELECT 1 FROM alerts WHERE tx_hash=?", (h,), one=True): return
        flagged = a in self.st.flagged_since(time.time() - 3 * 86400, "high")
        aid = self.st.add_alert(address=a, kind="pending", level="high" if flagged else "watch", block=None, ts=int(time.time()),
                                score=None, label="", features="", tx_hash=h,
                                detail=("flagged wallet" if flagged else "on your watch list") + f", to {(tx.get('to') or 'new contract')[:10]}")
        log.info("PENDING %s %s", a, h)
        if self.notify: self.notify(aid)

    async def _loop(self, stop):
        import websockets
        while not stop.is_set():
            addrs = self.addresses()
            if not addrs:
                await asyncio.sleep(30); continue
            try:
                async with websockets.connect(self.wss, ping_interval=20) as ws:
                    await ws.send(json.dumps(dict(jsonrpc="2.0", id=1, method="eth_subscribe",
                                                  params=["alchemy_pendingTransactions", {"fromAddress": addrs, "hashesOnly": False}])))
                    until = time.time() + self.refresh_s
                    while time.time() < until and not stop.is_set():  # re-subscribe regularly with the new address list
                        try:
                            msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=10))
                        except asyncio.TimeoutError:
                            continue
                        tx = msg.get("params", {}).get("result")
                        if isinstance(tx, dict): self.on_pending(tx)
            except Exception as e:
                log.warning("mempool: %s", e); await asyncio.sleep(10)

    def run(self, stop):
        if not self.wss: log.info("no ALCHEMY_WSS: mempool watch off"); return
        asyncio.run(self._loop(stop))
