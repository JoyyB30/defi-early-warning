"""Extension (not in the thesis report): new checks that need live Etherscan data.

    python extlive.py new-exploits                 # point 3: score the exploits after the study (newexp/new_cases.csv)
    python extlive.py sample --kind deployers      # point 1: hard test, ordinary wallets that deploy contracts
    python extlive.py sample --kind users          # same sampling rule as the study, any period

Every run uses the frozen model and the study's feature code (engine.py) unchanged. Results go to data/*.csv
and are shown on the dashboard page "Checks & New Data". Runs can be stopped and restarted: rows already
in the output file are skipped. Needs ETHERSCAN_KEY in the environment (or --key).
"""
import argparse, datetime as dt, os, random, sys, time
import numpy as np, pandas as pd
import engine as E

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
PROTO = ["0x7a250d5630b4cf539739df2c5dacb4c659f2488d", "0xe592427a0aece92de3edee1f18e0157c05861564",
         "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45", "0x7d2768de32b0b80b7a3454c06bdac94a69ddc7a9",
         "0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2", "0x3d9819210a31b4961b30ef54be2aed79b9c9cd3b"]


def ts_of(day):
    return int(dt.datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc).timestamp())


def exploit_times():
    """Times of all known exploits (study + new cases), for the 7-days-before / 1-day-after exclusion."""
    t = [ts_of(d) for d in pd.read_csv(os.path.join(DATA, "cases.csv")).exploit_date]
    p = os.path.join(HERE, "newexp", "new_cases.csv")
    if os.path.exists(p): t += [ts_of(d) for d in pd.read_csv(p).date]
    return np.array(sorted(t))


def attack_senders():
    s = set(pd.read_csv(os.path.join(DATA, "cases.csv")).sender.str.lower())
    p = os.path.join(HERE, "newexp", "new_cases.csv")
    if os.path.exists(p): s |= set(pd.read_csv(p).attacker.dropna().str.lower())
    return s


def near_exploit(t, ex):
    return bool(((t >= ex - 7 * 86400) & (t <= ex + 86400)).any())


SAMPLE_COLS = ["address", "kind", "anchor_ts", "ref_tx", "status", "reason", "hscore", "alert", "lead_h", "label", "quiet",
               "n_tx", "age_d", "f1", "f2", "f3", "f4", "f5", "f6"]
CASE_COLS = ["case_id", "date", "name", "scope", "status", "reason", "sender", "block", "hscore", "alert", "lead_h", "label",
             "quiet", "n_tx", "age_d", "f1", "f2", "f3", "f4", "f5", "f6"]


def append(path, row, cols):
    """Append one row with a fixed set of columns, so rejected and scored rows line up."""
    pd.DataFrame([row]).reindex(columns=cols).to_csv(path, mode="a", header=not os.path.exists(path), index=False)


def row_out(res, h, anchor_t, model):
    first = int(min(h["ts"])) if h["ts"] else None
    lab = E.alert_label(res, first, anchor_t)
    sh, hi = model.drivers(res["features"], res["scores"])
    x = res["features"][hi]
    return dict(hscore=res["hscore"], alert=res["alert"], lead_h=res["lead_h"], label=lab, quiet=res["quiet"],
                n_tx=len(h["ts"]), age_d=float(res["features"][0, 0]),
                **{f"f{i + 1}": float(x[i]) for i in range(6)})


# ---------------------------------------------------------------- point 3: new exploits
def new_exploits(cl, model, out_path, cases_path=None, progress=None):
    cases = pd.read_csv(cases_path or os.path.join(HERE, "newexp", "new_cases.csv"))
    done = set(pd.read_csv(out_path).case_id) if os.path.exists(out_path) else set()
    for c in cases.itertuples():
        if c.case_id in done: continue
        r = dict(case_id=c.case_id, date=c.date, name=c.name, scope=c.scope, status="scored", reason="")
        try:
            tx_hash = c.tx_hash if isinstance(c.tx_hash, str) and c.tx_hash.startswith("0x") else None
            if tx_hash:  # attacker = sender of the exploit transaction, as in the study
                tx = cl.call(module="proxy", action="eth_getTransactionByHash", txhash=tx_hash).get("result") or {}
                sender, block = tx.get("from", "").lower(), int(tx.get("blockNumber", "0x0"), 16)
            elif isinstance(c.attacker, str) and not pd.isna(c.block):
                sender, block = c.attacker.lower(), int(c.block)
            else:
                raise E.Rejected("no attack transaction or block given")
            if not sender or not block: raise E.Rejected("transaction not found")
            r.update(sender=sender, block=block)
            t = cl.block_time(block)
            out = E.check_wallet(sender, t, cl, model, anchor_hash=tx_hash, anchor_block=block, allow_heavy=True)
            r.update(row_out(out["result"], out["hist"], t, model))
        except E.Rejected as e:
            r.update(status="not scored", reason=str(e))
        except E.EtherscanError as e:
            print(f"{c.case_id}: Etherscan refused ({e}); it will be tried again on the next run"); time.sleep(10); continue
        append(out_path, r, CASE_COLS)
        if progress: progress()
        print(f"{c.case_id} {c.name:20s} {r['status']:10s} score={r.get('hscore', '')} alert={r.get('alert', '')} {r['reason']}")


# ---------------------------------------------------------------- point 1 (hard test) and point 3 (new period): sampled wallets
def pick_deployer(cl, blk, rng):
    """First block at or after blk that has a contract creation sent by a wallet; returns (sender, deploy time)."""
    for b in range(blk, blk + 40):
        B = cl.call(module="proxy", action="eth_getBlockByNumber", tag=hex(b), boolean="true").get("result") or {}
        txs = [x for x in B.get("transactions", []) if x.get("to") in (None, "", "0x")]
        if txs:
            x = rng.choice(txs)
            return x["from"].lower(), int(B["timestamp"], 16), x["hash"].lower()
    return None, None, None


def pick_user(cl, blk, rng):
    """Same rule as the study: a random successful sender to one of the six protocol contracts in the next 3,000 blocks."""
    p = rng.choice(PROTO)
    r = cl.call(module="account", action="txlist", address=p, startblock=blk, endblock=blk + 3000, page=1, offset=200, sort="asc").get("result")
    r = [x for x in (r if isinstance(r, list) else []) if x.get("isError") == "0" and x.get("to", "").lower() == p]
    if not r: return None, None, None
    x = rng.choice(r)
    return x["from"].lower(), int(x["timeStamp"]), x["hash"].lower()


def read_rows(path, cols):
    """Read an output file; also repairs files written by older versions whose header was shorter than the rows."""
    import csv
    if not os.path.exists(path): return pd.DataFrame(columns=cols)
    rows = list(csv.reader(open(path)))
    if not rows: return pd.DataFrame(columns=cols)
    head = rows[0] if len(rows[0]) == len(cols) else cols
    body = [r + [""] * (len(head) - len(r)) for r in rows[1:]]
    d = pd.DataFrame(body, columns=head)
    d = d.where(d != "", np.nan)
    for c in ("hscore", "lead_h", "anchor_ts", "n_tx", "age_d", "f1", "f2", "f3", "f4", "f5", "f6"):
        if c in d: d[c] = pd.to_numeric(d[c], errors="coerce")
    if "alert" in d: d["alert"] = d["alert"].astype(str).str.lower().eq("true")
    return d


def sample(cl, model, kind, start, end, n, out_path, seed=2026, workers=4, progress=None):
    """Draw wallets until n are scored. Several wallets are processed at once (workers); the shared rate limiter
    keeps the total below the Etherscan limit, so this is about twice as fast as one at a time."""
    from concurrent.futures import ThreadPoolExecutor
    import threading
    ex, bad = exploit_times(), attack_senders()
    old = read_rows(out_path, SAMPLE_COLS)
    if len(old) and len(pd.read_csv(out_path, nrows=0).columns) != len(SAMPLE_COLS):
        old.reindex(columns=SAMPLE_COLS).to_csv(out_path, index=False)  # repair an old file once
    seen = set(old.address.dropna()); got = int((old.status == "scored").sum()) if len(old) else 0
    if got >= n: print(f"{kind}: already {got} scored, nothing to do"); return
    b0, b1 = cl.block_at(ts_of(start)), cl.block_at(min(ts_of(end), int(time.time()) - 3 * 86400))
    lock = threading.Lock(); state = dict(got=got, stop=False, errors=0)

    def refused(e):
        """Etherscan refused (usually its rate limit): wait and go on; stop only after many refusals in a row."""
        with lock:
            state["errors"] += 1; n_err = state["errors"]
            if n_err >= 25:
                if not state["stop"]: print("Etherscan keeps refusing; stopping. Run the cell again later to continue.", e)
                state["stop"] = True
        if not state["stop"]: time.sleep(min(30, 3 * n_err))
    master = random.Random(seed + (0 if kind == "users" else 1))
    tasks = [(master.randint(b0, b1), master.randrange(10**9)) for _ in range(n * 8)]

    def one(task):
        if state["stop"]: return
        blk, sub = task; rng = random.Random(sub)
        try:
            addr, t0, h0 = (pick_deployer if kind == "deployers" else pick_user)(cl, blk, rng)
        except E.EtherscanError as e:
            refused(e); return
        with lock:
            if state["stop"] or not addr or addr in seen or addr in bad: return
            seen.add(addr)
        # deployers: check the wallet some hours after its deployment, so the deployment is inside the 24-hour window
        anchor_t = t0 + rng.randint(1, 23) * 3600 if kind == "deployers" else t0
        anchor_hash = None if kind == "deployers" else h0
        r = dict(address=addr, kind=kind, anchor_ts=anchor_t, ref_tx=h0, status="scored", reason="")
        try:
            if near_exploit(anchor_t, ex): raise E.Rejected("within 7 days before / 1 day after an exploit")
            if cl.is_contract(addr): raise E.Rejected("contract")
            h = cl.history(addr, cl.block_at(anchor_t), E.MAX_TX_NORMAL)
            if h["truncated"]: raise E.Rejected("over 30,000 transactions")
            if not h["ts"]: raise E.Rejected("no history")
            r.update(row_out(E.horizon_result(h, anchor_t, anchor_hash, model), h, anchor_t, model))
        except E.Rejected as e:
            r.update(status="rejected", reason=str(e))
        except E.EtherscanError as e:
            with lock: seen.discard(addr)  # not written: it can be drawn again later
            refused(e); return
        with lock:
            state["errors"] = 0
            if r["status"] == "scored":
                if state["got"] >= n: return
                state["got"] += 1
                if state["got"] >= n: state["stop"] = True
                print(f"{state['got']:4d}/{n} score={r['hscore']:.3g} alert={r['alert']}", flush=True)
            append(out_path, r, SAMPLE_COLS)
            if progress and r["status"] == "scored" and state["got"] % 10 == 0:
                try: progress()
                except Exception: pass

    with ThreadPoolExecutor(workers) as pool:
        list(pool.map(one, tasks))
    d = read_rows(out_path, SAMPLE_COLS); s = d[d.status == "scored"]
    print(f"\n{kind}: {len(s)} scored, {int(s.alert.sum())} alarms ({s.alert.mean():.2%}); rejected {int((d.status != 'scored').sum())}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=["new-exploits", "sample"])
    ap.add_argument("--kind", choices=["deployers", "users"], default="deployers")
    ap.add_argument("--start", default="2023-01-01"); ap.add_argument("--end", default="2026-09-08")
    ap.add_argument("--n", type=int, default=300)
    ap.add_argument("--key", default=os.environ.get("ETHERSCAN_KEY", ""))
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    cl, model = E.Client(a.key), E.Frozen()
    if a.what == "new-exploits":
        new_exploits(cl, model, a.out or os.path.join(DATA, "new_exploits.csv"))
    else:
        default = "hard_test.csv" if a.kind == "deployers" else f"new_period_{a.kind}.csv"
        sample(cl, model, a.kind, a.start, a.end, a.n, a.out or os.path.join(DATA, default))
