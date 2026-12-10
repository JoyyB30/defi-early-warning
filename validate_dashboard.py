"""Validation of the Early Warning dashboard against the frozen Colab results.

Run from the dashboard folder:
    python validate_dashboard.py            # offline checks V1-V3 (no internet needed)
    python validate_dashboard.py --live 12  # also V4: replay 12 test exploits from live Etherscan data
                                            # (needs ETHERSCAN_KEY in the environment)
Writes validation_report.csv and prints PASS / FAIL for every check.

V1  Model:    the dashboard's numpy autoencoder gives the same output as the frozen PyTorch model (autoencoder.pt).
V2  Scores:   re-scoring every stored hourly feature row reproduces the scores computed in Colab.
V3  Results:  the headline numbers recomputed from those scores equal the frozen thesis results.
V4  Live:     rebuilding exploit wallets from live Etherscan data reproduces their stored test scores.
"""
import json, os, sys, time
import numpy as np, pandas as pd
import engine as E

HERE = os.path.dirname(os.path.abspath(__file__)); D = os.path.join(HERE, "data")
rows = []


def check(vid, name, ok, detail):
    rows.append(dict(check=vid, name=name, result="PASS" if ok else "FAIL", detail=detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {vid} {name}: {detail}")


M = E.Frozen()
F6 = ["f1", "f2", "f3", "f4", "f5", "f6"]

# ---------------------------------------------------------------- V1 numpy vs PyTorch
try:
    import torch, torch.nn as nn
    sd = torch.load(os.path.join(HERE, "frozen", "autoencoder.pt"), map_location="cpu", weights_only=True)

    def mlp(dims):
        L = []
        for k in range(len(dims) - 1):
            L.append(nn.Linear(dims[k], dims[k + 1]))
            if k < len(dims) - 2: L.append(nn.ReLU())
        return nn.Sequential(*L)

    class AE(nn.Module):
        def __init__(s): super().__init__(); s.enc = mlp([6, 16, 3]); s.dec = mlp([3, 16, 6])
        def forward(s, x): return s.dec(s.enc(x))

    m = AE(); m.load_state_dict(sd); m.eval()
    H = pd.read_csv(os.path.join(D, "wallet_hours.csv"))
    Z = M.prep(H[F6].values.astype(float))
    with torch.no_grad():
        x = torch.tensor(Z, dtype=torch.float32); ref = ((m(x) - x) ** 2).mean(1).numpy().astype(float)
    mine = M.errors(Z)
    rel = np.abs(mine - ref) / np.maximum(np.abs(ref), 1e-12)
    check("V1", "numpy model = PyTorch model", rel.max() < 1e-3,
          f"{len(Z):,} feature rows; largest relative difference {rel.max():.2%} (32-bit rounding, far too small to change any alert)")
except ImportError:
    check("V1", "numpy model = PyTorch model", False, "torch not installed: run `pip install torch` and repeat")

# ---------------------------------------------------------------- V2 hourly and wallet scores
H = pd.read_csv(os.path.join(D, "wallet_hours.csv"))
att = pd.read_csv(os.path.join(D, "test_attack_horizons.csv")); nor = pd.read_csv(os.path.join(D, "test_normal_horizons.csv"))
H["s_dash"] = M.errors(M.prep(H[F6].values.astype(float)))
rel = (H.s_dash - H.score).abs() / H.score.abs().clip(lower=1e-12)
check("V2a", "hourly scores reproduced", rel.max() < 1e-4, f"{len(H):,} hourly rows ({H.wid.nunique():,} wallets x 24); largest relative difference {rel.max():.1e}")

g = H.groupby("wid")
mx = g.s_dash.max(); nal = g.apply(lambda d: int((d.s_dash >= M.tau).sum()), include_groups=False)
first = g.apply(lambda d: d.loc[d.s_dash >= M.tau, "hours_before"].max() if (d.s_dash >= M.tau).any() else np.nan, include_groups=False)
both = pd.concat([att.assign(group="exploit"), nor.assign(group="normal")], ignore_index=True)
both["h_dash"] = both.wid.map(mx); both["n_dash"] = both.wid.map(nal); both["lead_dash"] = both.wid.map(first)
relh = (both.h_dash - both.hscore).abs() / both.hscore.abs().clip(lower=1e-12)
margin = float(((both.hscore - M.tau).abs() / M.tau).min())
check("V2b", "wallet scores = Colab scores", relh.max() < 1e-3 and relh.max() < margin and both.h_dash.notna().all(),
      f"{len(both):,} wallets (36 exploit + 2,000 normal); largest relative difference {relh.max():.2%} "
      f"(32-bit rounding), while the score closest to the threshold is {margin:.1%} away from it, so no alert can change")
alert_d = both.h_dash >= M.tau
check("V2c", "alert decision identical for every wallet", bool((alert_d == both.alert.astype(bool)).all()),
      f"{int((alert_d != both.alert.astype(bool)).sum())} wallets disagree")
check("V2d", "alerting hours and lead times identical", bool((both.n_dash == both.n_alert_rows).all())
      and bool(((both.lead_dash == both.lead_h) | (both.lead_dash.isna() & both.lead_h.isna())).all()),
      "hours above threshold and first-alert time compared for all wallets")

# ---------------------------------------------------------------- V3 headline numbers
done = json.load(open(os.path.join(D, "TEST_DONE.json")))
res = pd.read_csv(os.path.join(D, "test_results.csv"))
A = both[both.group == "exploit"]; N = both[both.group == "normal"]
det = int((A.h_dash >= M.tau).sum()); fw = int((N.h_dash >= M.tau).sum()); fw_ref = int((N.h_dash >= M.tau_ref).sum())
check("V3a", "exploits detected", f"{det}/36" == res.detection[0], f"dashboard {det}/36 · thesis {res.detection[0]}")
check("V3b", "false-warning rate (main rule)", abs(fw / len(N) - res.false_warning_rate[0]) < 1e-9, f"dashboard {fw}/{len(N)} = {fw / len(N):.2%} · thesis {res.false_warning_rate[0]:.2%}")
check("V3c", "false-warning rate (reference rule)", abs(fw_ref / len(N) - res.false_warning_rate[1]) < 1e-9, f"dashboard {fw_ref}/{len(N)} = {fw_ref / len(N):.2%} · thesis {res.false_warning_rate[1]:.2%}")
sa, sn = A.h_dash.values, N.h_dash.values
auc = float(((sa[:, None] > sn[None, :]).sum() + 0.5 * (sa[:, None] == sn[None, :]).sum()) / (len(sa) * len(sn)))
check("V3d", "AUC", abs(auc - done["auc"]) < 1e-6, f"dashboard {auc:.4f} · thesis {done['auc']:.4f}")
leads = A[A.h_dash >= M.tau].lead_dash
check("V3e", "median lead time", float(leads.median()) == float(res.lead_median_h[0]), f"dashboard {leads.median():.0f} h · thesis {res.lead_median_h[0]:.0f} h")
pers = int(((A.h_dash >= M.tau) & (A.n_dash == A.n_rows)).sum()); ons = det - pers
check("V3f", "persistent / onset alerts", (pers, ons) == (17, 2), f"dashboard {pers} persistent, {ons} onset · thesis 17 and 2")

# ---------------------------------------------------------------- V4 live Etherscan replay (optional)
if "--live" in sys.argv:
    n = int(sys.argv[sys.argv.index("--live") + 1]) if len(sys.argv) > sys.argv.index("--live") + 1 else 12
    key = os.environ.get("ETHERSCAN_KEY", "")
    if not key:
        check("V4", "live replay", False, "set ETHERSCAN_KEY first")
    else:
        cases = pd.read_csv(os.path.join(D, "cases.csv")).set_index("case_id")
        pick = pd.concat([A[A.h_dash >= M.tau], A[A.h_dash < M.tau]]).head(n) if n < 36 else A
        live = []
        for r in pick.itertuples():
            c = cases.loc[r.case_id]; t0 = time.time()
            try:
                cl = E.Client(key); ts = cl.block_time(int(c.block))
                out = E.check_wallet(c.sender, ts, cl, M, anchor_hash=c.tx_hash, anchor_block=int(c.block), allow_heavy=True)
                s = None if out["result"] is None else float(out["result"]["hscore"])
                note = out.get("rejected_reason") or ""
            except Exception as e:
                s, note = None, str(e)[:120]
            ok = s is not None and abs(s - r.hscore) / max(r.hscore, 1e-12) < 1e-3
            live.append(dict(case=r.case_id, stored=r.hscore, live=s, match=ok, seconds=round(time.time() - t0, 1), note=note))
            print(f"   {r.case_id}: stored {r.hscore:.6g} · live {s if s is None else f'{s:.6g}'} · {'match' if ok else 'DIFFERENT'} {note}")
        L = pd.DataFrame(live); L.to_csv(os.path.join(HERE, "validation_live.csv"), index=False)
        check("V4", "live replay = stored score", bool(L.match.all()), f"{int(L.match.sum())} of {len(L)} exploit wallets reproduced from live Etherscan data (details in validation_live.csv)")

pd.DataFrame(rows).to_csv(os.path.join(HERE, "validation_report.csv"), index=False)
n_fail = sum(r["result"] == "FAIL" for r in rows)
print(f"\n{len(rows) - n_fail} of {len(rows)} checks passed." + (" All good." if n_fail == 0 else " See FAIL lines above."))
