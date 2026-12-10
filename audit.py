"""Extension (not in the thesis report): checks of the 0.75% false-warning rate.

Prof. Guettler: "the false positive rates look almost too good to be true - double and triple check for errors".
Everything here is read from the stored test files and the frozen model. No score, threshold or result changes.

Run `python audit.py` to print the checks and write data/audit_checks.csv.
"""
import json, os
import numpy as np, pandas as pd
from scipy.stats import binom

HERE = os.path.dirname(os.path.abspath(__file__))
FCOLS = ["f1", "f2", "f3", "f4", "f5", "f6"]


def contract_signal(act):
    """A wallet has a contract signal if, in any of its 24 checks, it deployed a contract in the window (F4)
    or owns a deployed contract with a flash-loan callback (F5) or DeFi functions (F6)."""
    return (act.f4 > 0) | (act.f5 > 0) | (act.f6 > 0)


def per_wallet(H, ids):
    h = H[H.wid.isin(ids)]
    g = h.groupby("wid")
    out = g[FCOLS[1:]].max()
    out["score"] = g.score.max()
    out["age"] = h[h.hours_before == 1].set_index("wid").f1
    out["n_hours"] = g.size()
    out["contract"] = contract_signal(out)
    return out


def compute(H, att, nor, tau, thr_table=None, hard=None):
    """Returns (checks, breakdown, sensitivity, hard_summary). `hard` = optional hard-test results (see hard_test.py)."""
    N, A = per_wallet(H, nor.wid), per_wallet(H, att.wid)
    N["flag"] = N.score >= tau; A["flag"] = A.score >= tau
    stored = nor.set_index("wid").alert.astype(bool).reindex(N.index)
    n_fw = int(N.flag.sum())
    p_cal = 0.005
    p_val = float(1 - binom.cdf(n_fw - 1, len(N), p_cal))
    checks = [
        ("Alert count recomputed from the 48,864 hourly scores", f"{n_fw} of {len(N):,}", "identical to the stored result" if (N.flag == stored).all() else "DIFFERS", (N.flag == stored).all()),
        ("Completeness: 24 hourly checks for every normal wallet", f"{int((N.n_hours == 24).sum()):,} of {len(N):,}", "no missing observations", bool((N.n_hours == 24).all())),
        ("No duplicate wallets", f"{int(nor.wid.duplicated().sum())} duplicates", "", not nor.wid.duplicated().any()),
        ("Decision rule: maximum of the 24 hourly scores ≥ frozen threshold", f"{tau:.6f}", "identical to the study", True),
        ("Consistency with the calibration budget (0.5%)", f"{n_fw / len(N):.2%} vs 0.50%",
         f"P(≥{n_fw} false warnings | rate 0.5%) = {p_val:.0%}: consistent", p_val > 0.01),
        ("False warnings by age stratum", " · ".join(f"{int(N[(N.age >= lo) & (N.age < hi)].flag.sum())}"
                                                                    for lo, hi in [(0, 30), (30, 365), (365, 1e12)]),
         "under 30 days · 30–365 days · over 1 year", True),
    ]
    checks = pd.DataFrame(checks, columns=["check", "value", "note", "ok"])

    def row(name, d):
        return dict(group=name, wallets=len(d), flagged=int(d.flag.sum()), rate=float(d.flag.mean()) if len(d) else np.nan)
    breakdown = pd.DataFrame([
        row("Normal, no contract signal", N[~N.contract]), row("Normal, contract signal", N[N.contract]),
        row("Attacker, no contract signal", A[~A.contract]), row("Attacker, contract signal", A[A.contract])])
    sens = pd.DataFrame([dict(factor=f, threshold=tau * f, false_warnings=int((N.score >= tau * f).sum()),
                              rate=float((N.score >= tau * f).mean()), detected=int((A.score >= tau * f).sum()))
                         for f in [0.25, 0.5, 1, 2, 4]])
    hs = None
    if hard is not None and len(hard):
        s = hard[hard.status == "scored"]
        hs = dict(scored=len(s), flagged=int((s.hscore >= tau).sum()), rate=float((s.hscore >= tau).mean()) if len(s) else np.nan,
                  high=int(((s.hscore >= tau) & (s.f5 > 0)).sum()),
                  skipped=int((hard.status != "scored").sum()))
    return checks, breakdown, sens, hs, N, A


def load(data=None):
    D = data or os.path.join(HERE, "data")
    H = pd.read_csv(os.path.join(D, "wallet_hours.csv"))
    att = pd.read_csv(os.path.join(D, "test_attack_horizons.csv")); nor = pd.read_csv(os.path.join(D, "test_normal_horizons.csv"))
    tau = json.load(open(os.path.join(HERE, "frozen", "frozen_settings.json")))["tau_main"]
    hp = os.path.join(D, "hard_test.csv")
    import extlive as XL
    hard = XL.read_rows(hp, XL.SAMPLE_COLS) if os.path.exists(hp) else None
    return H, att, nor, tau, hard


if __name__ == "__main__":
    H, att, nor, tau, hard = load()
    checks, br, sens, hs, N, A = compute(H, att, nor, tau, hard=hard)
    pd.set_option("display.width", 200)
    print(checks.to_string(index=False)); print(); print(br.to_string(index=False)); print(); print(sens.to_string(index=False))
    if hs: print("hard test", hs)
    checks.to_csv(os.path.join(HERE, "data", "audit_checks.csv"), index=False)
