# ONE Colab cell. Run it in the SAME Colab session as your notebook, after the dashboard zip has been unpacked to /content/dash.
# It only READS the stored feature files and re-applies the frozen six-feature model. It does not train, re-score the test
# set, or use the Etherscan key. Result: /content/dash/data/wallet_hours.csv
import os, sys, glob, numpy as np, pandas as pd

try:
    WORK                                                     # the notebook's work folder, if this is the same session
except NameError:
    hits = glob.glob("/content/**/feats", recursive=True)
    assert hits, "Could not find the notebook's feats folder. Set WORK = '<your run folder>' first."
    WORK = os.path.dirname(hits[0])
print("Work folder:", WORK)

DASH = "/content/dash"
sys.path.insert(0, DASH)
import importlib, engine as E; importlib.reload(E)
M = E.Frozen(f"{DASH}/frozen")
WD = int(M.s["window_days"])                                 # 1 day, 24 hourly checks

att = pd.read_csv(f"{DASH}/data/test_attack_horizons.csv")
nor = pd.read_csv(f"{DASH}/data/test_normal_horizons.csv")
stored = pd.concat([att[["wid", "hscore"]], nor[["wid", "hscore"]]]).set_index("wid").hscore

rows, missing = [], []
for wid in stored.index:
    f = f"{WORK}/feats/{wid}.npz"
    if not os.path.exists(f): missing.append(wid); continue
    raw = np.load(f)[f"w{WD}"][:, :6]                        # F1 to F6 only (F7 and F8 are not used by the final model)
    sc = M.errors(M.prep(raw))
    for i in range(len(sc)):                                 # row i = check made (i+1) hours before the reference time
        rows.append([wid, i + 1] + [float(x) for x in raw[i]] + [float(sc[i])])

H = pd.DataFrame(rows, columns=["wid", "hours_before"] + [f"f{j}" for j in range(1, 7)] + ["score"])
H.to_csv(f"{DASH}/data/wallet_hours.csv", index=False)

mx = H.groupby("wid").score.max()
rel = ((mx - stored.reindex(mx.index)).abs() / stored.reindex(mx.index).clip(lower=1e-12))
print(f"rows: {len(H)} | wallets: {H.wid.nunique()} of {len(stored)} | missing feature files: {len(missing)}")
print(f"CHECK: highest score per wallet vs stored test score: max relative difference {rel.max():.2e}",
      "-> OK" if rel.max() < 1e-3 else "-> DIFFERENT: tell Claude")
print("Saved:", f"{DASH}/data/wallet_hours.csv", "| now re-run the dashboard cell")
