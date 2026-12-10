# Extensions after the thesis (not in the report)

From Prof. Guettler's feedback (9 Dec 2026). The frozen model, features, threshold and thesis results are unchanged;
`python validate_dashboard.py` still reproduces 19/36, 0.75%, 3.45%, AUC 0.81 and the 24 h lead.

| Point | What | Files | Where to see it |
|---|---|---|---|
| 1. Check the false-warning rate | Recount and five more checks; split by contract activity; threshold sensitivity; hard test on ordinary contract builders | `audit.py`, `extlive.py sample --kind deployers` | Dashboard → Checks & New Data |
| 2. Real-time checking + alerts | Block scanner, Telegram bot, e-mail, optional mempool watch, built for ~100 users | `monitor/` | Dashboard → Alerts; Telegram |
| 3. After the observation period | 20 Ethereum exploits 9 Sep – 9 Dec 2026 scored with the frozen model; normal users in the same period | `newexp/new_cases.csv`, `extlive.py new-exploits`, `extlive.py sample --kind users` | Dashboard → Checks & New Data |

## Point 1, finding so far (offline, from the stored test data)
- The count is right: 15 of 2,000, recomputed from 48,000 hourly scores; no missing or duplicate wallets.
- 0.75% vs 0.5% on calibration: a 8% chance at the same true rate, so consistent.
- **Why it is low:** only 20 of 2,000 normal wallets had any contract signal, and 14 of them were flagged (70%).
  Of the 1,980 without one, 1 was flagged. Attackers: 19 of 19 with a contract signal flagged, 0 of 17 without.
  The model mostly separates contract builders from other wallets, so the false-warning rate in real use depends
  on how many contract builders are checked. The hard test measures exactly that.
- Detection stays 19/36 from ¼× to 4× the threshold (false warnings 39 → 9): the result does not hang on the exact value.

## Point 2, the monitor
```
python -m monitor.run          # needs ETHERSCAN_KEY; Telegram, e-mail, mempool optional (.env.example)
docker compose up -d           # server hosting: monitor + dashboard sharing one database
```
- One shared scanner for all users; each wallet's history is cached and read incrementally (1 Etherscan call per re-check).
- Per block, up to 15 wallets (free key): watched wallets, then contract deployers, then DeFi users. A paid key or own node raises this.
- Alert = score ≥ 0.0120 (frozen threshold). **High** = the wallet owns a contract with a flash-loan callback
  (14 of 19 caught attackers vs 1 of 15 false warnings; a post-test observation, not a thesis result).
- After an alert the wallet is followed: its next transaction (mined, or pending in the mempool with ALCHEMY_WSS) raises a second alert.
- Users: Telegram bot (`/start /watch /unwatch /level /check /email /status /stop`) or e-mail via the dashboard form.
- Limits: attackers using private relays (Flashbots) never appear in the public mempool; Etherscan rate limits cap wallets per block.

Tests (offline, fake chain): `python tests/test_extlive.py`, `python tests/test_monitor.py` (100 users).
