"""Start the real-time monitor:  python -m monitor.run   (from the dashboard folder)

Threads: block scanner (always), Telegram bot (if TELEGRAM_BOT_TOKEN), mempool watch (if ALCHEMY_WSS).
Settings: environment variables or a .env file next to app.py (see .env.example).
"""
import logging, os, signal, sys, threading

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)


def load_env(path=os.path.join(HERE, ".env")):
    if os.path.exists(path):
        for line in open(path):
            k, _, v = line.strip().partition("=")
            if k and not k.startswith("#") and v: os.environ.setdefault(k.strip(), v.strip().strip('"'))


def main():
    load_env()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    import engine as E
    from monitor import notify as N
    from monitor.store import Store
    from monitor.scanner import Scanner
    from monitor.bot import Bot
    from monitor.mempool import Mempool
    N.TG_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    st, M = Store(), E.Frozen()
    cl = E.Client(os.environ.get("ETHERSCAN_KEY", ""), min_gap=float(os.environ.get("ETHERSCAN_GAP", "0.22")))
    send = lambda aid: threading.Thread(target=N.deliver, args=(st, aid, M.tau), daemon=True).start()
    stop = threading.Event()
    sc = Scanner(cl, M, st, notify=send, max_wallets=int(os.environ.get("MAX_WALLETS_PER_BLOCK", "15")))
    jobs = [threading.Thread(target=sc.run, args=(stop,), name="scanner"),
            threading.Thread(target=Bot(st, cl, M).run, args=(stop,), name="bot", daemon=True),
            threading.Thread(target=Mempool(st, os.environ.get("ALCHEMY_WSS", ""), notify=send).run, args=(stop,), name="mempool", daemon=True)]
    for j in jobs: j.start()
    signal.signal(signal.SIGINT, lambda *a: stop.set()); signal.signal(signal.SIGTERM, lambda *a: stop.set())
    logging.info("monitor running · db %s · threshold %.4f", st.path, M.tau)
    jobs[0].join()


if __name__ == "__main__":
    main()
