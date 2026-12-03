"""Packet parsing, model scoring and storage."""
import sqlite3
import threading
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from scapy.all import IP, TCP, UDP, AsyncSniffer, IPv6, PcapReader

from flows import FlowTable, Packet

ROOT = Path(__file__).resolve().parent.parent
ALERT_THRESHOLD = 0.80
MAX_ROWS = 100_000


def parse(pkt):
    """Scapy packet -> Packet, or None if it is not TCP/UDP over IP."""
    ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
    l4 = pkt.getlayer(TCP) or pkt.getlayer(UDP)
    if ip is None or l4 is None:
        return None
    if ip.version == 4:
        # len is 0 when the network card does segmentation offload
        total, header = ip.len or len(ip), ip.ihl * 4 if ip.ihl else 20
    else:
        total, header = (ip.plen or len(ip) - 40) + 40, 40
    tcp = l4.name == "TCP"
    l4_header = (l4.dataofs or 5) * 4 if tcp else 8
    # 46 = minimum Ethernet payload: training data counts the padding
    length = max(max(total, 46) - header - l4_header, 0)
    return Packet(float(pkt.time), ip.src, l4.sport, ip.dst, l4.dport,
                  6 if tcp else 17, length, int(l4.flags) if tcp else 0)


class Model:
    """The final targeted-SMOTE stacking ensemble:
    Random Forest + Extra Trees + XGBoost -> logistic regression."""

    BASES = ("random_forest", "extra_trees", "xgboost")

    def __init__(self):
        folder = ROOT / "models"
        self.bases = []
        for name in self.BASES:
            print(f"Loading {name} (the forests are several GB, this is slow)...", flush=True)
            base = joblib.load(folder / f"{name}_targeted_smote.pkl")
            base.set_params(n_jobs=2)  # more workers cost memory on a laptop
            self.bases.append(base)
        self.meta = joblib.load(folder / "stacking_meta_learner_targeted_smote.pkl")
        names = joblib.load(folder / "label_encoder.pkl").classes_
        self.names = [str(n).replace("�", "-") for n in names]
        self.columns = list(self.bases[0].feature_names_in_)

    def predict_proba(self, X):
        # Column order must match training: RF, then ET, then XGBoost.
        return self.meta.predict_proba(np.hstack([b.predict_proba(X) for b in self.bases]))

    def score(self, rows):
        """List of feature dicts -> list of (label, confidence, verdict)."""
        proba = self.predict_proba(pd.DataFrame(rows, columns=self.columns))
        out = []
        for p in proba:
            i = int(np.argmax(p))
            label, conf = self.names[i], float(p[i])
            if label == "BENIGN":
                verdict = "good"
            else:
                verdict = "bad" if conf >= ALERT_THRESHOLD else "suspicious"
            out.append((label, conf, verdict))
        return out


class Store:
    COLUMNS = ("time", "src", "sport", "dst", "dport", "proto", "packets",
               "label", "confidence", "verdict", "source")

    def __init__(self, path):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute(f"CREATE TABLE IF NOT EXISTS flows (id INTEGER PRIMARY KEY, {', '.join(self.COLUMNS)})")

    def add(self, rows):
        with self.lock, self.db:
            self.db.executemany(
                f"INSERT INTO flows ({', '.join(self.COLUMNS)}) VALUES ({', '.join('?' * len(self.COLUMNS))})", rows)
            self.db.execute("DELETE FROM flows WHERE id <= (SELECT MAX(id) FROM flows) - ?", (MAX_ROWS,))

    def query(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args)]


def record(model, store, flows, source):
    if not flows:
        return []
    results = model.score([f.features() for f in flows])
    rows = [(f.first.ts, f.first.src, f.first.sport, f.first.dst, f.first.dport,
             f.first.proto, f.packets, label, conf, verdict, source)
            for f, (label, conf, verdict) in zip(flows, results)]
    store.add(rows)
    return [dict(zip(Store.COLUMNS, r)) for r in rows]


class LiveCapture:
    """Passive capture: it observes and reports, it never blocks traffic."""

    def __init__(self, model, store):
        self.model, self.store = model, store
        self.lock = threading.Lock()
        self.table, self.pending = FlowTable(), []
        self.sniffer = self.worker = None
        self.stop_event = threading.Event()
        self.packets = 0
        self.error = None

    @property
    def running(self):
        return bool(self.sniffer and self.sniffer.thread and self.sniffer.thread.is_alive())

    def _packet(self, pkt):
        p = parse(pkt)
        if p:
            with self.lock:
                self.packets += 1
                self.pending += self.table.add(p)

    def _drain(self, final=False):
        with self.lock:
            done = self.pending + (self.table.flush() if final else self.table.expire(time.time()))
            self.pending = []
        record(self.model, self.store, done, "live")

    def _work(self):
        while not self.stop_event.wait(1.0):
            try:
                self._drain()
            except Exception as e:  # keep scoring; surface it in /status
                self.error = repr(e)

    def start(self, interface=None):
        if self.running:
            return
        self.error, self.packets = None, 0
        started = threading.Event()
        self.sniffer = AsyncSniffer(iface=interface, filter="tcp or udp", store=False,
                                    prn=self._packet, started_callback=started.set)
        self.sniffer.start()
        if not started.wait(5):
            err = getattr(self.sniffer, "exception", None)
            self.sniffer = None
            raise RuntimeError(f"capture did not start: {err or 'check Npcap and permissions'}")
        self.stop_event.clear()
        self.worker = threading.Thread(target=self._work, daemon=True)
        self.worker.start()

    def stop(self):
        if not self.sniffer:
            return
        if self.running:
            self.sniffer.stop()
        self.stop_event.set()
        self.worker.join()
        self.sniffer = None
        self._drain(final=True)


def analyze_pcap(model, store, path):
    table, done = FlowTable(), []
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            p = parse(pkt)
            if p:
                done += table.add(p)
    return record(model, store, done + table.flush(), "pcap")
