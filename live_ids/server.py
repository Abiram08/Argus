"""Local-only app. Run:  python server.py   (opens http://127.0.0.1:8000 in the browser)"""
import json
import math
import os
import sys
import tempfile
import threading
import time
import webbrowser
from contextlib import asynccontextmanager
from pathlib import Path

import pandas as pd
import uvicorn
from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from scapy.all import conf

from detector import ALERT_THRESHOLD, LiveCapture, Model, Store, analyze_pcap

HERE = Path(__file__).resolve().parent
MAX_UPLOAD = 50 * 1024 * 1024


class LazyModel:
    """Loads the ensemble in the background so the pages open straight away."""

    def __init__(self):
        self.model, self.state, self.error = None, "loading", None
        self.lock = threading.Lock()  # one prediction at a time

    def load(self):
        try:
            self.model, self.state = Model(), "ready"
        except BaseException as e:  # includes MemoryError
            self.state, self.error = "failed", repr(e)
        print("Model:", self.state, self.error or "", flush=True)

    def require(self):
        if self.state != "ready":
            raise HTTPException(503, f"model is {self.state}" + (f": {self.error}" if self.error else ""))
        return self.model

    def score(self, rows):
        with self.lock:
            return self.model.score(rows)

    def probabilities(self, row):
        model = self.require()
        with self.lock:
            p = model.predict_proba(pd.DataFrame([row], columns=model.columns))[0]
        return {n: float(v) for n, v in zip(model.names, p)}


model = LazyModel()
store = Store(HERE / "ids.db")
capture = LiveCapture(model, store)


@asynccontextmanager
async def lifespan(_):
    if model.state == "loading":
        threading.Thread(target=model.load, daemon=True).start()
    yield
    capture.stop()


app = FastAPI(title="Argus", lifespan=lifespan)
# Blocks DNS-rebinding: only requests addressed to this machine are served.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")


def local_client(x_ids: str = Header(..., description="Any value, e.g. 1")):
    """A custom header stops other web pages from silently driving the API."""


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(HERE / "static" / "index.html")


@app.get("/dashboard", include_in_schema=False)
@app.get("/analyzer", include_in_schema=False)
def dashboard():
    return FileResponse(HERE / "static" / "app.html")


@app.get("/health")
def health():
    return {"model": model.state, "mode": "RF + ET + XGB -> Logistic Regression", "error": model.error}


@app.get("/presets")
def presets():
    return json.loads((HERE / "presets.json").read_text())


@app.post("/predict", dependencies=[Depends(local_client)])
def predict(features: dict[str, float]):
    columns = model.require().columns
    missing = [c for c in columns if c not in features]
    if missing:
        raise HTTPException(422, f"missing features: {', '.join(missing)}")
    if not all(math.isfinite(features[c]) for c in columns):
        raise HTTPException(422, "features must be finite numbers")
    probs = model.probabilities({c: features[c] for c in columns})
    label = max(probs, key=probs.get)
    confidence = probs[label]
    verdict = "good" if label == "BENIGN" else "bad" if confidence >= ALERT_THRESHOLD else "suspicious"
    store.add([(time.time(), "", 0, "", 0, 0, 0, label, confidence, verdict, "manual")])
    return {"prediction": label, "confidence": confidence, "verdict": verdict, "probabilities": probs}


@app.post("/demo/replay", dependencies=[Depends(local_client)])
def replay():
    """Score recorded CICIDS2017 test flows. No traffic is sent and nothing malicious runs."""
    ensemble = model.require()
    samples = json.loads((HERE / "samples.json").read_text())
    scored = model.score([s["features"] for s in samples])
    results = [{"actual": s["actual"], "label": label, "confidence": conf, "verdict": verdict}
               for s, (label, conf, verdict) in zip(samples, scored)]
    now = time.time()
    store.add([(now, "", 0, "", 0, 0, 0, r["label"], r["confidence"], r["verdict"], "replay")
               for r in results])
    return {"total": len(results), "correct": sum(r["actual"] == r["label"] for r in results),
            "results": results}


@app.get("/status")
def status():
    return {"capturing": capture.running, "packets_seen": capture.packets,
            "open_flows": len(capture.table.flows), "error": capture.error}


@app.get("/packets")
def packets():
    """The newest captured packets, newest first."""
    keys = ("time", "src", "sport", "dst", "dport", "proto", "bytes")
    return [dict(zip(keys, p)) for p in reversed(list(capture.recent))]


@app.get("/stats")
def stats():
    """Counts of live flows, for the dashboard tiles."""
    rows = store.query("SELECT verdict, label, COUNT(*) AS n FROM flows WHERE source = 'live' "
                       "GROUP BY verdict, label")
    verdicts = {"good": 0, "suspicious": 0, "bad": 0}
    labels = {}
    for r in rows:
        verdicts[r["verdict"]] = verdicts.get(r["verdict"], 0) + r["n"]
        labels[r["label"]] = labels.get(r["label"], 0) + r["n"]
    return {"flows": sum(verdicts.values()), "verdicts": verdicts,
            "labels": dict(sorted(labels.items(), key=lambda kv: -kv[1]))}


@app.post("/flows/clear", dependencies=[Depends(local_client)])
def clear():
    store.clear()
    return {"cleared": True}


@app.get("/interfaces")
def interfaces():
    return [{"name": i.name, "description": i.description, "ip": i.ip,
             "default": i.name == conf.iface.name} for i in conf.ifaces.values()]


@app.post("/capture/start", dependencies=[Depends(local_client)])
def start(interface: str | None = None):
    if model.state == "failed":
        model.require()  # raises with the reason
    # while the model loads, capture runs and flows are scored once it is ready
    if interface and interface not in {i.name for i in conf.ifaces.values()}:
        raise HTTPException(404, "unknown interface, see /interfaces")
    try:
        capture.start(interface)
    except Exception as e:
        raise HTTPException(500, str(e))
    return status()


@app.post("/capture/stop", dependencies=[Depends(local_client)])
def stop():
    capture.stop()
    return status()


@app.get("/flows")
def flows(verdict: str | None = None, limit: int = 100):
    where, args = ("WHERE verdict = ?", [verdict]) if verdict else ("", [])
    return store.query(f"SELECT * FROM flows {where} ORDER BY id DESC LIMIT ?",
                       args + [max(1, min(limit, 1000))])


@app.get("/summary")
def summary():
    return store.query("SELECT source, verdict, label, COUNT(*) AS flows FROM flows "
                       "GROUP BY source, verdict, label ORDER BY flows DESC")


@app.post("/analyze-pcap", dependencies=[Depends(local_client)])
def pcap(file: UploadFile = File(...)):
    model.require()
    data = file.file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "file larger than 50 MB")
    fd, path = tempfile.mkstemp(suffix=".pcap")
    try:
        os.write(fd, data)
        os.close(fd)
        try:
            results = analyze_pcap(model, store, path)
        except Exception as e:
            raise HTTPException(400, f"could not read capture: {e}")
    finally:
        os.unlink(path)
    return {"flows": len(results), "not_good": [r for r in results if r["verdict"] != "good"][:500]}


if __name__ == "__main__":
    if "--no-browser" not in sys.argv:
        threading.Timer(3, webbrowser.open, ["http://127.0.0.1:8000"]).start()
    uvicorn.run(app, host="127.0.0.1", port=8000)
