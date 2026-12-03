import json

import pytest
from fastapi.testclient import TestClient

import server
from detector import Store

PRESET = json.loads((server.HERE / "presets.json").read_text())["DDoS"]


class Fake:
    columns = list(PRESET)
    names = ["BENIGN", "DDoS"]

    def predict_proba(self, X):
        assert list(X.columns) == self.columns
        return [[0.1, 0.9]]


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(server, "store", Store(":memory:"))
    monkeypatch.setattr(server.model, "model", Fake())
    monkeypatch.setattr(server.model, "state", "ready")
    return TestClient(server.app)  # no "with": the real model is never loaded


def test_pages(client):
    for path in ("/", "/analyzer", "/static/app.js", "/static/style.css", "/presets", "/health"):
        assert client.get(path).status_code == 200, path


def test_predict_records_activity(client):
    r = client.post("/predict", json=PRESET, headers={"X-IDS": "1"})
    assert r.json()["verdict"] == "bad"
    assert client.get("/flows").json()[0]["source"] == "manual"


def test_predict_rejects_bad_requests(client):
    assert client.post("/predict", json=PRESET).status_code == 422
    assert client.post("/predict", json={}, headers={"X-IDS": "1"}).status_code == 422


def test_model_not_ready(client, monkeypatch):
    monkeypatch.setattr(server.model, "state", "loading")
    assert client.post("/predict", json=PRESET, headers={"X-IDS": "1"}).status_code == 503


def test_replay_is_marked_as_replay(client, monkeypatch):
    monkeypatch.setattr(server.model, "score", lambda rows: [("DDoS", 0.9, "bad")] * len(rows))
    r = client.post("/demo/replay", headers={"X-IDS": "1"}).json()
    assert r["total"] == len(r["results"]) and r["correct"] == sum(x["actual"] == "DDoS" for x in r["results"])
    assert client.get("/flows").json()[0]["source"] == "replay"
