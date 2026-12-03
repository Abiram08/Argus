import pytest
from scapy.all import IP, TCP, Ether, wrpcap

from detector import Store, analyze_pcap, parse
from flows import ACK, FIN, FlowTable, Packet


def pk(t, fwd=True, length=6, flags=ACK):
    a, b = ("10.0.0.1", 5000), ("10.0.0.2", 80)
    s, d = (a, b) if fwd else (b, a)
    return Packet(t, *s, *d, 6, length, flags)


def test_matches_two_packet_row_from_training_conventions():
    t = FlowTable()
    t.add(pk(0.0))
    t.add(pk(0.000004))
    f = t.flush()[0].features()
    assert f["Packet Length Mean"] == 6 and f["Average Packet Size"] == 9
    assert f["Flow Duration"] == pytest.approx(4) and f["ACK Flag Count"] == 1


def test_direction_idle_and_fin():
    t = FlowTable()
    assert not t.add(pk(0))
    assert not t.add(pk(1, fwd=False, length=100))
    assert not t.add(pk(11, fwd=False, length=300))
    f = t.add(pk(12, flags=FIN))[0].features()
    assert f["Bwd Packet Length Mean"] == 200 and f["Idle Max"] == pytest.approx(10e6)
    assert f["Active Min"] == pytest.approx(1e6) and not t.flows


def test_parse_counts_ethernet_padding():
    assert parse(Ether(bytes(Ether() / IP() / TCP(flags="A")))).length == 6


class FakeModel:
    def score(self, rows):
        return [("BENIGN", 1.0, "good")] * len(rows)


def test_pcap_end_to_end(tmp_path):
    p = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=5000, dport=80, flags="S")
    wrpcap(str(tmp_path / "a.pcap"), [p])
    store = Store(":memory:")
    assert len(analyze_pcap(FakeModel(), store, tmp_path / "a.pcap")) == 1
    assert store.query("SELECT COUNT(*) n FROM flows")[0]["n"] == 1
