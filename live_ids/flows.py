"""Turn packets into the 30 flow features the model was trained on.

Mimics the CICFlowMeter conventions visible in the CICIDS2017 data: microseconds,
payload lengths (including Ethernet padding), first packet counted twice in the
overall length statistics, flag columns taken from the first packet only, and a
TCP flow ending at the first FIN or RST.

Flag columns: in CICIDS2017 the column named "PSH Flag Count" holds the SYN bit of
the first packet (PortScan probes, which are bare SYNs, have it set 96% of the
time), and FIN / "PSH" / ACK are almost always exclusive. We reproduce that.
"""
from dataclasses import dataclass, field
from math import sqrt

FLOW_TIMEOUT = 120.0     # seconds, maximum flow duration
IDLE_EXPIRY = 30.0       # seconds without packets before a flow is scored
ACTIVE_THRESHOLD = 5e6   # microseconds
MAX_FLOWS = 20000
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


class Stats:
    """Running count/sum/min/max/variance, so packets are never stored."""

    def __init__(self):
        self.n, self.total, self._mean, self._m2 = 0, 0.0, 0.0, 0.0
        self._min = self._max = None

    def add(self, x):
        self.n += 1
        self.total += x
        d = x - self._mean
        self._mean += d / self.n
        self._m2 += d * (x - self._mean)
        self._min = x if self._min is None else min(self._min, x)
        self._max = x if self._max is None else max(self._max, x)

    mean = property(lambda s: s._mean)
    min = property(lambda s: s._min or 0)
    max = property(lambda s: s._max or 0)
    var = property(lambda s: s._m2 / (s.n - 1) if s.n > 1 else 0.0)
    std = property(lambda s: sqrt(s.var))


@dataclass
class Packet:
    ts: float          # seconds
    src: str
    sport: int
    dst: str
    dport: int
    proto: int         # 6 TCP, 17 UDP
    length: int        # payload bytes
    flags: int = 0


@dataclass
class Flow:
    first: Packet
    last: float = 0.0
    packets: int = 0
    fwd_bytes: int = 0
    all_len: Stats = field(default_factory=Stats)
    bwd_len: Stats = field(default_factory=Stats)
    flow_iat: Stats = field(default_factory=Stats)
    fwd_iat: Stats = field(default_factory=Stats)
    bwd_iat: Stats = field(default_factory=Stats)
    active: Stats = field(default_factory=Stats)
    idle: Stats = field(default_factory=Stats)

    def __post_init__(self):
        t = self.first.ts
        self.last = self.active_start = self.active_end = t
        self.last_fwd = self.last_bwd = None
        self.all_len.add(self.first.length)   # CICFlowMeter's double count

    def add(self, p):
        forward = (p.src, p.sport) == (self.first.src, self.first.sport)
        if self.packets:
            self.flow_iat.add((p.ts - self.last) * 1e6)
            if (p.ts - self.active_end) * 1e6 > ACTIVE_THRESHOLD:
                if self.active_end > self.active_start:
                    self.active.add((self.active_end - self.active_start) * 1e6)
                self.idle.add((p.ts - self.active_end) * 1e6)
                self.active_start = p.ts
            self.active_end = p.ts
        self.packets += 1
        self.last = p.ts
        self.all_len.add(p.length)
        if forward:
            self.fwd_bytes += p.length
            if self.last_fwd is not None:
                self.fwd_iat.add((p.ts - self.last_fwd) * 1e6)
            self.last_fwd = p.ts
        else:
            self.bwd_len.add(p.length)
            if self.last_bwd is not None:
                self.bwd_iat.add((p.ts - self.last_bwd) * 1e6)
            self.last_bwd = p.ts

    def features(self):
        f = self.first.flags
        return {
            "Fwd IAT Std": self.fwd_iat.std,
            "Bwd IAT Min": self.bwd_iat.min,
            "Flow IAT Min": self.flow_iat.min,
            "Bwd Packet Length Std": self.bwd_len.std,
            "Bwd Packet Length Mean": self.bwd_len.mean,
            "Avg Bwd Segment Size": self.bwd_len.mean,
            "Idle Min": self.idle.min,
            "Bwd Packet Length Max": self.bwd_len.max,
            "Idle Mean": self.idle.mean,
            "Packet Length Std": self.all_len.std,
            "Idle Max": self.idle.max,
            "Flow IAT Max": self.flow_iat.max,
            "Max Packet Length": self.all_len.max,
            "Fwd IAT Max": self.fwd_iat.max,
            "Packet Length Variance": self.all_len.var,
            "Average Packet Size": self.all_len.total / self.packets,
            "Packet Length Mean": self.all_len.mean,
            "Active Min": self.active.min,
            "FIN Flag Count": int(bool(f & FIN)),
            "Active Std": self.active.std,
            "Flow IAT Std": self.flow_iat.std,
            "PSH Flag Count": int(bool(f & SYN)),  # see module docstring
            "Active Mean": self.active.mean,
            "Fwd IAT Total": self.fwd_iat.total,
            "ACK Flag Count": int(bool(f & ACK) and not f & FIN),
            "Flow Duration": (self.last - self.first.ts) * 1e6,
            "Bwd IAT Std": self.bwd_iat.std,
            "Subflow Fwd Bytes": self.fwd_bytes,
            "Flow IAT Mean": self.flow_iat.mean,
            "Min Packet Length": self.all_len.min,
        }


class FlowTable:
    """Not thread safe; the caller holds a lock."""

    def __init__(self):
        self.flows = {}

    def add(self, p):
        """Add a packet and return any flows it completed."""
        done = []
        a, b = (p.src, p.sport), (p.dst, p.dport)
        key = (min(a, b), max(a, b), p.proto)
        flow = self.flows.get(key)
        if flow and (p.ts - flow.first.ts > FLOW_TIMEOUT or p.ts - flow.last > IDLE_EXPIRY):
            done.append(self.flows.pop(key))
            flow = None
        if flow is None:
            if len(self.flows) >= MAX_FLOWS:
                done.append(self.flows.pop(next(iter(self.flows))))
            flow = self.flows[key] = Flow(p)
        flow.add(p)
        if p.proto == 6 and p.flags & (FIN | RST):
            done.append(self.flows.pop(key))
        return done

    def expire(self, now):
        old = [k for k, f in self.flows.items()
               if now - f.last > IDLE_EXPIRY or now - f.first.ts > FLOW_TIMEOUT]
        return [self.flows.pop(k) for k in old]

    def flush(self):
        done, self.flows = list(self.flows.values()), {}
        return done
