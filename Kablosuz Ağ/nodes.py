import numpy as np
import random

TX_POWER = -20.0
PATH_LOSS_EXP = 2.0

class Node:
    def __init__(self, node_id: str, x: float, y: float):
        self.node_id = node_id
        self.x = x
        self.y = y
        self.is_malicious = False

    def _dist(self, sink) -> float:
        return max(float(np.hypot(self.x - sink.x, self.y - sink.y)), 0.1)

    def compute_rssi(self, sink, noise_std: float = 2.0) -> float:
        d = self._dist(sink)
        return round(
            TX_POWER - 10 * PATH_LOSS_EXP * np.log10(d) + np.random.normal(0.0, noise_std),
            2
        )

    def send_packet(self, sink) -> dict:
        return {
            "sender_id": self.node_id,
            "data": round(random.uniform(18.0, 32.0), 2),
            "rssi": self.compute_rssi(sink),
            "is_fake": False,
            "is_stealth": False,
        }

class MaliciousNode(Node):
    def __init__(self, node_id: str, x: float, y: float,
                 disguise_id: str = None, fake_prefix: str = "GHOST-A"):
        super().__init__(node_id, x, y)
        self.is_malicious = True
        self.disguise_id  = disguise_id or f"DEVICE_{fake_prefix}"
        self.fake_prefix  = fake_prefix
        self._issued_ids: list = []
        self.revealed: bool = False

    def send_stealth_packet(self, sink) -> dict:
        return {
            "sender_id": self.disguise_id,
            "data": round(random.uniform(18.0, 32.0), 2),
            "rssi": self.compute_rssi(sink, noise_std=2.0),
            "is_fake": False,
            "is_stealth": True,
            "real_sender": self.node_id,
        }

    def send_sybil_packet(self, sink) -> dict:
        self.revealed = True
        idx     = len(self._issued_ids) + 1
        fake_id = f"{self.fake_prefix}-{idx:03d}"
        self._issued_ids.append(fake_id)
        return {
            "sender_id": fake_id,
            "data": round(random.uniform(18.0, 32.0), 2),
            "rssi": self.compute_rssi(sink, noise_std=0.2),
            "is_fake": True,
            "real_sender": self.node_id,
        }

    @property
    def issued_fake_ids(self) -> list:
        return list(self._issued_ids)

class SinkNode:
    RSSI_THRESHOLD = 3.0
    MIN_CLUSTER    = 5

    def __init__(self, node_id: str, x: float, y: float):
        self.node_id = node_id
        self.x = x
        self.y = y
        self.neighbor_table: dict = {}
        self.blacklist: set = set()
        self.event_log: list = []

    def receive_packet(self, packet: dict, t: int) -> str:
        sid  = packet["sender_id"]
        rssi = packet["rssi"]
        if sid in self.blacklist:
            status = "DROPPED"
        else:
            self.neighbor_table.setdefault(sid, []).append(rssi)
            status = "ACCEPTED"
        self.event_log.append({
            "t": t, "id": sid, "rssi": rssi,
            "status": status,
            "is_fake":    packet.get("is_fake", False),
            "is_stealth": packet.get("is_stealth", False),
        })
        return status

    def run_sybil_detection(self) -> list:
        candidates = [nid for nid in self.neighbor_table if nid not in self.blacklist]
        if len(candidates) < 2:
            return []

        means      = {nid: float(np.mean(self.neighbor_table[nid])) for nid in candidates}
        sorted_ids = sorted(candidates, key=lambda x: means[x])

        newly = []
        i = 0
        while i < len(sorted_ids):
            group = [sorted_ids[i]]
            j = i + 1
            while j < len(sorted_ids):
                if means[sorted_ids[j]] - means[group[0]] <= self.RSSI_THRESHOLD:
                    group.append(sorted_ids[j])
                    j += 1
                else:
                    break
            if len(group) >= self.MIN_CLUSTER:
                for nid in group:
                    self.blacklist.add(nid)
                    self.neighbor_table.pop(nid, None)
                    newly.append(nid)
            i = j if len(group) >= self.MIN_CLUSTER else i + 1

        return newly
