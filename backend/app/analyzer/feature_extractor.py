"""
ESP flow grouping, feature extraction and rekey detection.

Everything here uses only cleartext header fields and packet metadata
(SPI, sequence number, packet length, timestamp). No payload is decrypted.

A "flow" is one direction of one Child SA: (source, destination, SPI).
"""

import statistics
from collections import Counter, defaultdict
from pathlib import Path

from scapy.all import rdpcap

from app.analyzer.packet_utils import esp_bytes, ip_addresses

SIGNIFICANT_SHARE = 0.05   # a remainder must hold >=5% of packets to count
REKEY_GRACE_SECONDS = 5.0  # old SA may still carry packets this long


# ============================================================
# Step 1: raw ESP records
# ============================================================

def collect_esp_records(file_path: str):
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"PCAP file not found: {file_path}")

    records = []

    for number, packet in enumerate(rdpcap(str(path)), start=1):
        raw = esp_bytes(packet)

        if raw is None or len(raw) < 8:
            continue

        source, destination = ip_addresses(packet)

        if source is None:
            continue

        records.append({
            "packet_number": number,
            "time": float(packet.time),
            "src": source,
            "dst": destination,
            "spi": int.from_bytes(raw[0:4], "big"),
            "sequence": int.from_bytes(raw[4:8], "big"),
            "esp_length": len(raw),
        })

    return records


# ============================================================
# Step 2: per-flow features
# ============================================================

def _r(value, digits=6):
    return round(value, digits)


def compute_flow_features(records):
    """Feature dictionary for one flow (records are in capture order)."""

    first = records[0]
    lengths = [r["esp_length"] for r in records]
    count = len(lengths)

    times = sorted(r["time"] for r in records)
    iats = [b - a for a, b in zip(times, times[1:])]
    iat_mean = statistics.fmean(iats) if iats else 0.0
    iat_std = statistics.pstdev(iats) if iats else 0.0

    duration = times[-1] - times[0]

    # Length remainders (the basis of CBC vs AEAD inference)
    mod16 = [0] * 16
    for length in lengths:
        mod16[length % 16] += 1

    dominant = max(range(16), key=lambda i: mod16[i])
    significant = [i for i in range(16)
                   if mod16[i] / count >= SIGNIFICANT_SHARE]

    sequences = [r["sequence"] for r in records]
    gaps = sum(1 for a, b in zip(sequences, sequences[1:]) if b > a + 1)
    non_increasing = sum(1 for a, b in zip(sequences, sequences[1:])
                         if b <= a)

    length_counts = Counter(lengths)

    return {
        "flow_id": f"{first['src']}->{first['dst']} spi=0x{first['spi']:08x}",
        "src": first["src"],
        "dst": first["dst"],
        "spi": f"0x{first['spi']:08x}",
        "packet_count": count,
        "byte_count": sum(lengths),
        "first_time": _r(times[0]),
        "last_time": _r(times[-1]),
        "duration_seconds": _r(duration),
        "packets_per_second": _r(count / duration) if duration > 0 else None,
        "esp_length": {
            "min": min(lengths),
            "max": max(lengths),
            "mean": _r(statistics.fmean(lengths), 2),
            "median": statistics.median(lengths),
            "std": _r(statistics.pstdev(lengths), 2),
            "distinct": len(length_counts),
        },
        "top_lengths": [
            {"length": length, "count": c}
            for length, c in length_counts.most_common(10)
        ],
        "mod16_counts": mod16,
        "dominant_mod16": dominant,
        "dominant_share": _r(mod16[dominant] / count, 4),
        "significant_remainders": significant,
        "all_lengths_4_aligned": all(length % 4 == 0 for length in lengths),
        "inter_arrival": {
            "mean": _r(iat_mean),
            "std": _r(iat_std),
            "min": _r(min(iats)) if iats else None,
            "max": _r(max(iats)) if iats else None,
            "cv": _r(iat_std / iat_mean, 4) if iat_mean > 0 else 0.0,
        },
        "sequence": {
            "first": sequences[0],
            "last": sequences[-1],
            "gaps": gaps,
            "non_increasing": non_increasing,
        },
    }


def flow_feature_vector(flow):
    """
    Flat numeric vector for ML training (used by the dataset builder).
    Remainder counts are converted to shares so flow length does not matter.
    """

    count = flow["packet_count"]
    vector = {
        "packet_count": count,
        "len_min": flow["esp_length"]["min"],
        "len_max": flow["esp_length"]["max"],
        "len_mean": flow["esp_length"]["mean"],
        "len_std": flow["esp_length"]["std"],
        "len_distinct": flow["esp_length"]["distinct"],
        "dominant_share": flow["dominant_share"],
        "n_significant_remainders": len(flow["significant_remainders"]),
        "iat_mean": flow["inter_arrival"]["mean"],
        "iat_std": flow["inter_arrival"]["std"],
        "iat_cv": flow["inter_arrival"]["cv"],
        "pps": flow["packets_per_second"] or 0.0,
        "seq_gaps": flow["sequence"]["gaps"],
    }

    for i, c in enumerate(flow["mod16_counts"]):
        vector[f"mod16_share_{i}"] = _r(c / count, 4)

    return vector


# ============================================================
# Step 3: tunnels (both directions) and rekey detection
# ============================================================

def _build_tunnels(flows):
    grouped = defaultdict(list)

    for flow in flows:
        key = tuple(sorted((flow["src"], flow["dst"])))
        grouped[key].append(flow)

    tunnels = []

    for (a, b), items in grouped.items():
        a_to_b = [f for f in items if f["src"] == a]
        b_to_a = [f for f in items if f["src"] == b]

        def side(flows_):
            return {
                "spis": [f["spi"] for f in flows_],
                "packets": sum(f["packet_count"] for f in flows_),
                "bytes": sum(f["byte_count"] for f in flows_),
            }

        total = sum(f["byte_count"] for f in items)

        tunnels.append({
            "endpoints": [a, b],
            "a_to_b": side(a_to_b),
            "b_to_a": side(b_to_a),
            "byte_share_a_to_b": _r(
                sum(f["byte_count"] for f in a_to_b) / total, 4
            ) if total else None,
        })

    return tunnels


def detect_rekeys(flows):
    """
    A new SPI between the same endpoints, in the same direction, is a
    rekey -- unless the old SPI keeps carrying traffic well after the new
    one appears, in which case it is more likely a parallel Child SA.
    """

    by_direction = defaultdict(list)

    for flow in flows:
        by_direction[(flow["src"], flow["dst"])].append(flow)

    events = []

    for (src, dst), items in by_direction.items():
        items.sort(key=lambda f: f["first_time"])

        for old, new in zip(items, items[1:]):
            still_active = (
                old["last_time"] > new["first_time"] + REKEY_GRACE_SECONDS
            )

            events.append({
                "src": src,
                "dst": dst,
                "old_spi": old["spi"],
                "new_spi": new["spi"],
                "new_spi_first_seen": new["first_time"],
                "interval_seconds": _r(
                    new["first_time"] - old["first_time"], 3
                ),
                "old_spi_packets": old["packet_count"],
                "old_spi_bytes": old["byte_count"],
                "kind": ("possible_parallel_sa" if still_active
                         else "likely_rekey"),
            })

    return events


def estimate_sa_lifetime(events):
    """
    Observed time between rekeys. This is evidence of the *effective*
    lifetime during the capture, not the configured value, and the first
    interval may be cut short if the capture began mid-SA.
    """

    per_direction = defaultdict(list)

    for event in events:
        if event["kind"] == "likely_rekey":
            per_direction[(event["src"], event["dst"])].append(
                event["interval_seconds"]
            )

    if not per_direction:
        return None

    intervals = max(per_direction.values(), key=len)

    if len(intervals) >= 2:
        return {
            "estimated_seconds": _r(statistics.median(intervals), 2),
            "confidence": 0.7,
            "rekeys_observed": len(intervals),
            "basis": "median interval between consecutive new SPIs",
        }

    return {
        "estimated_seconds": _r(intervals[0], 2),
        "confidence": 0.4,
        "rekeys_observed": 1,
        "basis": ("single observed rekey; may be shorter than the "
                  "configured lifetime if the capture began mid-SA"),
    }


# ============================================================
# Public entry point
# ============================================================

def extract_esp_features(file_path: str):

    records = collect_esp_records(file_path)

    if not records:
        return {
            "esp_detected": False,
            "flows": [],
            "tunnels": [],
            "rekeys": [],
            "sa_lifetime_estimate": None,
        }

    grouped = defaultdict(list)

    for record in records:
        grouped[(record["src"], record["dst"], record["spi"])].append(record)

    flows = sorted(
        (compute_flow_features(items) for items in grouped.values()),
        key=lambda f: (f["first_time"], f["flow_id"]),
    )

    rekeys = detect_rekeys(flows)

    return {
        "esp_detected": True,
        "flows": flows,
        "tunnels": _build_tunnels(flows),
        "rekeys": rekeys,
        "sa_lifetime_estimate": estimate_sa_lifetime(rekeys),
    }
