from pathlib import Path

from fastapi.testclient import TestClient
from scapy.all import IP, UDP, Raw, wrpcap

from app.main import app
from app.analyzer.feature_extractor import (
    extract_esp_features, flow_feature_vector,
)
from app.analyzer.esp_inference import infer_esp
from app.analyzer.ike_analyzer import analyze_ike
from app.analyzer.esp_analyzer import analyze_esp
from app.security.scorer import assess_ike_security

SAMPLE = Path(__file__).resolve().parents[2] / "test_pcaps" / \
    "ikev2_s2s_ipsec_vpn_aes_gcm.pcapng"

A, B = "10.0.0.1", "10.0.0.2"


def esp(spi, seq, length, t, src=A, dst=B):
    """ESP packet whose ESP part (SPI onward) is exactly `length` bytes."""
    payload = (spi.to_bytes(4, "big") + seq.to_bytes(4, "big")
               + b"\xab" * (length - 8))
    pkt = IP(src=src, dst=dst, proto=50) / Raw(payload)
    pkt.time = t
    return pkt


def pcap(tmp_path, packets):
    path = tmp_path / "t.pcap"
    wrpcap(str(path), packets)
    return str(path)


def flow_packets(spi, lengths, start=0.0, step=0.1, **kw):
    return [esp(spi, i + 1, length, start + i * step, **kw)
            for i, length in enumerate(lengths)]


# ------------------------------------------------------------
# Features
# ------------------------------------------------------------
def test_features_on_sample():
    f = extract_esp_features(str(SAMPLE))
    assert len(f["flows"]) == 2
    flow = f["flows"][0]
    assert flow["esp_length"]["min"] == 120
    assert flow["mod16_counts"][8] == 4
    assert flow["sequence"]["non_increasing"] == 0
    assert len(f["tunnels"]) == 1
    assert f["rekeys"] == [] and f["sa_lifetime_estimate"] is None


def test_feature_vector_is_flat_and_numeric():
    flow = extract_esp_features(str(SAMPLE))["flows"][0]
    vector = flow_feature_vector(flow)
    assert all(isinstance(v, (int, float)) for v in vector.values())
    assert "mod16_share_8" in vector and vector["mod16_share_8"] == 1.0


# ------------------------------------------------------------
# Cipher inference
# ------------------------------------------------------------
def test_cbc_sha256_pattern(tmp_path):
    # ESP length = 40 + 16*N  -> remainder 8, ICV 16 (HMAC-SHA2-256-128)
    lengths = [56, 72, 88, 104, 120, 136] * 5
    path = pcap(tmp_path, flow_packets(0x1000, lengths))
    result = infer_esp(extract_esp_features(path))["flows"][0]

    assert result["status"] == "inferred"
    assert result["cipher_mode"] == "cbc_hmac"
    assert result["confidence"] <= 0.95
    # smallest packet (56) is too small for a 32-byte ICV -> SHA-256 only
    assert result["integrity"]["value"] == "HMAC-SHA2-256-128"
    assert result["integrity"]["excluded"]


def test_cbc_sha512_cannot_be_excluded_without_small_packets(tmp_path):
    lengths = [88, 104, 120, 136, 152] * 5  # min 88 >= 72
    path = pcap(tmp_path, flow_packets(0x1000, lengths))
    result = infer_esp(extract_esp_features(path))["flows"][0]

    assert result["cipher_mode"] == "cbc_hmac"
    assert result["integrity"]["value"] is None
    assert len(result["integrity"]["candidates"]) == 2


def test_aead_pattern(tmp_path):
    lengths = [52, 56, 60, 64, 68, 72, 76, 80, 84, 88, 92, 96] * 4
    path = pcap(tmp_path, flow_packets(0x1000, lengths))
    result = infer_esp(extract_esp_features(path))["flows"][0]

    assert result["cipher_mode"] == "aead"
    assert result["confidence"] >= 0.9


def test_constant_size_traffic_is_ambiguous_not_guessed(tmp_path):
    path = pcap(tmp_path, flow_packets(0x1000, [120] * 20))
    inference = infer_esp(extract_esp_features(path))
    flow = inference["flows"][0]

    assert flow["status"] == "ambiguous"
    assert flow["cipher_mode"] is None
    assert flow["probabilities"] == {"cbc_hmac": 0.5, "aead": 0.5}
    assert inference["summary"]["overall"] is None


def test_too_few_packets(tmp_path):
    path = pcap(tmp_path, flow_packets(0x1000, [120, 136]))
    flow = infer_esp(extract_esp_features(path))["flows"][0]
    assert flow["status"] == "insufficient_data"


def test_misaligned_length_is_flagged(tmp_path):
    path = pcap(tmp_path, flow_packets(0x1000, [53, 57, 61, 65]))
    flow = infer_esp(extract_esp_features(path))["flows"][0]
    assert flow["status"] == "anomalous"


# ------------------------------------------------------------
# Rekeys
# ------------------------------------------------------------
def test_rekey_detection_and_lifetime(tmp_path):
    packets = []
    for spi, start in ((0x1000, 0), (0x2000, 20), (0x3000, 40)):
        packets += flow_packets(spi, [120] * 10, start=start, step=1.0)
    features = extract_esp_features(pcap(tmp_path, packets))

    kinds = [e["kind"] for e in features["rekeys"]]
    assert kinds == ["likely_rekey", "likely_rekey"]
    estimate = features["sa_lifetime_estimate"]
    assert estimate["estimated_seconds"] == 20.0
    assert estimate["confidence"] == 0.7


def test_parallel_sa_is_not_counted_as_rekey(tmp_path):
    packets = (flow_packets(0x1000, [120] * 40, start=0, step=1.0)
               + flow_packets(0x4000, [120] * 10, start=5, step=1.0))
    features = extract_esp_features(pcap(tmp_path, packets))

    assert [e["kind"] for e in features["rekeys"]] == ["possible_parallel_sa"]
    assert features["sa_lifetime_estimate"] is None


# ------------------------------------------------------------
# NAT-T
# ------------------------------------------------------------
def test_nat_t_esp_flow(tmp_path):
    packets = []
    for i, length in enumerate([56, 72, 88, 104] * 3):
        payload = (0x5000).to_bytes(4, "big") + (i + 1).to_bytes(4, "big") \
            + b"x" * (length - 8)
        pkt = IP(src=A, dst=B) / UDP(sport=4500, dport=4500) / Raw(payload)
        pkt.time = i * 0.1
        packets.append(pkt)
    features = extract_esp_features(pcap(tmp_path, packets))

    assert features["flows"][0]["esp_length"]["min"] == 56


# ------------------------------------------------------------
# Scorer + API integration
# ------------------------------------------------------------
def test_scorer_reports_inferred_cipher_without_penalty(tmp_path):
    lengths = [52, 56, 60, 64, 68, 72, 76, 80, 84, 88, 92, 96] * 4
    path = pcap(tmp_path, flow_packets(0x1000, lengths))
    features = extract_esp_features(path)
    inference = infer_esp(features)

    result = assess_ike_security(
        analyze_ike(str(SAMPLE)), analyze_esp(path),
        esp_inference=inference, esp_features=features,
    )
    finding = next(f for f in result["findings"]
                   if f["category"] == "ESP Cipher")

    assert finding["source"] == "inferred"
    assert finding["severity"] == "INFO"
    assert result["security_score"] == 100.0


def test_api_returns_features_and_inference():
    client = TestClient(app)
    with SAMPLE.open("rb") as f:
        upload = client.post("/api/analysis/upload",
                             files={"file": (SAMPLE.name, f)})
    r = client.post(f"/api/analysis/analyze/{upload.json()['analysis_id']}")
    assert r.status_code == 200

    analysis = r.json()["analysis"]
    assert len(analysis["esp_features"]["flows"]) == 2
    assert analysis["esp_inference"]["summary"]["flows_ambiguous"] == 2

    findings = analysis["security_assessment"]["findings"]
    cipher = next(f for f in findings if f["category"] == "ESP Cipher")
    assert "could not be inferred" in cipher["title"]
