import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from scapy.all import IP, UDP, Raw, ESP, wrpcap
from scapy.contrib.ikev2 import (
    IKEv2, IKEv2_SA, IKEv2_Proposal, IKEv2_Transform, IKEv2_KE,
)

from app.main import app
from app.analyzer.ike_analyzer import analyze_ike
from app.analyzer.esp_analyzer import analyze_esp
from app.analyzer.pcap_reader import analyze_pcap
from app.security.scorer import assess_ike_security
from app.security.rules import map_transform

SAMPLE = Path(__file__).resolve().parents[2] / "test_pcaps" / \
    "ikev2_s2s_ipsec_vpn_aes_gcm.pcapng"

client = TestClient(app)


def _sa_init(transforms, response=False, nat_t=False):
    """Build an IKEv2 IKE_SA_INIT packet with the given (type, id, keylen)."""
    trans = None
    for t_type, t_id, key_len in reversed(transforms):
        kwargs = {"transform_type": t_type, "transform_id": t_id}
        if key_len:
            kwargs["key_length"] = key_len
        # next_payload 3 = another transform follows, 0 = last one
        t = IKEv2_Transform(next_payload=3 if trans else 0, **kwargs)
        trans = t if trans is None else t / trans
    proposal = IKEv2_Proposal(proposal=1, proto=1, trans=trans)
    ike = IKEv2(
        init_SPI=b"A" * 8, resp_SPI=b"B" * 8 if response else b"\0" * 8,
        exch_type=34, flags=0x20 if response else 0x08, id=0,
    ) / IKEv2_SA(prop=proposal)
    port = 4500 if nat_t else 500
    payload = (b"\x00" * 4 if nat_t else b"") + bytes(ike)
    return IP(src="10.0.0.1", dst="10.0.0.2") / UDP(
        sport=port, dport=port) / Raw(payload)


def _pcap(tmp_path, packets, name="t.pcap"):
    path = tmp_path / name
    wrpcap(str(path), packets)
    return str(path)


# ------------------------------------------------------------
# Rules
# ------------------------------------------------------------
def test_sha2_integrity_ids_match_iana():
    assert map_transform(
        {"transform_type": 3, "transform_id": 12})["name"] == \
        "HMAC-SHA2-256-128"
    assert map_transform(
        {"transform_type": 3, "transform_id": 5})["name"] == "AES-XCBC-96"


# ------------------------------------------------------------
# Sample capture
# ------------------------------------------------------------
def test_sample_capture_aes_gcm():
    ike = analyze_ike(str(SAMPLE))
    esp = analyze_esp(str(SAMPLE))
    result = assess_ike_security(ike, esp)

    assert result["encryption"]["name"] == "AES-GCM-16"
    assert result["integrity"] is None          # AEAD, no separate transform
    assert result["security_score"] == 100.0
    titles = [f["title"] for f in result["findings"]]
    assert "Integrity algorithm could not be determined" not in titles


# ------------------------------------------------------------
# Weak crypto must lower the score (was always 100 before)
# ------------------------------------------------------------
def test_weak_crypto_is_penalised(tmp_path):
    transforms = [(1, 3, None), (2, 2, None), (3, 2, None), (4, 2, None)]
    path = _pcap(tmp_path, [_sa_init(transforms),
                            _sa_init(transforms, response=True)])
    ike = analyze_ike(path)
    assert ike["negotiated_proposal"] is not None

    result = assess_ike_security(ike, None)
    severities = {f["title"]: f["severity"] for f in result["findings"]}

    assert any("3DES" in t and s == "HIGH" for t, s in severities.items())
    assert any("MODP-1024" in t and s == "HIGH"
               for t, s in severities.items())
    assert result["security_score"] < 75
    assert result["threat_matrix"]


# ------------------------------------------------------------
# IKEv1 aggressive mode and NAT-T
# ------------------------------------------------------------
def test_ikev1_aggressive_mode_detected(tmp_path):
    header = (b"A" * 8 + b"B" * 8 + b"\x01" + b"\x10" + b"\x04" + b"\x00"
              + b"\x00" * 4 + (28).to_bytes(4, "big"))
    pkt = IP(src="10.0.0.1", dst="10.0.0.2") / UDP(
        sport=500, dport=500) / Raw(header)
    ike = analyze_ike(_pcap(tmp_path, [pkt]))

    assert ike["ike_versions"] == ["IKEv1"]
    assert ike["ikev1"]["aggressive_mode_detected"] is True

    result = assess_ike_security(ike, None)
    assert any(f["severity"] == "CRITICAL" for f in result["findings"])


def test_nat_t_ike_and_esp_in_udp(tmp_path):
    ike_pkt = _sa_init([(1, 20, 256), (2, 5, None), (4, 19, None)],
                       nat_t=True)
    esp_pkt = IP(src="10.0.0.1", dst="10.0.0.2") / UDP(
        sport=4500, dport=4500) / Raw(
        (0x11223344).to_bytes(4, "big") + (1).to_bytes(4, "big") + b"x" * 40)
    path = _pcap(tmp_path, [ike_pkt, esp_pkt])

    assert analyze_ike(path)["nat_t_detected"] is True
    counts = analyze_pcap(path)["packet_counts"]
    assert counts["ike"] == 1 and counts["esp"] == 1
    assert analyze_esp(path)["unique_spis"] == ["0x11223344"]


# ------------------------------------------------------------
# API
# ------------------------------------------------------------
def test_health():
    assert client.get("/api/health").json()["status"] == "healthy"


def test_upload_and_analyze_sample():
    with SAMPLE.open("rb") as f:
        r = client.post("/api/analysis/upload",
                        files={"file": (SAMPLE.name, f)})
    assert r.status_code == 200
    r = client.post(f"/api/analysis/analyze/{r.json()['analysis_id']}")
    assert r.status_code == 200
    assessment = r.json()["analysis"]["security_assessment"]
    assert assessment["score_label"] == "Strong"
    assert "finding_summary" in assessment


def test_rejects_non_pcap_content():
    r = client.post("/api/analysis/upload",
                    files={"file": ("fake.pcap", b"not a capture at all")})
    assert r.status_code == 400


def test_rejects_wrong_extension():
    r = client.post("/api/analysis/upload",
                    files={"file": ("x.txt", b"hello")})
    assert r.status_code == 400


def test_analyze_rejects_glob_injection_and_unknown_id():
    assert client.post("/api/analysis/analyze/*").status_code == 400
    assert client.post(
        f"/api/analysis/analyze/{uuid.uuid4()}").status_code == 404
