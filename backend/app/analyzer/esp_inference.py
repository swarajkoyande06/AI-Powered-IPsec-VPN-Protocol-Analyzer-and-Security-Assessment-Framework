"""
Rule-based inference of the ESP cipher family from packet-length remainders
(project design document, section 7.7).

Reasoning
---------
ESP length = 8 (SPI+Seq) + IV + encrypted part + ICV.

* CBC + HMAC: the encrypted part is a multiple of 16 bytes and the IV is 16,
  so  length mod 16 = (8 + ICV) mod 16  -- ONE remainder for the whole flow.
* AEAD (e.g. AES-GCM): only 4-byte alignment is required, so lengths land
  on SEVERAL remainders (0, 4, 8, 12).

Honest limits
-------------
* Constant-size traffic (e.g. ping) shows one remainder under either family,
  so the result is reported as "ambiguous", never guessed.
* Confidences below are transparent heuristics, NOT calibrated
  probabilities. The ML stage (step 3) replaces them with calibrated ones.
"""

from statistics import median

METHOD = "length-remainder rule (uncalibrated heuristic)"

MIN_PACKETS = 3          # below this a flow is "insufficient_data"
CONFIDENT_THRESHOLD = 0.9
MAX_CONFIDENCE = 0.95    # a passive inference is never certain

# Uniform-size assumption: if the traffic were AEAD with sizes spread over
# 4 possible remainders, the chance that m distinct lengths all share one
# remainder is (1/4)**(m-1).
AEAD_REMAINDER_CHOICES = 4

# ICV sizes by (8 + ICV) mod 16 == remainder, for common ESP integrity algs.
# remainder -> [(ICV bytes, algorithm), ...]
CBC_INTEGRITY_BY_REMAINDER = {
    4: [(12, "HMAC-SHA1-96 / HMAC-MD5-96 / AES-XCBC-96")],
    8: [(16, "HMAC-SHA2-256-128"), (32, "HMAC-SHA2-512-256")],
    0: [(24, "HMAC-SHA2-384-192")],
    12: [(20, "HMAC-SHA1-160")],
}

# 8 (SPI+Seq) + 16 (IV) + 16 (one AES block) + ICV
def _min_cbc_length(icv):
    return 8 + 16 + 16 + icv


def _result(flow, status, mode, label, confidence, reasoning, extra=None):
    result = {
        "flow_id": flow["flow_id"],
        "spi": flow["spi"],
        "src": flow["src"],
        "dst": flow["dst"],
        "status": status,            # inferred | ambiguous | insufficient_data | anomalous
        "cipher_mode": mode,         # aead | cbc_hmac | None
        "label": label,
        "confidence": round(confidence, 3),
        "source": "inferred",
        "method": METHOD,
        "reasoning": reasoning,
        "evidence": {
            "packet_count": flow["packet_count"],
            "distinct_lengths": flow["esp_length"]["distinct"],
            "min_length": flow["esp_length"]["min"],
            "mod16_counts": flow["mod16_counts"],
            "significant_remainders": flow["significant_remainders"],
        },
    }
    if extra:
        result.update(extra)
    return result


def _integrity_candidates(flow, remainder):
    """Narrow ICV candidates using the minimum possible packet size."""

    options = CBC_INTEGRITY_BY_REMAINDER.get(remainder, [])
    minimum = flow["esp_length"]["min"]

    possible, excluded = [], []

    for icv, name in options:
        if minimum < _min_cbc_length(icv):
            excluded.append({
                "algorithm": name,
                "reason": (
                    f"smallest packet is {minimum} bytes but this ICV needs "
                    f"at least {_min_cbc_length(icv)}"
                ),
            })
        else:
            possible.append({"icv_bytes": icv, "algorithm": name})

    return possible, excluded


def infer_flow(flow):
    count = flow["packet_count"]
    distinct = flow["esp_length"]["distinct"]
    significant = flow["significant_remainders"]

    if count < MIN_PACKETS:
        return _result(
            flow, "insufficient_data", None, None, 0.0,
            [f"Only {count} packet(s) in this flow; at least "
             f"{MIN_PACKETS} are needed."],
        )

    if not flow["all_lengths_4_aligned"]:
        return _result(
            flow, "anomalous", None, None, 0.0,
            ["Some ESP lengths are not multiples of 4, which valid ESP "
             "framing never produces. The capture may be truncated, "
             "fragmented or not ESP."],
        )

    # ---- several remainders: not CBC ------------------------------------
    if len(significant) >= 2:
        confidence = 0.95 if len(significant) >= 3 else 0.9
        return _result(
            flow, "inferred", "aead", "AEAD (e.g. AES-GCM)",
            min(confidence, MAX_CONFIDENCE),
            [f"Packet lengths fall on {len(significant)} different "
             "remainders mod 16.",
             "CBC pads to 16-byte blocks and would give exactly one "
             "remainder, so this is an AEAD cipher such as AES-GCM."],
        )

    remainder = significant[0] if significant else flow["dominant_mod16"]
    outliers = flow["dominant_share"] < 1.0

    # ---- one remainder: CBC, or AEAD with too little size variety --------
    p_cbc = 1.0 / (1.0 + AEAD_REMAINDER_CHOICES ** -(distinct - 1))

    if outliers:
        return _result(
            flow, "ambiguous", None, None, min(p_cbc, 0.6),
            [f"Almost all lengths share remainder {remainder}, but a few "
             "outliers exist, so a clean CBC pattern cannot be assumed."],
            {"probabilities": {"cbc_hmac": round(min(p_cbc, 0.6), 3),
                               "aead": round(1 - min(p_cbc, 0.6), 3)}},
        )

    if p_cbc < CONFIDENT_THRESHOLD:
        return _result(
            flow, "ambiguous", None, None, p_cbc,
            [f"All {count} packets share remainder {remainder} mod 16, "
             f"but only {distinct} distinct length(s) were seen.",
             "With so little size variety, CBC+HMAC and AEAD look the "
             "same. Capture traffic with varied packet sizes to tell them "
             "apart."],
            {"probabilities": {"cbc_hmac": round(p_cbc, 3),
                               "aead": round(1 - p_cbc, 3)}},
        )

    confidence = min(p_cbc, MAX_CONFIDENCE)
    possible, excluded = _integrity_candidates(flow, remainder)

    reasoning = [
        f"{distinct} distinct packet lengths all share remainder "
        f"{remainder} mod 16, which is the CBC block-padding pattern.",
    ]

    integrity = {
        "remainder": remainder,
        "candidates": possible,
        "excluded": excluded,
        "value": possible[0]["algorithm"] if len(possible) == 1 else None,
    }

    if len(possible) == 1:
        reasoning.append(
            f"Remainder {remainder} implies a {possible[0]['icv_bytes']}-byte "
            f"ICV: {possible[0]['algorithm']}."
        )
    elif len(possible) > 1:
        reasoning.append(
            "The ICV size is ambiguous between: "
            + ", ".join(c["algorithm"] for c in possible) + "."
        )
    else:
        reasoning.append(
            f"Remainder {remainder} does not match a common ICV size."
        )

    return _result(
        flow, "inferred", "cbc_hmac", "CBC + HMAC", confidence, reasoning,
        {"integrity": integrity},
    )


def infer_esp(features):
    """Infer the cipher family for every ESP flow and summarise."""

    flows = [infer_flow(f) for f in features.get("flows", [])]

    inferred = [f for f in flows if f["status"] == "inferred"]
    modes = {f["cipher_mode"] for f in inferred}

    if not flows:
        overall = None
    elif len(modes) == 1:
        mode = modes.pop()
        overall = {
            "cipher_mode": mode,
            "label": inferred[0]["label"],
            # weakest link, as in the design document (section 8.5)
            "confidence": min(f["confidence"] for f in inferred),
            "source": "inferred",
            "consistent_across_flows": True,
            "integrity": next(
                (f.get("integrity") for f in inferred
                 if f.get("integrity")), None),
        }
    elif len(modes) > 1:
        overall = {
            "cipher_mode": "conflicting",
            "label": "Flows disagree",
            "confidence": 0.0,
            "source": "inferred",
            "consistent_across_flows": False,
            "integrity": None,
        }
    else:
        overall = None

    best_ambiguous = None
    if overall is None and flows:
        best_ambiguous = median(f["confidence"] for f in flows)

    return {
        "method": METHOD,
        "flows": flows,
        "summary": {
            "flows_total": len(flows),
            "flows_inferred": len(inferred),
            "flows_ambiguous": sum(f["status"] == "ambiguous" for f in flows),
            "flows_insufficient": sum(
                f["status"] == "insufficient_data" for f in flows),
            "flows_anomalous": sum(f["status"] == "anomalous" for f in flows),
            "overall": overall,
            "reason_if_none": (
                None if overall else
                "No flow had enough size variety to separate CBC+HMAC "
                "from AEAD."
                if flows else "No ESP traffic."
            ),
            "typical_confidence_if_none": best_ambiguous,
        },
    }
