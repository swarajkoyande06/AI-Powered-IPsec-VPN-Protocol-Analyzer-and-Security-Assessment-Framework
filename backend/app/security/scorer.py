"""
Evidence-based security assessment for IKE / ESP analysis results.

Scoring follows the project design document (section 9):

    Score = 100 - sum(severity_weight x confidence_of_finding)   (min 0)

    Critical 30 | High 20 | Medium 10 | Low 5
    INFO / UNKNOWN findings carry no penalty: a parameter that cannot be
    determined from the capture is reported, but not treated as a failure.

Bands: 90-100 Strong | 75-89 Acceptable | 50-74 Weak | below 50 Critical
"""

from app.security.rules import map_transform

SEVERITY_WEIGHTS = {
    "CRITICAL": 30,
    "HIGH": 20,
    "MEDIUM": 10,
    "LOW": 5,
}

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]

# Default severity for a "legacy" transform, per category
LEGACY_SEVERITY = {
    "encryption": "LOW",
    "integrity": "LOW",
    "prf": "LOW",
    "dh": "MEDIUM",
}

CATEGORY_LABELS = {
    "encryption": "Encryption",
    "integrity": "Integrity",
    "prf": "PRF",
    "dh": "Key Exchange",
}


# ============================================================
# Helpers
# ============================================================

def _finding(severity, category, title, evidence, explanation,
             recommendation, confidence=1.0, source="parsed"):
    return {
        "severity": severity,
        "category": category,
        "title": title,
        "evidence": evidence,
        "explanation": explanation,
        "recommendation": recommendation,
        "confidence": confidence,
        "source": source,
    }


def _is_unknown(transform):
    if not transform:
        return True
    return (
        str(transform.get("status", "")).lower() == "unknown"
        or str(transform.get("name", "")).lower().startswith("unknown")
    )


def _evidence(transform):
    return {
        "algorithm": transform.get("name"),
        "transform_id": transform.get("transform_id"),
        "key_length": transform.get("key_length"),
    }


def _proposal_key(proposal):
    return (
        proposal.get("proposal_number"),
        proposal.get("protocol"),
        tuple(
            (t.get("transform_type"), t.get("transform_id"),
             t.get("key_length"))
            for t in proposal.get("transforms", [])
        ),
    )


def _unique_proposals(proposals):
    unique, seen = [], set()
    for proposal in proposals or []:
        key = _proposal_key(proposal)
        if key not in seen:
            seen.add(key)
            unique.append(proposal)
    return unique


def _select_transforms(proposals):
    """
    Map the transforms of the given proposals and keep the first one seen
    for each category (the most-preferred / the selected one).
    """
    selected = {}
    mapped_all = []
    seen = set()

    for proposal in proposals:
        for transform in proposal.get("transforms", []):
            mapped = map_transform(transform)

            key = (mapped.get("category"), mapped.get("transform_id"),
                   mapped.get("key_length"))
            if key not in seen:
                seen.add(key)
                mapped_all.append(mapped)

            category = mapped.get("category")
            if category in CATEGORY_LABELS and category not in selected:
                selected[category] = mapped

    return selected, mapped_all


# ============================================================
# ESP replay evidence
# ============================================================

def _esp_replay_evidence(esp_analysis):
    """
    Observable ESP sequence-number behaviour.

    A capture can never prove replay protection is enforced at the
    endpoint; it can only show whether sequence numbers behave normally.
    """

    if not esp_analysis:
        return {"status": "not_observed",
                "reason": "ESP analysis was not provided."}

    if not esp_analysis.get("esp_detected"):
        return {"status": "not_observed",
                "reason": "No ESP traffic was detected."}

    sequences_by_spi = {}

    for item in esp_analysis.get("spis", []):
        spi, sequence = item.get("spi"), item.get("sequence")
        if spi is None or sequence is None:
            continue
        try:
            sequences_by_spi.setdefault(spi, []).append(int(sequence))
        except (TypeError, ValueError):
            continue

    if not sequences_by_spi:
        return {"status": "not_observed",
                "reason": "No ESP sequence numbers could be analyzed."}

    anomalies = []

    for spi, sequences in sequences_by_spi.items():
        for previous, current in zip(sequences, sequences[1:]):
            if current <= previous:
                anomalies.append({
                    "spi": spi,
                    "previous_sequence": previous,
                    "current_sequence": current,
                    "reason": "Sequence number is duplicated or not "
                              "increasing.",
                })

    if anomalies:
        return {
            "status": "anomalous",
            "reason": (
                "The observed ESP sequence numbers contain a duplicate or "
                "non-increasing transition. This may be packet reordering "
                "in the capture and does not by itself prove a replay."
            ),
            "analyzed_spis": sequences_by_spi,
            "anomalies": anomalies,
        }

    return {
        "status": "partially_observed",
        "reason": (
            "ESP sequence numbers increased without a duplicate or "
            "backward step. This is partial evidence of normal behaviour "
            "but does not prove replay protection is enforced."
        ),
        "analyzed_spis": sequences_by_spi,
        "anomalies": [],
    }


# ============================================================
# Per-component assessment
# ============================================================

def _assess_component(findings, category, transform):
    label = CATEGORY_LABELS[category]

    if transform is None:
        findings.append(_finding(
            "UNKNOWN", label, f"{label} could not be determined", None,
            "The available IKE negotiation data did not provide a "
            f"decodable {label.lower()} transform.",
            "Capture the IKE_SA_INIT exchange and inspect the negotiated "
            "transforms.",
        ))
        return

    if _is_unknown(transform):
        findings.append(_finding(
            "UNKNOWN", label, f"{label} could not be identified", transform,
            "A transform was observed but its ID is not in the knowledge "
            "base.",
            "Extend the transform mapping table in rules.py.",
        ))
        return

    strength = transform.get("strength")
    name = transform.get("name")
    notes = transform.get("security_notes", "")

    if strength == "weak":
        findings.append(_finding(
            transform.get("risk", "HIGH"), label,
            f"Weak {label.lower()} detected: {name}",
            _evidence(transform), notes,
            f"Replace {name} with a modern {label.lower()} option "
            "(see RFC 8221 / RFC 8247).",
        ))
    elif strength == "legacy":
        findings.append(_finding(
            transform.get("risk", LEGACY_SEVERITY[category]), label,
            f"Legacy {label.lower()} in use: {name}",
            _evidence(transform), notes,
            f"Plan a migration away from {name}.",
        ))
    else:
        findings.append(_finding(
            "INFO", label, f"Modern {label.lower()} detected: {name}",
            _evidence(transform), notes,
            "Continue using this configuration and verify it against "
            "organisational policy.",
        ))


# ============================================================
# Main assessment
# ============================================================

def assess_ike_security(ike_analysis, esp_analysis=None,
                        esp_inference=None, esp_features=None):

    if not ike_analysis or not ike_analysis.get("ike_detected"):
        replay = _esp_replay_evidence(esp_analysis)
        return {
            "status": "not_determined",
            "security_score": None,
            "score_label": "Insufficient Evidence",
            "score_breakdown": {},
            "risk_score": None,
            "threat_matrix": [],
            "proposals_analyzed": 0,
            "basis": None,
            "encryption": None,
            "integrity": None,
            "prf": None,
            "dh_group": None,
            "mapped_transforms": [],
            "undetermined_parameters": [],
            "replay_analysis": replay,
            "findings": [_finding(
                "UNKNOWN", "Analysis", "No IKE negotiation found", None,
                "The capture contains no parsable IKE exchange, so the "
                "negotiated algorithms cannot be assessed.",
                "Provide a capture that includes the IKE_SA_INIT "
                "handshake.",
            )],
        }

    unique_proposals = _unique_proposals(ike_analysis.get("proposals"))
    negotiated = ike_analysis.get("negotiated_proposal")

    if negotiated:
        basis = "negotiated"
        selected, mapped_all = _select_transforms([negotiated])
    else:
        basis = "offered"
        selected, mapped_all = _select_transforms(unique_proposals)

    encryption = selected.get("encryption")
    integrity = selected.get("integrity")
    prf = selected.get("prf")
    dh_group = selected.get("dh")

    is_aead = bool(encryption and encryption.get("authenticated_encryption"))

    if is_aead:
        integrity = None  # AEAD provides integrity itself

    findings = []
    ikev1 = ike_analysis.get("ikev1") or {}

    # --------------------------------------------------------
    # Protocol version / IKEv1 specific issues
    # --------------------------------------------------------
    if ikev1.get("aggressive_mode_detected"):
        findings.append(_finding(
            "CRITICAL", "Protocol", "IKEv1 Aggressive Mode detected",
            {"exchange_modes": ikev1.get("exchange_modes")},
            "Aggressive Mode exposes identity information and, when a "
            "pre-shared key is used, allows offline password cracking. "
            "The authentication method is not parsed, so PSK use is "
            "assumed with reduced confidence.",
            "Disable Aggressive Mode and migrate to IKEv2 with "
            "certificate authentication or a strong PSK.",
            confidence=0.7,
        ))

    if ikev1.get("detected"):
        findings.append(_finding(
            "LOW", "Protocol", "IKEv1 in use",
            {"ike_versions": ike_analysis.get("ike_versions")},
            "IKEv1 is deprecated and has riskier modes than IKEv2.",
            "Migrate the VPN to IKEv2.",
        ))

    if ikev1.get("detected") and not unique_proposals:
        findings.append(_finding(
            "INFO", "Protocol", "IKEv1 transform details not parsed", None,
            "Only IKEv2 transform payloads are decoded, so the IKEv1 "
            "algorithms are reported as undetermined.",
            "Add IKEv1 SA payload parsing to extend coverage.",
        ))

    # --------------------------------------------------------
    # Algorithms
    # --------------------------------------------------------
    _assess_component(findings, "encryption", encryption)

    if is_aead:
        findings.append(_finding(
            "INFO", "Integrity",
            "Integrity provided by authenticated encryption",
            {"encryption_algorithm": encryption.get("name"),
             "separate_integrity_transform": False},
            "AEAD ciphers provide integrity themselves, so no separate "
            "integrity transform is required.",
            "Continue using the authenticated-encryption configuration.",
        ))
    else:
        _assess_component(findings, "integrity", integrity)

    _assess_component(findings, "prf", prf)
    _assess_component(findings, "dh", dh_group)

    if basis == "offered" and unique_proposals:
        findings.append(_finding(
            "INFO", "Negotiation",
            "Selected proposal not observed",
            {"proposals_offered": len(unique_proposals)},
            "No IKE_SA_INIT response was captured, so the assessment uses "
            "the first offered proposal instead of the selected one.",
            "Capture both sides of the IKE_SA_INIT exchange.",
            confidence=0.6,
        ))

    # Weak algorithms the initiator is willing to use (downgrade risk)
    if basis == "negotiated":
        chosen = {(m.get("category"), m.get("transform_id"))
                  for m in mapped_all}
        offered_weak = []
        for proposal in unique_proposals:
            for transform in proposal.get("transforms", []):
                mapped = map_transform(transform)
                key = (mapped.get("category"), mapped.get("transform_id"))
                if (mapped.get("strength") == "weak"
                        and key not in chosen
                        and mapped.get("name") not in offered_weak):
                    offered_weak.append(mapped.get("name"))
        if offered_weak:
            findings.append(_finding(
                "MEDIUM", "Negotiation",
                "Weak algorithms offered in proposals",
                {"algorithms": offered_weak},
                "A peer offers weak algorithms that were not selected this "
                "time; a downgrade could select them.",
                "Remove weak algorithms from the proposal list.",
            ))

    # --------------------------------------------------------
    # Child SA / PFS
    # --------------------------------------------------------
    child_sa = ike_analysis.get("child_sa") or {}
    pfs_status = child_sa.get("pfs_status", "not_observed")
    pfs_evidence = child_sa.get("pfs_evidence", [])
    child_groups = child_sa.get("child_sa_dh_groups", [])

    if pfs_status in ("detected", "enabled"):
        findings.append(_finding(
            "INFO", "Perfect Forward Secrecy",
            "Perfect Forward Secrecy detected",
            {"child_sa_dh_groups": child_groups, "evidence": pfs_evidence},
            "A Diffie-Hellman exchange was observed in the Child SA "
            "negotiation, which is direct evidence of PFS.",
            "Continue using PFS and verify the group meets policy.",
        ))
    else:
        findings.append(_finding(
            "INFO", "Perfect Forward Secrecy", "PFS could not be determined",
            {"status": "not_determined", "pfs_status": pfs_status},
            "Child SA negotiation is encrypted in IKEv2, so PFS cannot be "
            "confirmed or ruled out from cleartext alone.",
            "Review the VPN configuration or add ML-based rekey-size "
            "inference.",
        ))

    # --------------------------------------------------------
    # SA lifetime, replay, mode
    # --------------------------------------------------------
    lifetime = (esp_features or {}).get("sa_lifetime_estimate")

    if lifetime:
        findings.append(_finding(
            "INFO", "SA Lifetime",
            f"Observed ESP rekey interval: about "
            f"{round(lifetime['estimated_seconds'])} s",
            lifetime,
            "A new SPI appeared between the same endpoints at this "
            "interval. This is the effective lifetime seen during the "
            "capture, not necessarily the configured value.",
            "Compare with the organisational lifetime policy.",
            confidence=lifetime["confidence"], source="inferred",
        ))
        lifetime_status = "partially_observed"
    else:
        findings.append(_finding(
            "INFO", "SA Lifetime", "SA lifetime could not be determined",
            {"status": "not_determined"},
            "No ESP rekey was observed, so the lifetime cannot be "
            "estimated from this capture.",
            "Capture long enough to include a rekey, or inspect the VPN "
            "configuration.",
        ))
        lifetime_status = "not_determined"

    replay = _esp_replay_evidence(esp_analysis)

    if replay["status"] == "anomalous":
        findings.append(_finding(
            "MEDIUM", "Replay Protection",
            "Anomalous ESP sequence-number behavior detected",
            replay,
            replay["reason"],
            "Investigate replay, packet reordering, capture artifacts or "
            "replay-window behaviour.",
            confidence=0.6,
        ))
    elif replay["status"] == "partially_observed":
        findings.append(_finding(
            "INFO", "Replay Protection",
            "ESP sequence-number behavior observed",
            replay, replay["reason"],
            "Verify the replay window at the VPN endpoint.",
        ))
    else:
        findings.append(_finding(
            "INFO", "Replay Protection",
            "Replay protection could not be determined",
            replay, replay["reason"],
            "Analyze ESP sequence numbers with endpoint configuration.",
        ))

    # --------------------------------------------------------
    # ESP cipher (inferred from packet-length remainders)
    # --------------------------------------------------------
    esp_cipher_status = "not_observed"
    overall = ((esp_inference or {}).get("summary") or {}).get("overall")

    if overall and overall.get("cipher_mode") in ("aead", "cbc_hmac"):
        esp_cipher_status = "inferred"
        integrity_info = overall.get("integrity")
        extra = ""
        if integrity_info and integrity_info.get("candidates"):
            extra = " Integrity candidates: " + ", ".join(
                c["algorithm"] for c in integrity_info["candidates"]) + "."
        findings.append(_finding(
            "INFO", "ESP Cipher",
            f"ESP cipher family inferred: {overall['label']}",
            overall,
            "Inferred from ESP packet-length remainders without "
            "decrypting anything." + extra,
            "Confirm against the gateway configuration if available.",
            confidence=overall["confidence"], source="inferred",
        ))
    elif esp_inference and esp_inference.get("flows"):
        esp_cipher_status = "ambiguous"
        summary = esp_inference["summary"]
        findings.append(_finding(
            "INFO", "ESP Cipher",
            "ESP cipher family could not be inferred reliably",
            {"flows_ambiguous": summary["flows_ambiguous"],
             "flows_insufficient": summary["flows_insufficient"],
             "reasons": [f["reasoning"] for f in esp_inference["flows"]]},
            summary.get("reason_if_none") or "Evidence is inconclusive.",
            "Capture traffic with varied packet sizes (not only ping).",
            confidence=summary.get("typical_confidence_if_none") or 0.0,
            source="inferred",
        ))

    findings.append(_finding(
        "INFO", "IPsec Mode", "Tunnel/Transport mode could not be determined",
        {"status": "not_determined"},
        "Encrypted ESP payload does not conclusively reveal the mode.",
        "Use ESP size-pattern inference or endpoint configuration.",
    ))

    # --------------------------------------------------------
    # Status
    # --------------------------------------------------------
    undetermined_parameters = [
        {"parameter": "PFS",
         "status": "determined" if pfs_status in ("detected", "enabled")
         else "not_determined"},
        {"parameter": "SA lifetime", "status": lifetime_status},
        {"parameter": "ESP cipher family", "status": esp_cipher_status},
        {"parameter": "Replay protection", "status": replay["status"]},
        {"parameter": "Tunnel/Transport mode", "status": "not_determined"},
    ]

    status = "determined"
    for parameter in undetermined_parameters:
        if parameter["status"] in ("not_determined", "not_observed",
                                   "partially_observed", "ambiguous"):
            status = "partially_determined"
            break

    # --------------------------------------------------------
    # Score: 100 - sum(weight x confidence)
    # --------------------------------------------------------
    penalties = []
    total_penalty = 0.0

    for finding in findings:
        weight = SEVERITY_WEIGHTS.get(finding["severity"])
        if not weight:
            continue
        penalty = round(weight * finding["confidence"], 2)
        total_penalty += penalty
        penalties.append({
            "title": finding["title"],
            "severity": finding["severity"],
            "weight": weight,
            "confidence": finding["confidence"],
            "penalty": penalty,
        })

    security_score = round(max(0.0, 100.0 - total_penalty), 1)

    if security_score >= 90:
        score_label = "Strong"
    elif security_score >= 75:
        score_label = "Acceptable"
    elif security_score >= 50:
        score_label = "Weak"
    else:
        score_label = "Critical"

    # --------------------------------------------------------
    # Threat matrix (likelihood x impact, 1-5 each)
    # --------------------------------------------------------
    threat_matrix = []

    def _threat(name, trigger, likelihood, impact):
        threat_matrix.append({
            "threat": name,
            "triggered_by": trigger,
            "likelihood": likelihood,
            "impact": impact,
            "risk": likelihood * impact,
        })

    if ikev1.get("aggressive_mode_detected"):
        _threat("Offline PSK cracking", "IKEv1 Aggressive Mode", 4, 5)
    if dh_group and dh_group.get("strength") == "weak":
        _threat("Cryptographic downgrade / weak DH",
                f"{dh_group.get('name')}", 3, 5)
    if encryption and encryption.get("strength") == "weak":
        _threat("Weak encryption (e.g. Sweet32)",
                f"{encryption.get('name')}", 3, 5)
    if replay["status"] == "anomalous":
        _threat("Replay", "Non-increasing ESP sequence numbers", 2, 3)

    risk_score = max((t["risk"] for t in threat_matrix), default=0)

    findings.sort(key=lambda f: SEVERITY_ORDER.index(f["severity"]))

    return {
        "status": status,
        "security_score": security_score,
        "score_label": score_label,
        "score_breakdown": {
            "base_score": 100,
            "total_penalty": round(total_penalty, 2),
            "penalties": penalties,
            "severity_weights": SEVERITY_WEIGHTS,
        },
        "risk_score": risk_score,
        "threat_matrix": threat_matrix,
        "proposals_analyzed": len(unique_proposals),
        "basis": basis,
        "encryption": encryption,
        "integrity": integrity,
        "prf": prf,
        "dh_group": dh_group,
        "mapped_transforms": mapped_all,
        "undetermined_parameters": undetermined_parameters,
        "replay_analysis": replay,
        "findings": findings,
    }
