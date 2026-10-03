"""
Evidence-based security assessment for IKE / ESP analysis.

This module combines:
    1. Cryptographic security findings
    2. Protocol security findings
    3. Observable ESP behaviour
    4. Configuration evidence
    5. Evidence/visibility confidence

The score is an evidence-adjusted security posture score.

Important:
    An INFO finding is not automatically a vulnerability.
    However, when an important security property cannot be determined
    from the capture, the overall posture score is reduced because the
    analyzer has less evidence with which to establish a strong posture.

This makes the score more useful for the prototype than returning 100
whenever no explicit vulnerability is observed.

Score interpretation:
    90-100 : Strong
    75-89  : Acceptable
    50-74  : Weak
    <50    : Critical

Assessment engine:
    "evidence_fusion"

This is a deterministic evidence-fusion engine, not a trained ML model.
It is intentionally designed so an ML model can be added later without
changing the API returned by this module.
"""

from app.security.rules import map_transform


# ============================================================
# Severity / scoring configuration
# ============================================================

SEVERITY_WEIGHTS = {
    "CRITICAL": 30,
    "HIGH": 20,
    "MEDIUM": 10,
    "LOW": 5,
}

SEVERITY_ORDER = [
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "INFO",
    "UNKNOWN",
]


# Penalty applied when an important security property cannot be
# established from the available evidence.
#
# These are NOT vulnerability penalties.
# They represent assessment uncertainty / visibility.
UNCERTAINTY_WEIGHTS = {
    "PFS": 5,
    "SA lifetime": 4,
    "ESP cipher family": 3,
    "Replay protection": 4,
    "Tunnel/Transport mode": 3,
}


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
# Finding helper
# ============================================================

def _finding(
    severity,
    category,
    title,
    evidence,
    explanation,
    recommendation,
    confidence=1.0,
    source="parsed",
):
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


# ============================================================
# Transform helpers
# ============================================================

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
            (
                t.get("transform_type"),
                t.get("transform_id"),
                t.get("key_length"),
            )
            for t in proposal.get("transforms", [])
        ),
    )


def _unique_proposals(proposals):
    unique = []
    seen = set()

    for proposal in proposals or []:
        key = _proposal_key(proposal)

        if key not in seen:
            seen.add(key)
            unique.append(proposal)

    return unique


def _select_transforms(proposals):
    """
    Map proposal transforms and keep the first transform observed
    for each category.
    """

    selected = {}
    mapped_all = []
    seen = set()

    for proposal in proposals:
        for transform in proposal.get("transforms", []):
            mapped = map_transform(transform)

            key = (
                mapped.get("category"),
                mapped.get("transform_id"),
                mapped.get("key_length"),
            )

            if key not in seen:
                seen.add(key)
                mapped_all.append(mapped)

            category = mapped.get("category")

            if (
                category in CATEGORY_LABELS
                and category not in selected
            ):
                selected[category] = mapped

    return selected, mapped_all


# ============================================================
# ESP replay evidence
# ============================================================

def _esp_replay_evidence(esp_analysis):
    """
    Analyze observable ESP sequence-number behaviour.

    A capture cannot prove that endpoint replay protection is enabled.
    It can only provide evidence about observed sequence numbers.
    """

    if not esp_analysis:
        return {
            "status": "not_observed",
            "reason": "ESP analysis was not provided.",
        }

    if not esp_analysis.get("esp_detected"):
        return {
            "status": "not_observed",
            "reason": "No ESP traffic was detected.",
        }

    sequences_by_spi = {}

    for item in esp_analysis.get("spis", []):
        spi = item.get("spi")
        sequence = item.get("sequence")

        if spi is None or sequence is None:
            continue

        try:
            sequences_by_spi.setdefault(spi, []).append(int(sequence))
        except (TypeError, ValueError):
            continue

    if not sequences_by_spi:
        return {
            "status": "not_observed",
            "reason": "No ESP sequence numbers could be analyzed.",
        }

    anomalies = []

    for spi, sequences in sequences_by_spi.items():
        for previous, current in zip(sequences, sequences[1:]):
            if current <= previous:
                anomalies.append(
                    {
                        "spi": spi,
                        "previous_sequence": previous,
                        "current_sequence": current,
                        "reason": (
                            "Sequence number is duplicated or "
                            "not increasing."
                        ),
                    }
                )

    if anomalies:
        return {
            "status": "anomalous",
            "reason": (
                "The observed ESP sequence numbers contain a duplicate "
                "or non-increasing transition. This may be packet "
                "reordering in the capture and does not by itself "
                "prove a replay attack."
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
        findings.append(
            _finding(
                "UNKNOWN",
                label,
                f"{label} could not be determined",
                None,
                (
                    "The available IKE negotiation data did not provide "
                    f"a decodable {label.lower()} transform."
                ),
                (
                    "Capture the IKE_SA_INIT exchange and inspect the "
                    "negotiated transforms."
                ),
            )
        )
        return

    if _is_unknown(transform):
        findings.append(
            _finding(
                "UNKNOWN",
                label,
                f"{label} could not be identified",
                transform,
                (
                    "A transform was observed but its ID is not present "
                    "in the current knowledge base."
                ),
                "Extend the transform mapping table in rules.py.",
            )
        )
        return

    strength = transform.get("strength")
    name = transform.get("name")
    notes = transform.get("security_notes", "")

    if strength == "weak":
        findings.append(
            _finding(
                transform.get("risk", "HIGH"),
                label,
                f"Weak {label.lower()} detected: {name}",
                _evidence(transform),
                notes,
                (
                    f"Replace {name} with a modern "
                    f"{label.lower()} option."
                ),
            )
        )

    elif strength == "legacy":
        findings.append(
            _finding(
                transform.get(
                    "risk",
                    LEGACY_SEVERITY[category],
                ),
                label,
                f"Legacy {label.lower()} in use: {name}",
                _evidence(transform),
                notes,
                f"Plan a migration away from {name}.",
            )
        )

    else:
        findings.append(
            _finding(
                "INFO",
                label,
                f"Modern {label.lower()} detected: {name}",
                _evidence(transform),
                notes,
                (
                    "Continue using this configuration and verify it "
                    "against organisational policy."
                ),
            )
        )


# ============================================================
# Security posture scoring
# ============================================================

def _calculate_security_score(
    findings,
    component_transforms,
    undetermined_parameters,
):
    """
    Calculate the evidence-adjusted security posture.

    Two independent concepts are considered:

        A. Security penalties
           Actual weak / legacy / dangerous findings.

        B. Evidence penalties
           Important properties that could not be established.

    This prevents the analyzer from claiming a perfect 100 when the
    capture contains insufficient evidence to verify important controls.
    """

    vulnerability_penalties = []
    vulnerability_penalty_total = 0.0

    # --------------------------------------------------------
    # Actual security findings
    # --------------------------------------------------------

    for finding in findings:
        severity = finding.get("severity")

        weight = SEVERITY_WEIGHTS.get(severity)

        if weight is None:
            continue

        confidence = float(
            finding.get("confidence", 1.0) or 0.0
        )

        penalty = round(weight * confidence, 2)

        vulnerability_penalty_total += penalty

        vulnerability_penalties.append(
            {
                "title": finding.get("title"),
                "severity": severity,
                "weight": weight,
                "confidence": confidence,
                "penalty": penalty,
                "type": "security",
            }
        )

    # --------------------------------------------------------
    # Evidence / visibility penalties
    # --------------------------------------------------------

    evidence_penalties = []
    evidence_penalty_total = 0.0

    for parameter in undetermined_parameters:
        name = parameter.get("parameter")
        status = parameter.get("status")

        if name not in UNCERTAINTY_WEIGHTS:
            continue

        weight = UNCERTAINTY_WEIGHTS[name]

        if status == "not_determined":
            penalty = weight

        elif status in (
            "not_observed",
            "ambiguous",
        ):
            penalty = round(weight * 0.75, 2)

        elif status == "partially_observed":
            penalty = round(weight * 0.50, 2)

        else:
            penalty = 0.0

        if penalty <= 0:
            continue

        evidence_penalty_total += penalty

        evidence_penalties.append(
            {
                "parameter": name,
                "status": status,
                "weight": weight,
                "penalty": penalty,
                "type": "evidence",
            }
        )

    # --------------------------------------------------------
    # Component security coverage
    # --------------------------------------------------------

    component_status = {}

    for category in (
        "encryption",
        "integrity",
        "prf",
        "dh",
    ):
        transform = component_transforms.get(category)

        if transform is None:
            component_status[category] = "unknown"

        elif _is_unknown(transform):
            component_status[category] = "unknown"

        else:
            component_status[category] = (
                transform.get("strength") or "unknown"
            )

    # --------------------------------------------------------
    # Final score
    # --------------------------------------------------------

    total_penalty = (
        vulnerability_penalty_total
        + evidence_penalty_total
    )

    security_score = round(
        max(0.0, 100.0 - total_penalty),
        1,
    )

    if security_score >= 90:
        score_label = "Strong"

    elif security_score >= 75:
        score_label = "Acceptable"

    elif security_score >= 50:
        score_label = "Weak"

    else:
        score_label = "Critical"

    return {
        "base_score": 100,
        "security_score": security_score,
        "score_label": score_label,
        "total_penalty": round(total_penalty, 2),
        "vulnerability_penalty": round(
            vulnerability_penalty_total,
            2,
        ),
        "evidence_penalty": round(
            evidence_penalty_total,
            2,
        ),
        "penalties": (
            vulnerability_penalties
            + evidence_penalties
        ),
        "security_penalties": vulnerability_penalties,
        "evidence_penalties": evidence_penalties,
        "component_status": component_status,
    }


# ============================================================
# Overall assessment
# ============================================================

def _generate_overall_assessment(
    security_score,
    score_label,
    findings,
    component_status,
    undetermined_parameters,
):
    """
    Generate a human-readable overall assessment from the evidence.

    This is intentionally deterministic and explainable.
    It can later be replaced or supplemented by an ML model.
    """

    critical = [
        f for f in findings
        if f.get("severity") == "CRITICAL"
    ]

    high = [
        f for f in findings
        if f.get("severity") == "HIGH"
    ]

    medium = [
        f for f in findings
        if f.get("severity") == "MEDIUM"
    ]

    weak_components = [
        name
        for name, status in component_status.items()
        if status == "weak"
    ]

    legacy_components = [
        name
        for name, status in component_status.items()
        if status == "legacy"
    ]

    unknown_components = [
        name
        for name, status in component_status.items()
        if status == "unknown"
    ]

    undetermined = [
        item.get("parameter")
        for item in undetermined_parameters
        if item.get("status") in (
            "not_determined",
            "not_observed",
            "ambiguous",
        )
    ]

    # --------------------------------------------------------
    # Main assessment
    # --------------------------------------------------------

    if critical:
        summary = (
            "Critical security issues were identified in the "
            "observed VPN configuration."
        )

    elif high:
        summary = (
            "High-severity security issues were identified and "
            "should be investigated before treating the VPN as "
            "secure."
        )

    elif weak_components:
        summary = (
            "Weak cryptographic configuration was observed in "
            "the captured VPN negotiation."
        )

    elif legacy_components:
        summary = (
            "The captured VPN uses legacy cryptographic components. "
            "The configuration should be reviewed for migration."
        )

    elif score_label == "Strong":
        summary = (
            "The observed configuration uses modern security "
            "mechanisms and no significant weakness was detected "
            "in the available evidence."
        )

    else:
        summary = (
            "No major cryptographic weakness was detected, but "
            "some security properties could not be fully established "
            "from the available capture."
        )

    # --------------------------------------------------------
    # Evidence statement
    # --------------------------------------------------------

    evidence_statement = ""

    if undetermined:
        evidence_statement = (
            " Assessment confidence is reduced because "
            + ", ".join(undetermined)
            + " could not be fully determined from the capture."
        )

    # --------------------------------------------------------
    # Recommendations
    # --------------------------------------------------------

    recommendations = []

    if critical or high or weak_components:
        recommendations.append(
            "Investigate and remediate the detected security weakness."
        )

    if legacy_components:
        recommendations.append(
            "Review legacy cryptographic algorithms and plan migration "
            "to currently supported algorithms."
        )

    if undetermined:
        recommendations.append(
            "Capture additional IKE/ESP traffic or provide endpoint "
            "configuration data to verify the undetermined controls."
        )

    if not recommendations:
        recommendations.append(
            "Continue monitoring the VPN configuration and verify it "
            "against organisational security policy."
        )

    return {
        "summary": (
            f"{summary}{evidence_statement}"
        ),
        "score": security_score,
        "label": score_label,
        "confidence": round(
            max(
                0.0,
                min(
                    1.0,
                    1.0
                    - (
                        len(undetermined)
                        / max(
                            1,
                            len(undetermined_parameters),
                        )
                    ),
                ),
            ),
            2,
        ),
        "weak_components": weak_components,
        "legacy_components": legacy_components,
        "unknown_components": unknown_components,
        "undetermined_parameters": undetermined,
        "recommendations": recommendations,
        "engine": "evidence_fusion",
    }


# ============================================================
# Main assessment
# ============================================================

def assess_ike_security(
    ike_analysis,
    esp_analysis=None,
    esp_inference=None,
    esp_features=None,
):
    """
    Complete IKE / ESP security assessment.
    """

    # ========================================================
    # No IKE
    # ========================================================

    if (
        not ike_analysis
        or not ike_analysis.get("ike_detected")
    ):
        replay = _esp_replay_evidence(esp_analysis)

        findings = [
            _finding(
                "UNKNOWN",
                "Analysis",
                "No IKE negotiation found",
                None,
                (
                    "The capture contains no parsable IKE exchange, "
                    "so the negotiated algorithms cannot be assessed."
                ),
                (
                    "Provide a capture that includes the "
                    "IKE_SA_INIT handshake."
                ),
            )
        ]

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
            "assessment": {
                "summary": (
                    "Insufficient IKE evidence is available to "
                    "perform a meaningful cryptographic assessment."
                ),
                "score": None,
                "label": "Insufficient Evidence",
                "confidence": 0.0,
                "engine": "evidence_fusion",
                "recommendations": [
                    "Capture the IKE_SA_INIT exchange.",
                    "Capture both directions of the VPN negotiation.",
                ],
            },
            "assessment_engine": "evidence_fusion",
            "findings": findings,
        }

    # ========================================================
    # Proposal selection
    # ========================================================

    unique_proposals = _unique_proposals(
        ike_analysis.get("proposals")
    )

    negotiated = ike_analysis.get(
        "negotiated_proposal"
    )

    if negotiated:
        basis = "negotiated"
        selected, mapped_all = _select_transforms(
            [negotiated]
        )
    else:
        basis = "offered"
        selected, mapped_all = _select_transforms(
            unique_proposals
        )

    encryption = selected.get("encryption")
    integrity = selected.get("integrity")
    prf = selected.get("prf")
    dh_group = selected.get("dh")

    is_aead = bool(
        encryption
        and encryption.get("authenticated_encryption")
    )

    if is_aead:
        integrity = None

    findings = []

    ikev1 = ike_analysis.get("ikev1") or {}

    # ========================================================
    # IKEv1
    # ========================================================

    if ikev1.get("aggressive_mode_detected"):
        findings.append(
            _finding(
                "CRITICAL",
                "Protocol",
                "IKEv1 Aggressive Mode detected",
                {
                    "exchange_modes": ikev1.get(
                        "exchange_modes"
                    )
                },
                (
                    "Aggressive Mode exposes identity information "
                    "and, when a pre-shared key is used, can enable "
                    "offline password cracking."
                ),
                (
                    "Disable Aggressive Mode and migrate to IKEv2."
                ),
                confidence=0.7,
            )
        )

    if ikev1.get("detected"):
        findings.append(
            _finding(
                "LOW",
                "Protocol",
                "IKEv1 in use",
                {
                    "ike_versions": ike_analysis.get(
                        "ike_versions"
                    )
                },
                (
                    "IKEv1 is deprecated and has riskier modes "
                    "than IKEv2."
                ),
                "Migrate the VPN to IKEv2.",
            )
        )

    if (
        ikev1.get("detected")
        and not unique_proposals
    ):
        findings.append(
            _finding(
                "INFO",
                "Protocol",
                "IKEv1 transform details not parsed",
                None,
                (
                    "Only IKEv2 transform payloads are currently "
                    "decoded."
                ),
                (
                    "Add IKEv1 SA payload parsing to extend coverage."
                ),
            )
        )

    # ========================================================
    # Cryptographic algorithms
    # ========================================================

    _assess_component(
        findings,
        "encryption",
        encryption,
    )

    if is_aead:
        findings.append(
            _finding(
                "INFO",
                "Integrity",
                "Integrity provided by authenticated encryption",
                {
                    "encryption_algorithm": encryption.get(
                        "name"
                    ),
                    "separate_integrity_transform": False,
                },
                (
                    "AEAD ciphers provide integrity themselves, "
                    "so a separate integrity transform is not required."
                ),
                (
                    "Continue using the authenticated-encryption "
                    "configuration."
                ),
            )
        )
    else:
        _assess_component(
            findings,
            "integrity",
            integrity,
        )

    _assess_component(
        findings,
        "prf",
        prf,
    )

    _assess_component(
        findings,
        "dh",
        dh_group,
    )

    # ========================================================
    # Negotiation evidence
    # ========================================================

    if basis == "offered" and unique_proposals:
        findings.append(
            _finding(
                "INFO",
                "Negotiation",
                "Selected proposal not observed",
                {
                    "proposals_offered": len(
                        unique_proposals
                    )
                },
                (
                    "No IKE_SA_INIT response was captured, so "
                    "the assessment uses the first offered proposal "
                    "instead of the confirmed selected proposal."
                ),
                (
                    "Capture both sides of the IKE_SA_INIT exchange."
                ),
                confidence=0.6,
            )
        )

    # ========================================================
    # Weak offered algorithms
    # ========================================================

    if basis == "negotiated":
        chosen = {
            (
                m.get("category"),
                m.get("transform_id"),
            )
            for m in mapped_all
        }

        offered_weak = []

        for proposal in unique_proposals:
            for transform in proposal.get(
                "transforms",
                [],
            ):
                mapped = map_transform(transform)

                key = (
                    mapped.get("category"),
                    mapped.get("transform_id"),
                )

                if (
                    mapped.get("strength") == "weak"
                    and key not in chosen
                    and mapped.get("name")
                    not in offered_weak
                ):
                    offered_weak.append(
                        mapped.get("name")
                    )

        if offered_weak:
            findings.append(
                _finding(
                    "MEDIUM",
                    "Negotiation",
                    "Weak algorithms offered in proposals",
                    {
                        "algorithms": offered_weak
                    },
                    (
                        "Weak algorithms were offered but were not "
                        "selected in this negotiation."
                    ),
                    (
                        "Remove weak algorithms from the proposal list."
                    ),
                )
            )

    # ========================================================
    # PFS
    # ========================================================

    child_sa = ike_analysis.get("child_sa") or {}

    pfs_status = child_sa.get(
        "pfs_status",
        "not_observed",
    )

    pfs_evidence = child_sa.get(
        "pfs_evidence",
        [],
    )

    child_groups = child_sa.get(
        "child_sa_dh_groups",
        [],
    )

    if pfs_status in (
        "detected",
        "enabled",
    ):
        findings.append(
            _finding(
                "INFO",
                "Perfect Forward Secrecy",
                "Perfect Forward Secrecy detected",
                {
                    "child_sa_dh_groups": child_groups,
                    "evidence": pfs_evidence,
                },
                (
                    "A Diffie-Hellman exchange was observed in "
                    "the Child SA negotiation."
                ),
                (
                    "Continue using PFS and verify the group "
                    "meets policy."
                ),
            )
        )

    else:
        findings.append(
            _finding(
                "INFO",
                "Perfect Forward Secrecy",
                "PFS could not be determined",
                {
                    "status": "not_determined",
                    "pfs_status": pfs_status,
                },
                (
                    "Child SA negotiation is encrypted in IKEv2, "
                    "so PFS cannot be confirmed or ruled out "
                    "from cleartext alone."
                ),
                (
                    "Review the VPN configuration or capture "
                    "additional traffic for inference."
                ),
            )
        )

    # ========================================================
    # SA lifetime
    # ========================================================

    lifetime = (
        esp_features or {}
    ).get("sa_lifetime_estimate")

    if lifetime:
        findings.append(
            _finding(
                "INFO",
                "SA Lifetime",
                (
                    "Observed ESP rekey interval: about "
                    f"{round(lifetime['estimated_seconds'])} s"
                ),
                lifetime,
                (
                    "A new SPI appeared between the same "
                    "endpoints at this interval."
                ),
                (
                    "Compare the observed interval with "
                    "organisational lifetime policy."
                ),
                confidence=lifetime["confidence"],
                source="inferred",
            )
        )

        lifetime_status = "partially_observed"

    else:
        findings.append(
            _finding(
                "INFO",
                "SA Lifetime",
                "SA lifetime could not be determined",
                {
                    "status": "not_determined"
                },
                (
                    "No ESP rekey was observed, so the lifetime "
                    "cannot be estimated from this capture."
                ),
                (
                    "Capture long enough to include a rekey, "
                    "or inspect the VPN configuration."
                ),
            )
        )

        lifetime_status = "not_determined"

    # ========================================================
    # Replay protection
    # ========================================================

    replay = _esp_replay_evidence(
        esp_analysis
    )

    if replay["status"] == "anomalous":
        findings.append(
            _finding(
                "MEDIUM",
                "Replay Protection",
                "Anomalous ESP sequence-number behavior detected",
                replay,
                replay["reason"],
                (
                    "Investigate replay, packet reordering, "
                    "capture artifacts or replay-window behaviour."
                ),
                confidence=0.6,
            )
        )

    elif replay["status"] == "partially_observed":
        findings.append(
            _finding(
                "INFO",
                "Replay Protection",
                "ESP sequence-number behavior observed",
                replay,
                replay["reason"],
                (
                    "Verify the replay window at the VPN endpoint."
                ),
            )
        )

    else:
        findings.append(
            _finding(
                "INFO",
                "Replay Protection",
                "Replay protection could not be determined",
                replay,
                replay["reason"],
                (
                    "Analyze ESP sequence numbers together with "
                    "endpoint configuration."
                ),
            )
        )

    # ========================================================
    # ESP cipher inference
    # ========================================================

    esp_cipher_status = "not_observed"

    overall = (
        (esp_inference or {})
        .get("summary", {})
        .get("overall")
    )

    if overall and overall.get(
        "cipher_mode"
    ) in (
        "aead",
        "cbc_hmac",
    ):
        esp_cipher_status = "inferred"

        integrity_info = overall.get(
            "integrity"
        )

        extra = ""

        if (
            integrity_info
            and integrity_info.get(
                "candidates"
            )
        ):
            extra = (
                " Integrity candidates: "
                + ", ".join(
                    c["algorithm"]
                    for c in integrity_info[
                        "candidates"
                    ]
                )
                + "."
            )

        findings.append(
            _finding(
                "INFO",
                "ESP Cipher",
                (
                    "ESP cipher family inferred: "
                    f"{overall['label']}"
                ),
                overall,
                (
                    "Inferred from ESP packet-length remainders "
                    "without decrypting user data."
                    + extra
                ),
                (
                    "Confirm against the gateway configuration "
                    "if available."
                ),
                confidence=overall["confidence"],
                source="inferred",
            )
        )

    elif (
        esp_inference
        and esp_inference.get("flows")
    ):
        esp_cipher_status = "ambiguous"

        summary = esp_inference["summary"]

        findings.append(
            _finding(
                "INFO",
                "ESP Cipher",
                "ESP cipher family could not be inferred reliably",
                {
                    "flows_ambiguous": summary[
                        "flows_ambiguous"
                    ],
                    "flows_insufficient": summary[
                        "flows_insufficient"
                    ],
                    "reasons": [
                        f["reasoning"]
                        for f in esp_inference[
                            "flows"
                        ]
                    ],
                },
                (
                    summary.get(
                        "reason_if_none"
                    )
                    or "Evidence is inconclusive."
                ),
                (
                    "Capture traffic with varied packet sizes."
                ),
                confidence=(
                    summary.get(
                        "typical_confidence_if_none"
                    )
                    or 0.0
                ),
                source="inferred",
            )
        )

    # ========================================================
    # IPsec mode
    # ========================================================

    findings.append(
        _finding(
            "INFO",
            "IPsec Mode",
            "Tunnel/Transport mode could not be determined",
            {
                "status": "not_determined"
            },
            (
                "Encrypted ESP payload does not conclusively "
                "reveal the operating mode."
            ),
            (
                "Use ESP size-pattern inference or endpoint "
                "configuration."
            ),
        )
    )

    # ========================================================
    # Undetermined parameters
    # ========================================================

    undetermined_parameters = [
        {
            "parameter": "PFS",
            "status": (
                "determined"
                if pfs_status
                in ("detected", "enabled")
                else "not_determined"
            ),
        },
        {
            "parameter": "SA lifetime",
            "status": lifetime_status,
        },
        {
            "parameter": "ESP cipher family",
            "status": esp_cipher_status,
        },
        {
            "parameter": "Replay protection",
            "status": replay["status"],
        },
        {
            "parameter": "Tunnel/Transport mode",
            "status": "not_determined",
        },
    ]

    # ========================================================
    # Overall determination status
    # ========================================================

    status = "determined"

    for parameter in undetermined_parameters:
        if parameter["status"] in (
            "not_determined",
            "not_observed",
            "partially_observed",
            "ambiguous",
        ):
            status = "partially_determined"
            break

    # ========================================================
    # New evidence-adjusted score
    # ========================================================

    score_breakdown = _calculate_security_score(
        findings=findings,
        component_transforms=selected,
        undetermined_parameters=undetermined_parameters,
    )

    security_score = score_breakdown[
        "security_score"
    ]

    score_label = score_breakdown[
        "score_label"
    ]

    # ========================================================
    # Threat matrix
    # ========================================================

    threat_matrix = []

    def _threat(
        name,
        trigger,
        likelihood,
        impact,
    ):
        threat_matrix.append(
            {
                "threat": name,
                "triggered_by": trigger,
                "likelihood": likelihood,
                "impact": impact,
                "risk": likelihood * impact,
            }
        )

    if ikev1.get(
        "aggressive_mode_detected"
    ):
        _threat(
            "Offline PSK cracking",
            "IKEv1 Aggressive Mode",
            4,
            5,
        )

    if (
        dh_group
        and dh_group.get("strength")
        == "weak"
    ):
        _threat(
            "Cryptographic downgrade / weak DH",
            dh_group.get("name"),
            3,
            5,
        )

    if (
        encryption
        and encryption.get("strength")
        == "weak"
    ):
        _threat(
            "Weak encryption",
            encryption.get("name"),
            3,
            5,
        )

    if replay["status"] == "anomalous":
        _threat(
            "Replay",
            "Non-increasing ESP sequence numbers",
            2,
            3,
        )

    risk_score = max(
        (
            t["risk"]
            for t in threat_matrix
        ),
        default=0,
    )

    # ========================================================
    # Overall assessment
    # ========================================================

    assessment = _generate_overall_assessment(
        security_score=security_score,
        score_label=score_label,
        findings=findings,
        component_status=score_breakdown[
            "component_status"
        ],
        undetermined_parameters=(
            undetermined_parameters
        ),
    )

    # ========================================================
    # Sort findings
    # ========================================================

    findings.sort(
        key=lambda f: SEVERITY_ORDER.index(
            f["severity"]
        )
    )

    # ========================================================
    # Final response
    # ========================================================

    return {
        "status": status,

        # Main score consumed by frontend
        "security_score": security_score,

        "score_label": score_label,

        # Detailed scoring information
        "score_breakdown": {
            "base_score": 100,

            "total_penalty": score_breakdown[
                "total_penalty"
            ],

            "vulnerability_penalty": score_breakdown[
                "vulnerability_penalty"
            ],

            "evidence_penalty": score_breakdown[
                "evidence_penalty"
            ],

            "penalties": score_breakdown[
                "penalties"
            ],

            "security_penalties": score_breakdown[
                "security_penalties"
            ],

            "evidence_penalties": score_breakdown[
                "evidence_penalties"
            ],

            "severity_weights": SEVERITY_WEIGHTS,

            "uncertainty_weights": (
                UNCERTAINTY_WEIGHTS
            ),

            "component_status": score_breakdown[
                "component_status"
            ],
        },

        # AI-ready assessment layer
        "assessment": assessment,

        "assessment_engine": "evidence_fusion",

        # Threat information
        "risk_score": risk_score,
        "threat_matrix": threat_matrix,

        # Proposal information
        "proposals_analyzed": len(
            unique_proposals
        ),

        "basis": basis,

        # Selected algorithms
        "encryption": encryption,
        "integrity": integrity,
        "prf": prf,
        "dh_group": dh_group,

        # All mapped transforms
        "mapped_transforms": mapped_all,

        # Parameters requiring more evidence
        "undetermined_parameters": (
            undetermined_parameters
        ),

        # ESP information
        "replay_analysis": replay,

        # Findings
        "findings": findings,
    }