from app.security.rules import map_transform


# ============================================================
# Helpers
# ============================================================

def _transform_key(transform):
    return (
        transform.get("transform_type"),
        transform.get("transform_id"),
        transform.get("key_length"),
    )


def _proposal_key(proposal):
    transforms = proposal.get("transforms", [])

    return (
        proposal.get("proposal_number"),
        proposal.get("protocol"),
        tuple(
            _transform_key(transform)
            for transform in transforms
        ),
    )


def _unique_proposals(proposals):
    """
    Remove duplicate IKE proposals while preserving order.
    """

    unique = []
    seen = set()

    for proposal in proposals or []:
        key = _proposal_key(proposal)

        if key not in seen:
            seen.add(key)
            unique.append(proposal)

    return unique


def _add_unique_transform(mapped_transforms, mapped):
    """
    Add a mapped transform only once.
    """

    if not mapped:
        return

    key = (
        mapped.get("category"),
        mapped.get("transform_id"),
        mapped.get("key_length"),
    )

    for existing in mapped_transforms:
        existing_key = (
            existing.get("category"),
            existing.get("transform_id"),
            existing.get("key_length"),
        )

        if existing_key == key:
            return

    mapped_transforms.append(mapped)


def _is_unknown_transform(transform):
    """
    Determine whether a mapped transform is unknown.
    """

    if not transform:
        return True

    status = str(transform.get("status", "")).lower()
    name = str(transform.get("name", "")).lower()

    return (
        status == "unknown"
        or name.startswith("unknown")
    )


# ============================================================
# ESP Replay Evidence
# ============================================================

def _esp_replay_evidence(esp_analysis):
    """
    Analyze observable ESP sequence-number behavior.

    Important:
    Packet capture alone cannot prove that replay protection
    is enabled at the VPN endpoint.

    It can only provide observable evidence.
    """

    if not esp_analysis:
        return {
            "status": "not_observed",
            "reason": (
                "ESP analysis was not provided to the security "
                "assessment."
            ),
        }

    if not esp_analysis.get("esp_detected"):
        return {
            "status": "not_observed",
            "reason": "No ESP traffic was detected.",
        }

    spis = esp_analysis.get("spis", [])

    if not spis:
        return {
            "status": "not_observed",
            "reason": (
                "ESP traffic was detected, but no ESP "
                "sequence-number information was available."
            ),
        }

    sequences_by_spi = {}

    for item in spis:

        spi = item.get("spi")
        sequence = item.get("sequence")

        if spi is None or sequence is None:
            continue

        try:
            sequence = int(sequence)
        except (TypeError, ValueError):
            continue

        sequences_by_spi.setdefault(spi, []).append(sequence)

    if not sequences_by_spi:
        return {
            "status": "not_observed",
            "reason": (
                "ESP packets were observed, but sequence numbers "
                "could not be analyzed."
            ),
        }

    analyzed_spis = {}
    anomalies = []

    for spi, sequences in sequences_by_spi.items():

        analyzed_spis[spi] = sequences

        for previous, current in zip(
            sequences,
            sequences[1:]
        ):

            if current <= previous:

                anomalies.append({
                    "spi": spi,
                    "previous_sequence": previous,
                    "current_sequence": current,
                    "reason": (
                        "Sequence number is duplicated or "
                        "not increasing."
                    ),
                })

    if anomalies:

        return {
            "status": "anomalous",
            "reason": (
                "The observed ESP sequence numbers contain "
                "a duplicate or non-increasing transition. "
                "This requires further investigation and does "
                "not by itself prove a replay attack."
            ),
            "analyzed_spis": analyzed_spis,
            "anomalies": anomalies,
        }

    return {
        "status": "partially_observed",
        "reason": (
            "ESP sequence numbers were observed increasing "
            "without an obvious duplicate or backward "
            "transition in the captured packets. This provides "
            "partial evidence of normal ESP sequence-number "
            "behavior, but does not prove the complete replay-"
            "protection configuration."
        ),
        "analyzed_spis": analyzed_spis,
        "anomalies": [],
    }


# ============================================================
# Finding Helper
# ============================================================

def _finding(
    severity,
    category,
    title,
    evidence,
    explanation,
    recommendation,
):
    return {
        "severity": severity,
        "category": category,
        "title": title,
        "evidence": evidence,
        "explanation": explanation,
        "recommendation": recommendation,
    }


# ============================================================
# Main Security Assessment
# ============================================================

def assess_ike_security(ike_analysis, esp_analysis=None):
    """
    Assess the security properties observable from IKE/ESP
    packet analysis.

    This function is intentionally evidence-based.

    UNKNOWN / NOT_DETERMINED parameters are not automatically
    treated as security failures.
    """

    if not ike_analysis:
        return {
            "status": "not_determined",
            "security_score": 0,
            "score_label": "Insufficient Evidence",
            "proposals_analyzed": 0,
            "encryption": None,
            "integrity": None,
            "prf": None,
            "dh_group": None,
            "mapped_transforms": [],
            "undetermined_parameters": [],
            "findings": [
                _finding(
                    "UNKNOWN",
                    "Analysis",
                    "IKE analysis is unavailable",
                    None,
                    (
                        "No IKE analysis data was provided to "
                        "the security assessment."
                    ),
                    (
                        "Provide a valid IKE packet analysis "
                        "result before performing the assessment."
                    ),
                )
            ],
        }

    proposals = ike_analysis.get("proposals", [])
    unique_proposals = _unique_proposals(proposals)

    encryption = None
    integrity = None
    prf = None
    dh_group = None

    mapped_transforms = []

    # ========================================================
    # Map IKE transforms
    # ========================================================

    for proposal in unique_proposals:

        for transform in proposal.get("transforms", []):

            mapped = map_transform(transform)

            if not mapped:
                continue

            _add_unique_transform(
                mapped_transforms,
                mapped,
            )

            category = mapped.get("category")

            if category == "encryption":
                encryption = mapped

            elif category == "integrity":
                integrity = mapped

            elif category == "prf":
                prf = mapped

            elif category == "dh":
                dh_group = mapped

    findings = []

    # ========================================================
    # Score components
    # ========================================================

    score = 0
    score_max = 0

    # ========================================================
    # Encryption
    # ========================================================

    score_max += 25

    if encryption is None:

        findings.append(
            _finding(
                "UNKNOWN",
                "Encryption",
                "Encryption algorithm could not be determined",
                None,
                (
                    "The available IKE negotiation data did not "
                    "provide a decodable encryption transform."
                ),
                (
                    "Capture the IKE_SA_INIT negotiation and "
                    "inspect the negotiated encryption transform."
                ),
            )
        )

    elif _is_unknown_transform(encryption):

        findings.append(
            _finding(
                "UNKNOWN",
                "Encryption",
                "Encryption algorithm could not be identified",
                encryption,
                (
                    "An encryption transform was observed, but "
                    "its identifier is not recognized by the "
                    "current mapping rules."
                ),
                (
                    "Extend the IKEv2 encryption transform "
                    "mapping table."
                ),
            )
        )

    elif encryption.get("strength") == "weak":

        findings.append(
            _finding(
                "HIGH",
                "Encryption",
                "Weak encryption algorithm detected",
                {
                    "algorithm": encryption.get("name"),
                    "transform_id": encryption.get("transform_id"),
                    "key_length": encryption.get("key_length"),
                },
                (
                    "The negotiated IKE proposal contains an "
                    "encryption algorithm classified as weak "
                    "by the current security rules."
                ),
                (
                    "Use a modern encryption algorithm with "
                    "an appropriate key length."
                ),
            )
        )

    else:

        score += 25

        is_aead = encryption.get(
            "authenticated_encryption",
            False,
        )

        findings.append(
            _finding(
                "INFO",
                "Encryption",
                (
                    "Modern authenticated encryption detected"
                    if is_aead
                    else
                    "Recognized encryption algorithm detected"
                ),
                {
                    "algorithm": encryption.get("name"),
                    "transform_id": encryption.get("transform_id"),
                    "key_length": encryption.get("key_length"),
                    "authenticated_encryption": is_aead,
                },
                encryption.get(
                    "security_notes",
                    "A recognized encryption algorithm was observed.",
                ),
                (
                    "Continue using the authenticated-encryption "
                    "configuration."
                    if is_aead
                    else
                    "Continue using the recognized encryption "
                    "algorithm."
                ),
            )
        )

    # ========================================================
    # Integrity
    # ========================================================

    score_max += 15

    if (
        encryption
        and encryption.get("authenticated_encryption")
    ):

        # AES-GCM / other AEAD does not require a separate
        # integrity transform.

        integrity = None

        score += 15

        findings.append(
            _finding(
                "INFO",
                "Integrity",
                "Integrity provided by authenticated encryption",
                {
                    "encryption_algorithm": encryption.get("name"),
                    "authenticated_encryption": True,
                    "separate_integrity_transform": False,
                },
                (
                    "The negotiated encryption algorithm provides "
                    "authenticated encryption. Therefore, a "
                    "separate integrity transform is not required "
                    "for the encrypted payload."
                ),
                (
                    "Continue using the authenticated-encryption "
                    "configuration."
                ),
            )
        )

    elif integrity is None:

        findings.append(
            _finding(
                "UNKNOWN",
                "Integrity",
                "Integrity algorithm could not be determined",
                None,
                (
                    "The available IKE negotiation data did not "
                    "provide a decodable integrity transform."
                ),
                (
                    "Capture the IKE Security Association "
                    "negotiation and inspect the negotiated "
                    "integrity mechanism."
                ),
            )
        )

    elif _is_unknown_transform(integrity):

        findings.append(
            _finding(
                "UNKNOWN",
                "Integrity",
                "Integrity algorithm could not be identified",
                integrity,
                (
                    "An integrity transform was observed, but "
                    "its identifier is not recognized."
                ),
                (
                    "Extend the IKEv2 integrity transform "
                    "mapping table."
                ),
            )
        )

    elif integrity.get("strength") == "weak":

        findings.append(
            _finding(
                "HIGH",
                "Integrity",
                "Weak integrity algorithm detected",
                integrity,
                (
                    "The negotiated integrity algorithm is "
                    "classified as weak by the current rules."
                ),
                (
                    "Use a stronger integrity mechanism."
                ),
            )
        )

    else:

        score += 15

        findings.append(
            _finding(
                "INFO",
                "Integrity",
                "Recognized integrity algorithm detected",
                {
                    "algorithm": integrity.get("name"),
                    "transform_id": integrity.get("transform_id"),
                },
                integrity.get(
                    "security_notes",
                    "A recognized integrity mechanism was observed.",
                ),
                (
                    "Continue using the recognized integrity "
                    "mechanism."
                ),
            )
        )

    # ========================================================
    # PRF
    # ========================================================

    score_max += 15

    if prf is None:

        findings.append(
            _finding(
                "UNKNOWN",
                "PRF",
                "Pseudo-random function could not be determined",
                None,
                (
                    "The available IKE negotiation data did not "
                    "provide a decodable PRF."
                ),
                (
                    "Capture the IKE_SA_INIT negotiation and "
                    "inspect the negotiated PRF."
                ),
            )
        )

    elif _is_unknown_transform(prf):

        findings.append(
            _finding(
                "UNKNOWN",
                "PRF",
                "Pseudo-random function could not be identified",
                prf,
                (
                    "A PRF transform was observed, but its "
                    "identifier is not recognized."
                ),
                (
                    "Extend the IKEv2 PRF transform mapping table."
                ),
            )
        )

    elif prf.get("strength") == "weak":

        findings.append(
            _finding(
                "HIGH",
                "PRF",
                "Weak pseudo-random function detected",
                {
                    "algorithm": prf.get("name"),
                    "transform_id": prf.get("transform_id"),
                },
                (
                    "The negotiated PRF is classified as weak "
                    "by the current security rules."
                ),
                (
                    "Use a modern cryptographic PRF."
                ),
            )
        )

    else:

        score += 15

        findings.append(
            _finding(
                "INFO",
                "PRF",
                "Modern pseudo-random function detected",
                {
                    "algorithm": prf.get("name"),
                    "transform_id": prf.get("transform_id"),
                },
                prf.get(
                    "security_notes",
                    "A recognized PRF was observed.",
                ),
                (
                    "Continue using the recognized PRF."
                ),
            )
        )

    # ========================================================
    # Diffie-Hellman
    # ========================================================

    score_max += 15

    if dh_group is None:

        findings.append(
            _finding(
                "UNKNOWN",
                "Key Exchange",
                "Diffie-Hellman group could not be determined",
                None,
                (
                    "A Diffie-Hellman group could not be "
                    "identified from the available IKE negotiation."
                ),
                (
                    "Capture the IKE key-exchange negotiation."
                ),
            )
        )

    elif _is_unknown_transform(dh_group):

        findings.append(
            _finding(
                "UNKNOWN",
                "Key Exchange",
                "Diffie-Hellman group could not be identified",
                dh_group,
                (
                    "A Diffie-Hellman transform was observed, "
                    "but its identifier is not recognized."
                ),
                (
                    "Extend the Diffie-Hellman group mapping table."
                ),
            )
        )

    elif dh_group.get("strength") == "weak":

        findings.append(
            _finding(
                "HIGH",
                "Key Exchange",
                "Weak Diffie-Hellman group detected",
                {
                    "group": dh_group.get("transform_id"),
                    "name": dh_group.get("name"),
                },
                (
                    "The negotiated Diffie-Hellman group is "
                    "classified as weak by the current rules."
                ),
                (
                    "Use a stronger supported Diffie-Hellman group."
                ),
            )
        )

    else:

        score += 15

        findings.append(
            _finding(
                "INFO",
                "Key Exchange",
                "Modern Diffie-Hellman group detected",
                {
                    "group": dh_group.get("transform_id"),
                    "name": dh_group.get("name"),
                },
                dh_group.get(
                    "security_notes",
                    "A recognized Diffie-Hellman group was observed.",
                ),
                (
                    "Continue using the recognized group and "
                    "verify organizational security requirements."
                ),
            )
        )

    # ========================================================
    # Child SA / PFS
    # ========================================================

    child_sa = ike_analysis.get("child_sa") or {}

    create_child_sa_detected = child_sa.get(
        "create_child_sa_detected",
        False,
    )

    child_sa_dh_groups = child_sa.get(
        "child_sa_dh_groups",
        [],
    )

    pfs_status = child_sa.get(
        "pfs_status",
        "not_observed",
    )

    pfs_evidence = child_sa.get(
        "pfs_evidence",
        [],
    )

    if pfs_status == "enabled":

        findings.append(
            _finding(
                "INFO",
                "Perfect Forward Secrecy",
                "Perfect Forward Secrecy detected",
                {
                    "status": "enabled",
                    "child_sa_dh_groups": child_sa_dh_groups,
                    "evidence": pfs_evidence,
                },
                (
                    "A Diffie-Hellman group was observed in the "
                    "Child SA negotiation, providing evidence "
                    "that PFS is being used."
                ),
                (
                    "Continue using PFS and verify that the "
                    "selected group satisfies security policy."
                ),
            )
        )

    elif pfs_status in (
        "disabled",
        "not_enabled",
    ):

        findings.append(
            _finding(
                "MEDIUM",
                "Perfect Forward Secrecy",
                "Perfect Forward Secrecy not observed",
                {
                    "status": pfs_status,
                    "create_child_sa_detected": create_child_sa_detected,
                    "child_sa_dh_groups": child_sa_dh_groups,
                },
                (
                    "The analyzed Child SA negotiation did not "
                    "contain evidence of a separate Diffie-Hellman "
                    "exchange for PFS."
                ),
                (
                    "Review the VPN configuration and enable "
                    "PFS if required by the security policy."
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
                    "create_child_sa_detected": create_child_sa_detected,
                    "child_sa_dh_groups": child_sa_dh_groups,
                    "evidence": pfs_evidence,
                },
                (
                    "The capture does not contain enough "
                    "Child SA negotiation evidence to determine "
                    "whether PFS is enabled."
                ),
                (
                    "Capture CHILD_SA / CREATE_CHILD_SA "
                    "negotiation containing the negotiated "
                    "Diffie-Hellman group."
                ),
            )
        )

    # ========================================================
    # SA Lifetime
    # ========================================================

    findings.append(
        _finding(
            "INFO",
            "SA Lifetime",
            "SA lifetime could not be determined",
            {
                "status": "not_determined",
            },
            (
                "The available packet capture does not expose "
                "enough information to determine the configured "
                "Security Association lifetime."
            ),
            (
                "Inspect VPN configuration or additional IKE "
                "rekey exchanges."
            ),
        )
    )

    # ========================================================
    # Replay Protection
    # ========================================================

    replay_analysis = _esp_replay_evidence(
        esp_analysis
    )

    if replay_analysis["status"] == "partially_observed":

        findings.append(
            _finding(
                "INFO",
                "Replay Protection",
                "ESP sequence-number behavior observed",
                replay_analysis,
                (
                    "ESP sequence numbers increased for the "
                    "observed Security Associations. This "
                    "provides partial evidence of normal "
                    "sequence-number handling, but does not "
                    "prove the complete replay-protection "
                    "configuration."
                ),
                (
                    "Verify replay-window configuration at "
                    "the VPN endpoint when configuration "
                    "information is available."
                ),
            )
        )

    elif replay_analysis["status"] == "anomalous":

        findings.append(
            _finding(
                "HIGH",
                "Replay Protection",
                "Anomalous ESP sequence-number behavior detected",
                replay_analysis,
                (
                    "The captured ESP traffic contains a "
                    "duplicate or non-increasing sequence "
                    "number."
                ),
                (
                    "Investigate possible replay, packet "
                    "reordering, capture artifacts, or "
                    "replay-window behavior."
                ),
            )
        )

    else:

        findings.append(
            _finding(
                "INFO",
                "Replay Protection",
                "Replay protection could not be determined",
                replay_analysis,
                (
                    "The capture does not provide sufficient "
                    "evidence to verify the complete replay-"
                    "protection configuration."
                ),
                (
                    "Analyze ESP sequence numbers together "
                    "with VPN endpoint configuration."
                ),
            )
        )

    # ========================================================
    # IPsec Mode
    # ========================================================

    findings.append(
        _finding(
            "INFO",
            "IPsec Mode",
            "Tunnel/Transport mode could not be determined",
            {
                "status": "not_determined",
            },
            (
                "The available encrypted ESP traffic does not "
                "provide sufficient information to conclusively "
                "determine the negotiated IPsec mode."
            ),
            (
                "Inspect ESP packet structure and available "
                "IPsec configuration information."
            ),
        )
    )

    # ========================================================
    # Determine Assessment Status
    # ========================================================

    undetermined_parameters = [
        {
            "parameter": "PFS",
            "status": (
                "determined"
                if pfs_status in ("enabled", "disabled", "not_enabled")
                else "not_determined"
            ),
        },
        {
            "parameter": "SA lifetime",
            "status": "not_determined",
        },
        {
            "parameter": "Replay protection",
            "status": replay_analysis.get("status"),
        },
        {
            "parameter": "Tunnel/Transport mode",
            "status": "not_determined",
        },
    ]

    status = "determined"

    for parameter in undetermined_parameters:

        if parameter["status"] in (
            "not_determined",
            "not_observed",
            "partially_observed",
        ):
            status = "partially_determined"
            break

    # ========================================================
    # Security Score
    # ========================================================

    if score_max > 0:
        security_score = round(
            (score / score_max) * 100,
            1,
        )
    else:
        security_score = 0

    if security_score >= 90:
        score_label = "Strong"
    elif security_score >= 75:
        score_label = "Good"
    elif security_score >= 50:
        score_label = "Needs Review"
    else:
        score_label = "Weak"

    # ========================================================
    # Return
    # ========================================================

    return {
        "status": status,

        "security_score": security_score,

        "score_label": score_label,

        "score_breakdown": {
            "encryption": {
                "score": 25 if encryption and not _is_unknown_transform(encryption)
                and encryption.get("strength") != "weak" else 0,
                "maximum": 25,
            },

            "integrity": {
                "score": 15 if (
                    encryption
                    and encryption.get("authenticated_encryption")
                ) or (
                    integrity
                    and not _is_unknown_transform(integrity)
                    and integrity.get("strength") != "weak"
                ) else 0,
                "maximum": 15,
            },

            "prf": {
                "score": 15 if (
                    prf
                    and not _is_unknown_transform(prf)
                    and prf.get("strength") != "weak"
                ) else 0,
                "maximum": 15,
            },

            "key_exchange": {
                "score": 15 if (
                    dh_group
                    and not _is_unknown_transform(dh_group)
                    and dh_group.get("strength") != "weak"
                ) else 0,
                "maximum": 15,
            },

            "observable_configuration": {
                "score": 30,
                "maximum": 30,
                "note": (
                    "Reserved for additional observable "
                    "parameters such as PFS, SA lifetime, "
                    "replay protection and IPsec mode. "
                    "These are not awarded in the base score "
                    "until sufficient packet evidence exists."
                ),
            },
        },

        "proposals_analyzed": len(unique_proposals),

        "encryption": encryption,

        "integrity": integrity,

        "prf": prf,

        "dh_group": dh_group,

        "mapped_transforms": mapped_transforms,

        "undetermined_parameters": undetermined_parameters,

        "replay_analysis": replay_analysis,

        "findings": findings,
    }