def generate_findings(security_assessment):
    """
    Generate structured, explainable security findings
    from the IPsec/IKE security assessment.

    The rules are intentionally evidence-based:
    - HIGH: clearly weak/insecure algorithm detected
    - MEDIUM: potentially undesirable configuration detected
    - INFO: parameter could not be determined from the capture
    - UNKNOWN: required information could not be decoded
    """

    findings = []

    encryption = security_assessment.get("encryption")
    integrity = security_assessment.get("integrity")
    dh_group = security_assessment.get("dh_group")

    # ============================================================
    # 1. ENCRYPTION
    # ============================================================

    if encryption is None:

        findings.append({
            "severity": "UNKNOWN",
            "category": "Encryption",
            "title": "Encryption algorithm could not be determined",
            "evidence": None,
            "explanation": (
                "The captured IKE negotiation did not provide "
                "a decodable encryption transform."
            ),
            "recommendation": (
                "Verify that the IKE Security Association "
                "negotiation is present in the capture."
            )
        })

    else:

        encryption_name = encryption.get("name", "Unknown")
        transform_id = encryption.get("transform_id")

        weak_encryption = {
            "DES",
            "3DES",
            "DES-CBC",
            "3DES-CBC",
            "AES-CBC-128"
        }

        if encryption_name in weak_encryption:

            findings.append({
                "severity": "HIGH",
                "category": "Encryption",
                "title": "Weak or outdated encryption algorithm detected",
                "evidence": {
                    "algorithm": encryption_name,
                    "transform_id": transform_id,
                    "key_length": encryption.get("key_length")
                },
                "explanation": (
                    f"The IKE proposal uses {encryption_name}, "
                    "which is considered weaker or less preferred "
                    "than modern authenticated-encryption algorithms."
                ),
                "recommendation": (
                    "Review the VPN configuration and prefer a "
                    "modern authenticated-encryption algorithm such "
                    "as AES-GCM where supported."
                )
            })

        elif encryption_name == "AES-GCM":

            findings.append({
                "severity": "INFO",
                "category": "Encryption",
                "title": "Modern authenticated encryption detected",
                "evidence": {
                    "algorithm": encryption_name,
                    "transform_id": transform_id,
                    "key_length": encryption.get("key_length")
                },
                "explanation": (
                    "AES-GCM provides confidentiality and "
                    "authenticated encryption for the negotiated VPN."
                ),
                "recommendation": (
                    "Continue using a modern authenticated-encryption "
                    "configuration and review the remaining VPN parameters."
                )
            })

    # ============================================================
    # 2. INTEGRITY
    # ============================================================

    if integrity is None:

        findings.append({
            "severity": "UNKNOWN",
            "category": "Integrity",
            "title": "Integrity algorithm could not be determined",
            "evidence": None,
            "explanation": (
                "The available IKE negotiation data did not provide "
                "a decodable integrity transform."
            ),
            "recommendation": (
                "Capture the IKE Security Association negotiation "
                "and inspect the negotiated integrity mechanism."
            )
        })

    else:

        integrity_name = integrity.get("name", "Unknown")
        transform_id = integrity.get("transform_id")

        weak_integrity = {
            "HMAC-MD5-96",
            "HMAC-SHA1-96"
        }

        if integrity_name in weak_integrity:

            findings.append({
                "severity": "HIGH",
                "category": "Integrity",
                "title": "Weak integrity algorithm detected",
                "evidence": {
                    "algorithm": integrity_name,
                    "transform_id": transform_id
                },
                "explanation": (
                    f"The IKE proposal contains {integrity_name} "
                    "as its integrity mechanism."
                ),
                "recommendation": (
                    "Review the VPN configuration and prefer a "
                    "modern integrity mechanism such as SHA-2."
                )
            })

        elif integrity_name.startswith("HMAC-SHA2"):

            findings.append({
                "severity": "INFO",
                "category": "Integrity",
                "title": "Modern integrity algorithm detected",
                "evidence": {
                    "algorithm": integrity_name,
                    "transform_id": transform_id
                },
                "explanation": (
                    "The negotiated integrity mechanism uses "
                    "the SHA-2 family."
                ),
                "recommendation": (
                    "Continue monitoring the remaining VPN "
                    "security parameters."
                )
            })

    # ============================================================
    # 3. DIFFIE-HELLMAN / KEY EXCHANGE
    # ============================================================

    if dh_group is None:

        findings.append({
            "severity": "UNKNOWN",
            "category": "Key Exchange",
            "title": "Diffie-Hellman group could not be determined",
            "evidence": None,
            "explanation": (
                "A Diffie-Hellman group could not be identified "
                "from the available IKE negotiation."
            ),
            "recommendation": (
                "Capture the IKE key-exchange negotiation "
                "for a more complete assessment."
            )
        })

    else:

        dh_name = dh_group.get("name", "Unknown")
        dh_id = dh_group.get("transform_id")

        weak_dh = {
            "MODP-768",
            "MODP-1024",
            "MODP-1536"
        }

        if dh_name in weak_dh:

            findings.append({
                "severity": "HIGH",
                "category": "Key Exchange",
                "title": "Weak Diffie-Hellman group detected",
                "evidence": {
                    "group": dh_id,
                    "name": dh_name
                },
                "explanation": (
                    f"The IKE proposal uses {dh_name}, "
                    "which is classified as weak by the current "
                    "assessment rules."
                ),
                "recommendation": (
                    "Review the VPN configuration and use a "
                    "stronger supported Diffie-Hellman group."
                )
            })

        elif dh_name.startswith("ECP-"):

            findings.append({
                "severity": "INFO",
                "category": "Key Exchange",
                "title": "Elliptic-curve Diffie-Hellman group detected",
                "evidence": {
                    "group": dh_id,
                    "name": dh_name
                },
                "explanation": (
                    f"The VPN negotiation uses {dh_name} "
                    "for key exchange."
                ),
                "recommendation": (
                    "Verify that the selected group satisfies "
                    "the organization's security policy."
                )
            })

    # ============================================================
    # 4. PFS
    # ============================================================

    pfs_status = security_assessment.get("pfs")

    if pfs_status is None:

        findings.append({
            "severity": "INFO",
            "category": "Perfect Forward Secrecy",
            "title": "PFS could not be determined",
            "evidence": {
                "status": "not_determined"
            },
            "explanation": (
                "The current capture does not provide enough "
                "evidence to determine whether Perfect Forward "
                "Secrecy is enabled for the Child SA."
            ),
            "recommendation": (
                "Inspect the CHILD_SA / CREATE_CHILD_SA negotiation "
                "for a negotiated Diffie-Hellman group."
            )
        })

    elif pfs_status is False:

        findings.append({
            "severity": "MEDIUM",
            "category": "Perfect Forward Secrecy",
            "title": "PFS appears to be disabled",
            "evidence": {
                "pfs": False
            },
            "explanation": (
                "The analyzer found evidence indicating that "
                "an additional Diffie-Hellman exchange was not "
                "negotiated for the Child SA."
            ),
            "recommendation": (
                "Review the VPN policy and consider enabling "
                "PFS where required."
            )
        })

    elif pfs_status is True:

        findings.append({
            "severity": "INFO",
            "category": "Perfect Forward Secrecy",
            "title": "PFS detected",
            "evidence": {
                "pfs": True
            },
            "explanation": (
                "The capture contains evidence of a separate "
                "Diffie-Hellman exchange for the Child SA."
            ),
            "recommendation": (
                "Verify that the negotiated PFS group meets "
                "the organization's security requirements."
            )
        })

    # ============================================================
    # 5. SA LIFETIME
    # ============================================================

    sa_lifetime = security_assessment.get("sa_lifetime")

    if sa_lifetime is None:

        findings.append({
            "severity": "INFO",
            "category": "SA Lifetime",
            "title": "SA lifetime could not be determined",
            "evidence": {
                "status": "not_determined"
            },
            "explanation": (
                "The available packet capture does not expose "
                "enough information to determine the configured "
                "Security Association lifetime."
            ),
            "recommendation": (
                "Inspect VPN configuration or additional IKE "
                "rekey exchanges to determine the SA lifetime."
            )
        })

    # ============================================================
    # 6. REPLAY PROTECTION
    # ============================================================

    replay_protection = security_assessment.get("replay_protection")

    if replay_protection is None:

        findings.append({
            "severity": "INFO",
            "category": "Replay Protection",
            "title": "Replay protection could not be determined",
            "evidence": {
                "status": "not_determined"
            },
            "explanation": (
                "The capture does not provide sufficient evidence "
                "to determine whether replay protection is enabled."
            ),
            "recommendation": (
                "Analyze ESP sequence numbers and extended sequence "
                "number behavior, together with available VPN "
                "configuration information."
            )
        })

    elif replay_protection is False:

        findings.append({
            "severity": "HIGH",
            "category": "Replay Protection",
            "title": "Replay protection appears to be disabled",
            "evidence": {
                "replay_protection": False
            },
            "explanation": (
                "The analyzer found evidence suggesting that "
                "ESP replay protection is disabled."
            ),
            "recommendation": (
                "Review the IPsec configuration and enable "
                "anti-replay protection where supported."
            )
        })

    elif replay_protection is True:

        findings.append({
            "severity": "INFO",
            "category": "Replay Protection",
            "title": "Replay protection detected",
            "evidence": {
                "replay_protection": True
            },
            "explanation": (
                "ESP sequence-number behavior provides evidence "
                "consistent with replay protection."
            ),
            "recommendation": (
                "Continue monitoring ESP sequence numbers for "
                "anomalous or replay-like behavior."
            )
        })

    # ============================================================
    # 7. TUNNEL / TRANSPORT MODE
    # ============================================================

    tunnel_mode = security_assessment.get("tunnel_mode")

    if tunnel_mode is None:

        findings.append({
            "severity": "INFO",
            "category": "IPsec Mode",
            "title": "Tunnel/Transport mode could not be determined",
            "evidence": {
                "status": "not_determined"
            },
            "explanation": (
                "The encrypted ESP payload prevents the current "
                "analyzer from conclusively determining the "
                "negotiated IPsec mode from this capture."
            ),
            "recommendation": (
                "Inspect the ESP packet structure and available "
                "IPsec configuration information."
            )
        })

    elif tunnel_mode == "tunnel":

        findings.append({
            "severity": "INFO",
            "category": "IPsec Mode",
            "title": "Tunnel mode detected",
            "evidence": {
                "mode": "tunnel"
            },
            "explanation": (
                "The ESP traffic contains evidence consistent "
                "with IPsec tunnel mode."
            ),
            "recommendation": (
                "Verify that tunnel mode matches the intended "
                "VPN deployment architecture."
            )
        })

    elif tunnel_mode == "transport":

        findings.append({
            "severity": "INFO",
            "category": "IPsec Mode",
            "title": "Transport mode detected",
            "evidence": {
                "mode": "transport"
            },
            "explanation": (
                "The ESP traffic contains evidence consistent "
                "with IPsec transport mode."
            ),
            "recommendation": (
                "Verify that transport mode matches the intended "
                "VPN deployment architecture."
            )
        })

    # ============================================================
    # 8. UNKNOWN / UNDETERMINED PARAMETERS FROM ANALYZER
    # ============================================================

    already_reported = {
        "PFS",
        "SA lifetime",
        "Replay protection",
        "Tunnel/Transport mode"
    }

    for parameter in security_assessment.get(
        "undetermined_parameters", []
    ):

        parameter_name = parameter.get("parameter")
        status = parameter.get("status")

        if parameter_name in already_reported:
            continue

        findings.append({
            "severity": "INFO",
            "category": "Configuration Visibility",
            "title": f"{parameter_name} not determined",
            "evidence": {
                "status": status
            },
            "explanation": (
                f"The current analyzer cannot determine "
                f"{parameter_name} from this capture."
            ),
            "recommendation": (
                "Extend protocol and traffic analysis to collect "
                f"additional evidence for {parameter_name}."
            )
        })

    return findings