"""
IKEv2 security rules and transform mappings (IANA IKEv2 parameters).

IKEv2 transform types:
    1 = Encryption (ENCR)     2 = PRF     3 = Integrity (INTEG)
    4 = Diffie-Hellman group  5 = Extended Sequence Numbers (ESN)

Strength vocabulary (used by the scorer):
    "modern"  - acceptable today
    "legacy"  - still works but is outdated / not recommended
    "weak"    - considered broken or too small (e.g. 3DES, DH group 1/2/5)
    "informational" - not a security strength (ESN)
    "undetermined"  - transform ID not in the knowledge base

An optional "risk" overrides the default severity for the strength
(weak -> HIGH, legacy -> LOW).

References: RFC 7296, RFC 8221, RFC 8247, NIST SP 800-77r1.
"""


def _e(name, strength, notes, aead=False, risk=None):
    entry = {
        "name": name,
        "status": "recognized",
        "strength": strength,
        "security_notes": notes,
    }
    if aead:
        entry["authenticated_encryption"] = True
    if risk:
        entry["risk"] = risk
    return entry


# ------------------------------------------------------------
# Type 1: Encryption
# ------------------------------------------------------------
ENCRYPTION_ALGORITHMS = {
    1: _e("DES-IV64", "weak", "DES has a 56-bit key and is broken."),
    2: _e("DES", "weak", "DES has a 56-bit key and is broken."),
    3: _e("3DES", "weak",
          "3DES uses 64-bit blocks and is vulnerable to Sweet32."),
    4: _e("RC5", "weak", "RC5 is obsolete for IPsec."),
    5: _e("IDEA", "weak", "IDEA is obsolete for IPsec."),
    6: _e("CAST", "weak", "CAST is obsolete for IPsec."),
    7: _e("Blowfish", "weak",
          "Blowfish uses 64-bit blocks (Sweet32) and is obsolete."),
    11: _e("NULL", "weak", "NULL encryption provides no confidentiality."),
    12: _e("AES-CBC", "modern",
           "AES-CBC is acceptable but needs a separate integrity algorithm."),
    13: _e("AES-CTR", "modern",
           "AES-CTR is acceptable but needs a separate integrity algorithm."),
    14: _e("AES-CCM-8", "legacy",
           "AES-CCM with an 8-byte tag; a short ICV is not recommended.",
           aead=True),
    15: _e("AES-CCM-12", "modern",
           "AES-CCM is an authenticated-encryption algorithm.", aead=True),
    16: _e("AES-CCM-16", "modern",
           "AES-CCM is an authenticated-encryption algorithm.", aead=True),
    18: _e("AES-GCM-8", "legacy",
           "AES-GCM with an 8-byte tag; a short ICV is not recommended.",
           aead=True),
    19: _e("AES-GCM-12", "modern",
           "AES-GCM provides authenticated encryption.", aead=True),
    20: _e("AES-GCM-16", "modern",
           "AES-GCM provides authenticated encryption, combining "
           "confidentiality and integrity protection.", aead=True),
    23: _e("Camellia-CBC", "modern",
           "Camellia-CBC is acceptable but needs a separate integrity "
           "algorithm."),
    28: _e("ChaCha20-Poly1305", "modern",
           "ChaCha20-Poly1305 provides authenticated encryption.", aead=True),
}

# ------------------------------------------------------------
# Type 2: PRF
# ------------------------------------------------------------
PRF_ALGORITHMS = {
    1: _e("PRF-HMAC-MD5", "legacy", "HMAC-MD5 is a legacy PRF.",
          risk="MEDIUM"),
    2: _e("PRF-HMAC-SHA1", "legacy", "HMAC-SHA1 is a legacy PRF."),
    3: _e("PRF-HMAC-TIGER", "weak", "Tiger is obsolete."),
    4: _e("PRF-AES128-XCBC", "modern", "AES-XCBC is an acceptable PRF."),
    5: _e("PRF-HMAC-SHA2-256", "modern", "HMAC-SHA2-256 is a modern PRF."),
    6: _e("PRF-HMAC-SHA2-384", "modern", "HMAC-SHA2-384 is a modern PRF."),
    7: _e("PRF-HMAC-SHA2-512", "modern", "HMAC-SHA2-512 is a modern PRF."),
    8: _e("PRF-AES128-CMAC", "modern", "AES-CMAC is an acceptable PRF."),
}

# ------------------------------------------------------------
# Type 3: Integrity  (NOTE: SHA-2 variants are IDs 12/13/14)
# ------------------------------------------------------------
INTEGRITY_ALGORITHMS = {
    1: _e("HMAC-MD5-96", "legacy",
          "MD5 is a legacy hash and should not be used.", risk="MEDIUM"),
    2: _e("HMAC-SHA1-96", "legacy",
          "SHA-1 is a legacy hash. Prefer a SHA-2 based algorithm."),
    3: _e("DES-MAC", "weak", "DES-MAC is broken."),
    4: _e("KPDK-MD5", "weak", "KPDK-MD5 is obsolete."),
    5: _e("AES-XCBC-96", "modern", "AES-XCBC provides integrity protection."),
    6: _e("HMAC-MD5-128", "legacy",
          "MD5 is a legacy hash and should not be used.", risk="MEDIUM"),
    7: _e("HMAC-SHA1-160", "legacy",
          "SHA-1 is a legacy hash. Prefer a SHA-2 based algorithm."),
    8: _e("AES-CMAC-96", "modern", "AES-CMAC provides integrity protection."),
    9: _e("AES-128-GMAC", "modern", "GMAC provides integrity protection."),
    10: _e("AES-192-GMAC", "modern", "GMAC provides integrity protection."),
    11: _e("AES-256-GMAC", "modern", "GMAC provides integrity protection."),
    12: _e("HMAC-SHA2-256-128", "modern",
           "HMAC-SHA2-256 provides integrity protection."),
    13: _e("HMAC-SHA2-384-192", "modern",
           "HMAC-SHA2-384 provides integrity protection."),
    14: _e("HMAC-SHA2-512-256", "modern",
           "HMAC-SHA2-512 provides integrity protection."),
}

# ------------------------------------------------------------
# Type 4: Diffie-Hellman groups
# ------------------------------------------------------------
DH_GROUPS = {
    1: _e("MODP-768", "weak", "768-bit MODP is breakable (Logjam class)."),
    2: _e("MODP-1024", "weak", "1024-bit MODP is weak (Logjam class)."),
    5: _e("MODP-1536", "weak", "1536-bit MODP is below modern guidance."),
    14: _e("MODP-2048", "modern", "MODP-2048 is the modern minimum."),
    15: _e("MODP-3072", "modern", "MODP-3072 is a strong MODP group."),
    16: _e("MODP-4096", "modern", "MODP-4096 is a strong MODP group."),
    17: _e("MODP-6144", "modern", "MODP-6144 is a strong MODP group."),
    18: _e("MODP-8192", "modern", "MODP-8192 is a strong MODP group."),
    19: _e("ECP-256", "modern", "NIST P-256 elliptic-curve group."),
    20: _e("ECP-384", "modern", "NIST P-384 elliptic-curve group."),
    21: _e("ECP-521", "modern", "NIST P-521 elliptic-curve group."),
    22: _e("MODP-1024-160", "weak",
           "1024-bit MODP with a 160-bit subgroup is weak."),
    23: _e("MODP-2048-224", "legacy",
           "2048-bit MODP with a 224-bit subgroup is not recommended."),
    24: _e("MODP-2048-256", "legacy",
           "2048-bit MODP with a 256-bit subgroup is not recommended."),
    25: _e("ECP-192", "legacy", "192-bit curve is below modern guidance."),
    26: _e("ECP-224", "legacy", "224-bit curve is below modern guidance."),
    27: _e("Brainpool-224", "legacy", "224-bit curve is below guidance."),
    28: _e("Brainpool-256", "modern", "Brainpool P-256 elliptic curve."),
    29: _e("Brainpool-384", "modern", "Brainpool P-384 elliptic curve."),
    30: _e("Brainpool-512", "modern", "Brainpool P-512 elliptic curve."),
    31: _e("Curve25519", "modern", "Curve25519 elliptic-curve group."),
    32: _e("Curve448", "modern", "Curve448 elliptic-curve group."),
}


def unknown_transform(transform_type, transform_id, key_length,
                      category, category_name):
    """Consistent representation for an unrecognised transform."""
    return {
        "transform_type": transform_type,
        "transform_id": transform_id,
        "key_length": key_length,
        "category": category,
        "name": f"Unknown {category_name} ({transform_id})",
        "status": "unknown",
        "strength": "undetermined",
        "security_notes": (
            f"The analyzer detected transform ID {transform_id}, but the "
            f"knowledge base has no mapping for this "
            f"{category_name.lower()} transform."
        ),
    }


def _map(transform, table, category, category_name):
    transform_type = transform.get("transform_type")
    transform_id = transform.get("transform_id")
    key_length = transform.get("key_length")

    entry = table.get(transform_id)
    if entry is None:
        return unknown_transform(transform_type, transform_id, key_length,
                                 category, category_name)

    result = {
        "transform_type": transform_type,
        "transform_id": transform_id,
        "key_length": key_length,
        "category": category,
        **entry,
    }

    # AES key sizes below 128 bits are never acceptable
    if category == "encryption" and key_length and key_length < 128 \
            and transform_id in (12, 13, 14, 15, 16, 18, 19, 20):
        result["strength"] = "weak"
        result["security_notes"] = (
            f"Key length {key_length} is below 128 bits."
        )

    return result


def map_encryption(transform):
    return _map(transform, ENCRYPTION_ALGORITHMS, "encryption", "Encryption")


def map_prf(transform):
    return _map(transform, PRF_ALGORITHMS, "prf", "PRF")


def map_integrity(transform):
    return _map(transform, INTEGRITY_ALGORITHMS, "integrity", "Integrity")


def map_dh_group(transform):
    return _map(transform, DH_GROUPS, "dh", "DH Group")


def map_transform(transform):
    """Convert a raw IKEv2 transform dict into a normalised representation."""

    if not isinstance(transform, dict):
        return {
            "transform_type": None,
            "transform_id": None,
            "key_length": None,
            "category": "unknown",
            "name": "Invalid Transform",
            "status": "unknown",
            "strength": "undetermined",
            "security_notes": "The transform data could not be parsed.",
        }

    transform_type = transform.get("transform_type")

    if transform_type == 1:
        return map_encryption(transform)
    if transform_type == 2:
        return map_prf(transform)
    if transform_type == 3:
        return map_integrity(transform)
    if transform_type == 4:
        return map_dh_group(transform)

    if transform_type == 5:
        transform_id = transform.get("transform_id")
        names = {0: "No Extended Sequence Numbers",
                 1: "Extended Sequence Numbers"}
        return {
            "transform_type": transform_type,
            "transform_id": transform_id,
            "key_length": transform.get("key_length"),
            "category": "esn",
            "name": names.get(transform_id, f"Unknown ESN ({transform_id})"),
            "status": "recognized" if transform_id in names else "unknown",
            "strength": "informational",
            "security_notes": (
                "ESN controls whether 64-bit extended sequence numbers "
                "are used by the IPsec SA."
            ),
        }

    return {
        "transform_type": transform_type,
        "transform_id": transform.get("transform_id"),
        "key_length": transform.get("key_length"),
        "category": "other",
        "name": "Unknown",
        "status": "unknown",
        "strength": "undetermined",
        "security_notes": (
            "The transform type is not handled by the knowledge base."
        ),
    }


def map_transforms(transforms):
    return [map_transform(t) for t in (transforms or [])
            if isinstance(t, dict)]


def get_transform_strength(transform):
    if not isinstance(transform, dict):
        return "undetermined"
    return transform.get("strength", "undetermined")


def is_legacy_transform(transform):
    return get_transform_strength(transform) == "legacy"


def is_unknown_transform(transform):
    if not isinstance(transform, dict):
        return True
    return transform.get("status") == "unknown"


def summarize_transforms(transforms):
    summary = {"total": 0, "recognized": 0, "legacy": 0, "weak": 0,
               "unknown": 0, "modern": 0, "undetermined": 0}

    for transform in map_transforms(transforms):
        summary["total"] += 1
        status = transform.get("status")
        strength = transform.get("strength")

        if status == "recognized":
            summary["recognized"] += 1
        if status == "unknown":
            summary["unknown"] += 1
        if strength in ("legacy", "weak", "modern", "undetermined"):
            summary[strength] += 1

    return summary
