"""
IKEv2 Security Rules and Transform Mappings

This module converts raw IKEv2 transform information extracted
by the packet parser into normalized, human-readable security
information.

IKEv2 Transform Types:

    1 = Encryption Algorithm (ENCR)
    2 = Pseudo-Random Function (PRF)
    3 = Integrity Algorithm (INTEG)
    4 = Diffie-Hellman Group (D-H)
    5 = Extended Sequence Numbers (ESN)

The analyzer distinguishes between:
    - recognized
    - legacy
    - unknown
    - modern

IMPORTANT:
A recognized algorithm does not automatically mean the complete
VPN configuration is secure. Security also depends on protocol
version, proposal negotiation, PFS, SA lifetime, replay
protection, authentication, tunnel mode, and other configuration.
"""


# ============================================================
# Encryption Algorithms
# ============================================================

ENCRYPTION_ALGORITHMS = {

    # AES-CBC
    12: {
        "name": "AES-CBC",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "AES-CBC is a recognized encryption algorithm. "
            "It requires appropriate integrity protection."
        ),
    },

    # AES-CTR
    13: {
        "name": "AES-CTR",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "AES-CTR is a recognized encryption algorithm. "
            "It requires appropriate integrity protection."
        ),
    },

    # AES-CCM
    14: {
        "name": "AES-CCM",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "AES-CCM is an authenticated-encryption algorithm "
            "providing confidentiality and integrity."
        ),
    },

    # AES-GCM
    20: {
        "name": "AES-GCM",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "AES-GCM provides authenticated encryption, combining "
            "confidentiality and integrity protection."
        ),
    },
}


# ============================================================
# PRF Algorithms
#
# IMPORTANT:
# IKEv2 Transform Type 2 = PRF
# ============================================================

PRF_ALGORITHMS = {

    # PRF-HMAC-MD5
    1: {
        "name": "PRF-HMAC-MD5",
        "status": "recognized",
        "strength": "legacy",
        "security_notes": (
            "HMAC-MD5 is a legacy pseudo-random function."
        ),
    },

    # PRF-HMAC-SHA1
    2: {
        "name": "PRF-HMAC-SHA1",
        "status": "recognized",
        "strength": "legacy",
        "security_notes": (
            "HMAC-SHA1 is a legacy pseudo-random function."
        ),
    },

    # PRF-HMAC-SHA2-256
    5: {
        "name": "PRF-HMAC-SHA2-256",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "HMAC-SHA2-256 is a modern pseudo-random function."
        ),
    },

    # PRF-HMAC-SHA2-384
    6: {
        "name": "PRF-HMAC-SHA2-384",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "HMAC-SHA2-384 is a modern pseudo-random function."
        ),
    },

    # PRF-HMAC-SHA2-512
    7: {
        "name": "PRF-HMAC-SHA2-512",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "HMAC-SHA2-512 is a modern pseudo-random function."
        ),
    },
}


# ============================================================
# Integrity Algorithms
#
# IMPORTANT:
# IKEv2 Transform Type 3 = Integrity
# ============================================================

INTEGRITY_ALGORITHMS = {

    # HMAC-MD5-96
    1: {
        "name": "HMAC-MD5-96",
        "status": "recognized",
        "strength": "legacy",
        "security_notes": (
            "MD5 is a legacy cryptographic hash and should be "
            "treated as a legacy configuration."
        ),
    },

    # HMAC-SHA1-96
    2: {
        "name": "HMAC-SHA1-96",
        "status": "recognized",
        "strength": "legacy",
        "security_notes": (
            "SHA-1 is a legacy cryptographic hash. "
            "Consider a modern SHA-2 based integrity algorithm "
            "where supported."
        ),
    },

    # HMAC-SHA2-256-128
    5: {
        "name": "HMAC-SHA2-256-128",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "HMAC-SHA2-256 provides integrity protection."
        ),
    },

    # HMAC-SHA2-384-192
    6: {
        "name": "HMAC-SHA2-384-192",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "HMAC-SHA2-384 provides integrity protection."
        ),
    },

    # HMAC-SHA2-512-256
    7: {
        "name": "HMAC-SHA2-512-256",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "HMAC-SHA2-512 provides integrity protection."
        ),
    },
}


# ============================================================
# Diffie-Hellman Groups
# ============================================================

DH_GROUPS = {

    # Legacy MODP groups
    1: {
        "name": "MODP-768",
        "status": "recognized",
        "strength": "legacy",
        "security_notes": (
            "MODP-768 is a legacy Diffie-Hellman group."
        ),
    },

    2: {
        "name": "MODP-1024",
        "status": "recognized",
        "strength": "legacy",
        "security_notes": (
            "MODP-1024 is a legacy Diffie-Hellman group."
        ),
    },

    5: {
        "name": "MODP-1536",
        "status": "recognized",
        "strength": "legacy",
        "security_notes": (
            "MODP-1536 is an older Diffie-Hellman group."
        ),
    },

    # Modern MODP groups
    14: {
        "name": "MODP-2048",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "MODP-2048 is a recognized Diffie-Hellman group."
        ),
    },

    15: {
        "name": "MODP-3072",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "MODP-3072 is a recognized Diffie-Hellman group."
        ),
    },

    16: {
        "name": "MODP-4096",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "MODP-4096 is a recognized Diffie-Hellman group."
        ),
    },

    17: {
        "name": "MODP-6144",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "MODP-6144 is a recognized Diffie-Hellman group."
        ),
    },

    18: {
        "name": "MODP-8192",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "MODP-8192 is a recognized Diffie-Hellman group."
        ),
    },

    # Elliptic Curve groups
    19: {
        "name": "ECP-256",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "ECP-256 is a recognized elliptic-curve "
            "Diffie-Hellman group."
        ),
    },

    20: {
        "name": "ECP-384",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "ECP-384 is a recognized elliptic-curve "
            "Diffie-Hellman group."
        ),
    },

    21: {
        "name": "ECP-521",
        "status": "recognized",
        "strength": "modern",
        "security_notes": (
            "ECP-521 is a recognized elliptic-curve "
            "Diffie-Hellman group."
        ),
    },
}


# ============================================================
# Generic Unknown Transform
# ============================================================

def unknown_transform(
    transform_type,
    transform_id,
    key_length,
    category,
    category_name,
):
    """
    Create a consistent representation for an unrecognized
    transform.
    """

    return {
        "transform_type": transform_type,
        "transform_id": transform_id,
        "key_length": key_length,
        "category": category,
        "name": f"Unknown {category_name} ({transform_id})",
        "status": "unknown",
        "strength": "undetermined",
        "security_notes": (
            f"The analyzer detected transform ID {transform_id}, "
            f"but the current security knowledge base does not "
            f"contain a mapping for this {category_name.lower()} "
            "transform."
        ),
    }


# ============================================================
# Encryption Mapping
# ============================================================

def map_encryption(transform):

    transform_type = transform.get("transform_type")
    transform_id = transform.get("transform_id")
    key_length = transform.get("key_length")

    algorithm = ENCRYPTION_ALGORITHMS.get(transform_id)

    if algorithm is None:
        return unknown_transform(
            transform_type,
            transform_id,
            key_length,
            "encryption",
            "Encryption",
        )

    result = {
        "transform_type": transform_type,
        "transform_id": transform_id,
        "key_length": key_length,
        "category": "encryption",
        "name": algorithm["name"],
        "status": algorithm["status"],
        "strength": algorithm["strength"],
        "security_notes": algorithm["security_notes"],
    }

    if transform_id == 20:
        result["authenticated_encryption"] = True

    return result


# ============================================================
# PRF Mapping
# ============================================================

def map_prf(transform):

    transform_type = transform.get("transform_type")
    transform_id = transform.get("transform_id")
    key_length = transform.get("key_length")

    algorithm = PRF_ALGORITHMS.get(transform_id)

    if algorithm is None:
        return unknown_transform(
            transform_type,
            transform_id,
            key_length,
            "prf",
            "PRF",
        )

    return {
        "transform_type": transform_type,
        "transform_id": transform_id,
        "key_length": key_length,
        "category": "prf",
        "name": algorithm["name"],
        "status": algorithm["status"],
        "strength": algorithm["strength"],
        "security_notes": algorithm["security_notes"],
    }


# ============================================================
# Integrity Mapping
# ============================================================

def map_integrity(transform):

    transform_type = transform.get("transform_type")
    transform_id = transform.get("transform_id")
    key_length = transform.get("key_length")

    algorithm = INTEGRITY_ALGORITHMS.get(transform_id)

    if algorithm is None:
        return unknown_transform(
            transform_type,
            transform_id,
            key_length,
            "integrity",
            "Integrity",
        )

    return {
        "transform_type": transform_type,
        "transform_id": transform_id,
        "key_length": key_length,
        "category": "integrity",
        "name": algorithm["name"],
        "status": algorithm["status"],
        "strength": algorithm["strength"],
        "security_notes": algorithm["security_notes"],
    }


# ============================================================
# DH Group Mapping
# ============================================================

def map_dh_group(transform):

    transform_type = transform.get("transform_type")
    transform_id = transform.get("transform_id")
    key_length = transform.get("key_length")

    group = DH_GROUPS.get(transform_id)

    if group is None:
        return unknown_transform(
            transform_type,
            transform_id,
            key_length,
            "dh",
            "DH Group",
        )

    return {
        "transform_type": transform_type,
        "transform_id": transform_id,
        "key_length": key_length,
        "category": "dh",
        "name": group["name"],
        "status": group["status"],
        "strength": group["strength"],
        "security_notes": group["security_notes"],
    }


# ============================================================
# Main Transform Mapper
# ============================================================

def map_transform(transform):
    """
    Convert a raw IKEv2 transform into a normalized
    human-readable security representation.

    IKEv2 transform types:

        1 = Encryption
        2 = PRF
        3 = Integrity
        4 = Diffie-Hellman
        5 = ESN
    """

    if not isinstance(transform, dict):
        return {
            "transform_type": None,
            "transform_id": None,
            "key_length": None,
            "category": "unknown",
            "name": "Invalid Transform",
            "status": "unknown",
            "strength": "undetermined",
            "security_notes": (
                "The transform data could not be parsed."
            ),
        }

    transform_type = transform.get("transform_type")

    # Type 1 = Encryption
    if transform_type == 1:
        return map_encryption(transform)

    # Type 2 = PRF
    if transform_type == 2:
        return map_prf(transform)

    # Type 3 = Integrity
    if transform_type == 3:
        return map_integrity(transform)

    # Type 4 = Diffie-Hellman
    if transform_type == 4:
        return map_dh_group(transform)

    # Type 5 = ESN
    if transform_type == 5:
        transform_id = transform.get("transform_id")

        if transform_id == 0:
            name = "No Extended Sequence Numbers"
        elif transform_id == 1:
            name = "Extended Sequence Numbers"
        else:
            name = f"Unknown ESN ({transform_id})"

        return {
            "transform_type": transform_type,
            "transform_id": transform_id,
            "key_length": transform.get("key_length"),
            "category": "esn",
            "name": name,
            "status": (
                "recognized"
                if transform_id in (0, 1)
                else "unknown"
            ),
            "strength": "informational",
            "security_notes": (
                "ESN controls whether extended sequence numbers "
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
            "The transform type is not currently handled "
            "by the security knowledge base."
        ),
    }


# ============================================================
# Map Multiple Transforms
# ============================================================

def map_transforms(transforms):

    if not transforms:
        return []

    return [
        map_transform(transform)
        for transform in transforms
        if isinstance(transform, dict)
    ]


# ============================================================
# Security Utility Functions
# ============================================================

def get_transform_strength(transform):

    if not isinstance(transform, dict):
        return "undetermined"

    return transform.get(
        "strength",
        "undetermined",
    )


def is_legacy_transform(transform):

    return get_transform_strength(transform) == "legacy"


def is_unknown_transform(transform):

    if not isinstance(transform, dict):
        return True

    return transform.get("status") == "unknown"


def summarize_transforms(transforms):

    mapped = map_transforms(transforms)

    summary = {
        "total": len(mapped),
        "recognized": 0,
        "legacy": 0,
        "unknown": 0,
        "modern": 0,
        "undetermined": 0,
    }

    for transform in mapped:

        status = transform.get("status")
        strength = transform.get("strength")

        if status == "recognized":
            summary["recognized"] += 1

        if status == "unknown":
            summary["unknown"] += 1

        if strength == "legacy":
            summary["legacy"] += 1

        elif strength == "modern":
            summary["modern"] += 1

        elif strength == "undetermined":
            summary["undetermined"] += 1

    return summary