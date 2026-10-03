from pathlib import Path

from scapy.all import rdpcap, UDP, load_contrib

load_contrib("ikev2")

from scapy.contrib.ikev2 import (  # noqa: E402
    IKEv2,
    IKEv2_SA,
    IKEv2_Proposal,
    IKEv2_Transform,
    IKEv2_KE,
)

from app.analyzer.packet_utils import ike_bytes, ip_addresses  # noqa: E402


# ============================================================
# Exchange types (IKEv1 and IKEv2 values do not overlap)
# ============================================================

EXCHANGE_TYPES = {
    # IKEv1
    2: "Identity Protection (Main Mode)",
    4: "Aggressive Mode",
    5: "Informational (IKEv1)",
    32: "Quick Mode",
    33: "New Group Mode",
    # IKEv2
    34: "IKE_SA_INIT",
    35: "IKE_AUTH",
    36: "CREATE_CHILD_SA",
    37: "INFORMATIONAL",
}

IKEV1_AGGRESSIVE = 4
RESPONSE_FLAG = 0x20  # R bit in the IKE header flags


def _get_exchange_name(exchange_type):
    return EXCHANGE_TYPES.get(exchange_type, f"Unknown ({exchange_type})")


def _transform_key(transform):
    return (
        transform.get("transform_type"),
        transform.get("transform_id"),
        transform.get("key_length"),
    )


def _proposal_key(proposal):
    return (
        proposal.get("proposal_number"),
        proposal.get("protocol"),
        tuple(_transform_key(t) for t in proposal.get("transforms", [])),
    )


def _add_unique(items, value):
    if value not in items:
        items.append(value)


# ============================================================
# IKEv2 payload extraction
# ============================================================

def _extract_proposals(ike):
    """Walk the SA payload and return a list of proposals."""

    proposals = []

    if IKEv2_SA not in ike:
        return proposals

    current = getattr(ike[IKEv2_SA], "prop", None)

    while current:
        if isinstance(current, IKEv2_Proposal):
            proposal = {
                "proposal_number": getattr(current, "proposal", None),
                "protocol": getattr(current, "proto", None),
                "transforms": [],
            }

            transform = getattr(current, "trans", None)

            while transform:
                if isinstance(transform, IKEv2_Transform):
                    proposal["transforms"].append({
                        "transform_type": getattr(
                            transform, "transform_type", None),
                        "transform_id": getattr(
                            transform, "transform_id", None),
                        "key_length": getattr(
                            transform, "key_length", None),
                    })
                transform = getattr(transform, "payload", None)

            proposals.append(proposal)

        current = getattr(current, "payload", None)

    return proposals


def _extract_dh_group(ike):
    if IKEv2_KE not in ike:
        return None
    return getattr(ike[IKEv2_KE], "group", None)


def _empty_result():
    return {
        "ike_detected": False,
        "packet_count": 0,
        "ike_versions": [],
        "udp_ports": [],
        "nat_t_detected": False,
        "exchange_types": [],
        "message_ids": [],
        "directions": [],
        "packets": [],
        "proposals": [],
        "negotiated_proposal": None,
        "dh_groups": [],
        "ikev1": {
            "detected": False,
            "exchange_modes": [],
            "aggressive_mode_detected": False,
        },
        "child_sa": {
            "create_child_sa_detected": False,
            "child_sa_dh_groups": [],
            "pfs_status": "not_observed",
            "pfs_evidence": [],
        },
    }


# ============================================================
# Main IKE analyzer
# ============================================================

def analyze_ike(file_path: str):

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"PCAP file not found: {file_path}")

    packets = rdpcap(str(path))

    versions = set()
    ports = set()
    proposals = []
    negotiated_proposal = None
    dh_groups = set()
    exchange_types = []
    message_ids = []
    directions = []
    packet_details = []
    child_sa_dh_groups = set()
    pfs_evidence = []

    ikev1_modes = []
    ikev1_aggressive = False
    ike_packet_count = 0

    for packet in packets:

        raw = ike_bytes(packet)

        if raw is None:
            continue

        # IKE header: version byte is at offset 17, exchange type at 18
        major_version = raw[17] >> 4
        exchange_type = raw[18]
        flags = raw[19]

        if major_version not in (1, 2):
            continue

        ike_packet_count += 1

        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
        ports.update((src_port, dst_port))

        source, destination = ip_addresses(packet)
        exchange_name = _get_exchange_name(exchange_type)
        _add_unique(exchange_types,
                    {"type": exchange_type, "name": exchange_name})

        if source is not None:
            directions.append({"source": source, "destination": destination})

        message_id = int.from_bytes(raw[20:24], "big")
        message_ids.append(message_id)

        packet_details.append({
            "source": source,
            "destination": destination,
            "source_port": src_port,
            "destination_port": dst_port,
            "ike_version": f"IKEv{major_version}",
            "exchange_type": exchange_type,
            "exchange_name": exchange_name,
            "message_id": message_id,
            "is_response": bool(flags & RESPONSE_FLAG),
            "packet_size": len(packet),
        })

        # ----------------------------------------------------
        # IKEv1: only header-level facts are cleartext/parsed
        # ----------------------------------------------------
        if major_version == 1:
            versions.add("IKEv1")
            _add_unique(ikev1_modes,
                        {"type": exchange_type, "name": exchange_name})
            if exchange_type == IKEV1_AGGRESSIVE:
                ikev1_aggressive = True
            continue

        # ----------------------------------------------------
        # IKEv2
        # ----------------------------------------------------
        versions.add("IKEv2")

        try:
            ike = IKEv2(raw)
        except Exception:
            continue

        packet_proposals = _extract_proposals(ike)
        proposals.extend(packet_proposals)

        # The responder's IKE_SA_INIT reply contains the single
        # proposal that was actually selected.
        if (
            exchange_type == 34
            and flags & RESPONSE_FLAG
            and packet_proposals
            and negotiated_proposal is None
        ):
            negotiated_proposal = packet_proposals[0]

        group = _extract_dh_group(ike)

        if group is not None:
            dh_groups.add(str(group))

            # A KE payload inside CREATE_CHILD_SA is direct PFS evidence.
            # (This only appears if the exchange is visible in cleartext.)
            if exchange_type == 36:
                child_sa_dh_groups.add(str(group))
                pfs_evidence.append({
                    "exchange": "CREATE_CHILD_SA",
                    "dh_group": str(group),
                    "dh_present": True,
                    "source": source,
                    "destination": destination,
                    "message_id": message_id,
                })

        elif exchange_type == 36:
            pfs_evidence.append({
                "exchange": "CREATE_CHILD_SA",
                "dh_present": False,
                "source": source,
                "destination": destination,
                "message_id": message_id,
            })

    if ike_packet_count == 0:
        return _empty_result()

    # --------------------------------------------------------
    # Deduplicate
    # --------------------------------------------------------
    unique_proposals = []
    seen = set()
    for proposal in proposals:
        key = _proposal_key(proposal)
        if key not in seen:
            seen.add(key)
            unique_proposals.append(proposal)

    unique_directions = []
    seen_dirs = set()
    for direction in directions:
        key = (direction["source"], direction["destination"])
        if key not in seen_dirs:
            seen_dirs.add(key)
            unique_directions.append(direction)

    exchange_numbers = {item["type"] for item in exchange_types}
    create_child_sa_detected = 36 in exchange_numbers

    if child_sa_dh_groups:
        pfs_status = "detected"
    elif create_child_sa_detected:
        # CREATE_CHILD_SA is normally encrypted; no visible KE payload
        # does NOT prove PFS is off.
        pfs_status = "not_determined"
    else:
        pfs_status = "not_observed"

    return {
        "ike_detected": True,
        "packet_count": ike_packet_count,
        "ike_versions": sorted(versions),
        "udp_ports": sorted(ports),
        "nat_t_detected": 4500 in ports,
        "exchange_types": exchange_types,
        "message_ids": sorted(set(message_ids)),
        "directions": unique_directions,
        "packets": packet_details,
        "proposals": unique_proposals,
        "negotiated_proposal": negotiated_proposal,
        "dh_groups": sorted(dh_groups),
        "ikev1": {
            "detected": "IKEv1" in versions,
            "exchange_modes": ikev1_modes,
            "aggressive_mode_detected": ikev1_aggressive,
        },
        "child_sa": {
            "create_child_sa_detected": create_child_sa_detected,
            "child_sa_dh_groups": sorted(child_sa_dh_groups),
            "pfs_status": pfs_status,
            "pfs_evidence": pfs_evidence,
        },
    }
