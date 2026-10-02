from pathlib import Path

from scapy.all import rdpcap, UDP, IP, IPv6, load_contrib

load_contrib("ikev2")

from scapy.contrib.ikev2 import (
    IKEv2,
    IKEv2_SA,
    IKEv2_Proposal,
    IKEv2_Transform,
    IKEv2_KE,
)


# ============================================================
# IKEv2 exchange types
# ============================================================

EXCHANGE_TYPES = {
    34: "IKE_SA_INIT",
    35: "IKE_AUTH",
    36: "CREATE_CHILD_SA",
    37: "INFORMATIONAL",
}


# ============================================================
# Helpers
# ============================================================

def _get_exchange_name(exchange_type):
    return EXCHANGE_TYPES.get(
        exchange_type,
        f"Unknown ({exchange_type})"
    )


def _get_ip_addresses(packet):
    """
    Extract source/destination addresses from IPv4 or IPv6.
    """

    if IP in packet:
        return packet[IP].src, packet[IP].dst

    if IPv6 in packet:
        return packet[IPv6].src, packet[IPv6].dst

    return None, None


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
        tuple(
            _transform_key(transform)
            for transform in proposal.get("transforms", [])
        ),
    )


def _add_unique(items, value):
    """
    Append value only when it is not already present.
    """
    if value not in items:
        items.append(value)


# ============================================================
# Extract transforms from an SA
# ============================================================

def _extract_proposals(packet):
    proposals = []

    if IKEv2_SA not in packet:
        return proposals

    sa = packet[IKEv2_SA]

    current = getattr(sa, "prop", None)

    while current:

        if isinstance(current, IKEv2_Proposal):

            proposal_info = {
                "proposal_number": getattr(
                    current,
                    "proposal",
                    None
                ),
                "protocol": getattr(
                    current,
                    "proto",
                    None
                ),
                "transforms": []
            }

            transform = getattr(
                current,
                "trans",
                None
            )

            while transform:

                if isinstance(
                    transform,
                    IKEv2_Transform
                ):

                    transform_info = {
                        "transform_type": getattr(
                            transform,
                            "transform_type",
                            None
                        ),
                        "transform_id": getattr(
                            transform,
                            "transform_id",
                            None
                        ),
                        "key_length": getattr(
                            transform,
                            "key_length",
                            None
                        )
                    }

                    proposal_info[
                        "transforms"
                    ].append(
                        transform_info
                    )

                transform = getattr(
                    transform,
                    "payload",
                    None
                )

            proposals.append(
                proposal_info
            )

        current = getattr(
            current,
            "payload",
            None
        )

    return proposals


# ============================================================
# Extract DH group from KE payload
# ============================================================

def _extract_dh_group(packet):
    if IKEv2_KE not in packet:
        return None

    ke = packet[IKEv2_KE]

    return getattr(
        ke,
        "group",
        None
    )


# ============================================================
# Main IKE analyzer
# ============================================================

def analyze_ike(file_path: str):

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            f"PCAP file not found: {file_path}"
        )

    packets = rdpcap(str(path))

    # ========================================================
    # Find IKE packets
    # ========================================================

    ike_packets = []

    for packet in packets:

        if UDP not in packet:
            continue

        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

        # IKE uses UDP/500.
        # NAT-T uses UDP/4500.
        if (
            src_port in (500, 4500)
            or dst_port in (500, 4500)
        ):

            if IKEv2 in packet:
                ike_packets.append(packet)

    # ========================================================
    # No IKE detected
    # ========================================================

    if not ike_packets:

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
            "dh_groups": [],
            "child_sa": {
                "create_child_sa_detected": False,
                "child_sa_dh_groups": [],
                "pfs_evidence": []
            }
        }

    # ========================================================
    # Containers
    # ========================================================

    versions = set()
    ports = set()

    proposals = []
    dh_groups = set()

    exchange_types = []
    message_ids = []
    directions = []
    packet_details = []

    # Evidence specifically useful for security assessment
    child_sa_dh_groups = set()
    pfs_evidence = []

    # ========================================================
    # Analyze each IKE packet
    # ========================================================

    for packet in ike_packets:

        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

        ports.add(src_port)
        ports.add(dst_port)

        ike = packet[IKEv2]

        versions.add("IKEv2")

        # ----------------------------------------------------
        # Exchange type
        # ----------------------------------------------------

        exchange_type = getattr(
            ike,
            "exch_type",
            None
        )

        exchange_name = _get_exchange_name(
            exchange_type
        )

        if exchange_type is not None:

            _add_unique(
                exchange_types,
                {
                    "type": exchange_type,
                    "name": exchange_name
                }
            )

        # ----------------------------------------------------
        # Message ID
        # ----------------------------------------------------

        message_id = getattr(
            ike,
            "id",
            None
        )

        if message_id is not None:
            message_ids.append(
                message_id
            )

        # ----------------------------------------------------
        # Source / destination
        # ----------------------------------------------------

        source, destination = _get_ip_addresses(
            packet
        )

        if source is not None:

            directions.append({
                "source": source,
                "destination": destination
            })

        # ----------------------------------------------------
        # Packet information
        # ----------------------------------------------------

        packet_info = {
            "source": source,
            "destination": destination,
            "source_port": src_port,
            "destination_port": dst_port,
            "exchange_type": exchange_type,
            "exchange_name": exchange_name,
            "message_id": message_id,
            "packet_size": len(packet)
        }

        packet_details.append(
            packet_info
        )

        # ====================================================
        # Extract IKE proposals
        # ====================================================

        packet_proposals = _extract_proposals(
            packet
        )

        proposals.extend(
            packet_proposals
        )

        # ====================================================
        # Extract DH / KE group
        # ====================================================

        group = _extract_dh_group(
            packet
        )

        if group is not None:

            dh_groups.add(
                str(group)
            )

            # ------------------------------------------------
            # CREATE_CHILD_SA DH group is important evidence
            # for PFS analysis.
            # ------------------------------------------------

            if exchange_type == 36:

                child_sa_dh_groups.add(
                    str(group)
                )

                pfs_evidence.append({
                    "exchange": "CREATE_CHILD_SA",
                    "dh_group": str(group),
                    "source": source,
                    "destination": destination,
                    "message_id": message_id
                })

        # ====================================================
        # Additional PFS evidence
        # ====================================================

        if exchange_type == 36:

            pfs_evidence.append({
                "exchange": "CREATE_CHILD_SA",
                "dh_present": group is not None,
                "message_id": message_id,
                "source": source,
                "destination": destination
            })

    # ========================================================
    # Remove duplicate proposals
    # ========================================================

    unique_proposals = []

    seen_proposals = set()

    for proposal in proposals:

        key = _proposal_key(
            proposal
        )

        if key not in seen_proposals:

            seen_proposals.add(
                key
            )

            unique_proposals.append(
                proposal
            )

    # ========================================================
    # Normalize directions
    # ========================================================

    unique_directions = []

    seen_directions = set()

    for direction in directions:

        key = (
            direction["source"],
            direction["destination"]
        )

        if key not in seen_directions:

            seen_directions.add(
                key
            )

            unique_directions.append(
                direction
            )

    # ========================================================
    # Normalize message IDs
    # ========================================================

    unique_message_ids = sorted(
        set(message_ids)
    )

    # ========================================================
    # Detect exchange presence
    # ========================================================

    exchange_numbers = {
        item["type"]
        for item in exchange_types
    }

    create_child_sa_detected = (
        36 in exchange_numbers
    )

    # ========================================================
    # PFS evidence summary
    # ========================================================

    if create_child_sa_detected:

        if child_sa_dh_groups:

            pfs_status = "detected"

        else:

            pfs_status = "not_determined"

    else:

        pfs_status = "not_observed"

    # ========================================================
    # Return complete IKE analysis
    # ========================================================

    return {

        "ike_detected": True,

        "packet_count":
            len(ike_packets),

        "ike_versions":
            sorted(versions),

        "udp_ports":
            sorted(ports),

        "nat_t_detected":
            4500 in ports,

        "exchange_types":
            exchange_types,

        "message_ids":
            unique_message_ids,

        "directions":
            unique_directions,

        "packets":
            packet_details,

        "proposals":
            unique_proposals,

        "dh_groups":
            sorted(dh_groups),

        # ====================================================
        # New Child SA / PFS evidence
        # ====================================================

        "child_sa": {

            "create_child_sa_detected":
                create_child_sa_detected,

            "child_sa_dh_groups":
                sorted(child_sa_dh_groups),

            "pfs_status":
                pfs_status,

            "pfs_evidence":
                pfs_evidence
        }
    }