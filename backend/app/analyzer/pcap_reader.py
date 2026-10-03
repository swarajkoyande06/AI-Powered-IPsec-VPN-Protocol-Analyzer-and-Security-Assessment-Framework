from pathlib import Path

from scapy.all import rdpcap, UDP, TCP

from app.analyzer.packet_utils import esp_bytes, ike_bytes, ip_protocol


def analyze_pcap(file_path: str):
    """
    Read a PCAP/PCAPNG file and extract basic protocol information.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"PCAP file not found: {file_path}")

    packets = rdpcap(str(path))

    ike_packets = 0
    esp_packets = 0
    ah_packets = 0
    udp_packets = 0
    tcp_packets = 0
    packet_sizes = []

    for packet in packets:

        packet_sizes.append(len(packet))

        if UDP in packet:
            udp_packets += 1

        if TCP in packet:
            tcp_packets += 1

        # IKE: UDP/500 or UDP/4500 with the non-ESP marker
        if ike_bytes(packet) is not None:
            ike_packets += 1

        # ESP: IP protocol 50, or ESP-in-UDP (NAT-T)
        elif esp_bytes(packet) is not None:
            esp_packets += 1

        # AH: IP protocol 51
        elif ip_protocol(packet) == 51:
            ah_packets += 1

    average_packet_size = (
        sum(packet_sizes) / len(packet_sizes) if packet_sizes else 0
    )

    return {
        "total_packets": len(packets),
        "protocols": {
            "ike_detected": ike_packets > 0,
            "esp_detected": esp_packets > 0,
            "ah_detected": ah_packets > 0,
        },
        "packet_counts": {
            "ike": ike_packets,
            "esp": esp_packets,
            "ah": ah_packets,
            "udp": udp_packets,
            "tcp": tcp_packets,
        },
        "traffic_statistics": {
            "average_packet_size": round(average_packet_size, 2),
        },
    }
