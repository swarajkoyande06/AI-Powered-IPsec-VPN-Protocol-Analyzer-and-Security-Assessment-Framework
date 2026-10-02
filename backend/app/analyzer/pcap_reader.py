from scapy.all import rdpcap, IP, IPv6, UDP, TCP
from pathlib import Path


def analyze_pcap(file_path: str):
    """
    Read a PCAP/PCAPNG file and extract basic protocol information.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"PCAP file not found: {file_path}")

    packets = rdpcap(str(path))

    total_packets = len(packets)

    ike_packets = 0
    esp_packets = 0
    ah_packets = 0

    udp_packets = 0
    tcp_packets = 0

    packet_sizes = []

    for packet in packets:

        packet_sizes.append(len(packet))

        # IKE normally uses UDP ports 500 or 4500
        if UDP in packet:
            udp_packets += 1

            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport

            if src_port in (500, 4500) or dst_port in (500, 4500):
                ike_packets += 1

        # ESP = IP protocol 50
        if IP in packet:
            if packet[IP].proto == 50:
                esp_packets += 1

            # AH = IP protocol 51
            elif packet[IP].proto == 51:
                ah_packets += 1

        # IPv6
        if IPv6 in packet:
            if packet[IPv6].nh == 50:
                esp_packets += 1

            elif packet[IPv6].nh == 51:
                ah_packets += 1

        if TCP in packet:
            tcp_packets += 1

    average_packet_size = (
        sum(packet_sizes) / len(packet_sizes)
        if packet_sizes
        else 0
    )

    return {
        "total_packets": total_packets,
        "protocols": {
            "ike_detected": ike_packets > 0,
            "esp_detected": esp_packets > 0,
            "ah_detected": ah_packets > 0
        },
        "packet_counts": {
            "ike": ike_packets,
            "esp": esp_packets,
            "ah": ah_packets,
            "udp": udp_packets,
            "tcp": tcp_packets
        },
        "traffic_statistics": {
            "average_packet_size": round(average_packet_size, 2)
        }
    }