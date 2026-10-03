from pathlib import Path
from collections import Counter
from scapy.all import rdpcap

from app.analyzer.packet_utils import esp_bytes, ip_addresses


def analyze_esp(file_path: str):
    """
    Analyze observable ESP traffic without decrypting
    user payload data.

    Extracts:
    - ESP packet count
    - SPI values
    - sequence numbers
    - packet sizes
    - source/destination direction
    - timing information
    - inter-arrival statistics
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            f"PCAP file not found: {file_path}"
        )

    packets = rdpcap(str(path))

    esp_packets = []

    for packet in packets:
        raw = esp_bytes(packet)
        if raw is not None:
            esp_packets.append((packet, raw))

    if not esp_packets:
        return {
            "esp_detected": False,
            "packet_count": 0,
            "spis": [],
            "unique_spis": [],
            "directions": {},
            "packet_size_statistics": {},
            "timing_statistics": {}
        }

    packet_sizes = []
    timestamps = []
    spis = []
    directions = Counter()

    for packet, raw in esp_packets:

        packet_sizes.append(len(packet))

        if hasattr(packet, "time"):
            timestamps.append(float(packet.time))

        source, destination = ip_addresses(packet)

        if source is not None:
            directions[f"{source} -> {destination}"] += 1

        # ESP header: SPI = first 4 bytes, sequence = next 4 bytes
        if len(raw) >= 8:
            spis.append({
                "spi": f"0x{int.from_bytes(raw[0:4], 'big'):08x}",
                "sequence": int.from_bytes(raw[4:8], "big"),
            })

    # ------------------------------------------------------
    # Packet-size statistics
    # ------------------------------------------------------

    average_size = (
        sum(packet_sizes) / len(packet_sizes)
        if packet_sizes
        else 0
    )

    minimum_size = (
        min(packet_sizes)
        if packet_sizes
        else 0
    )

    maximum_size = (
        max(packet_sizes)
        if packet_sizes
        else 0
    )

    # ------------------------------------------------------
    # Timing statistics
    # ------------------------------------------------------

    inter_arrival_times = []

    if len(timestamps) > 1:

        timestamps.sort()

        for i in range(1, len(timestamps)):

            delta = timestamps[i] - timestamps[i - 1]

            inter_arrival_times.append(delta)

    average_inter_arrival = (
        sum(inter_arrival_times) /
        len(inter_arrival_times)
        if inter_arrival_times
        else 0
    )

    return {
        "esp_detected": True,

        "packet_count": len(esp_packets),

        "spis": spis,

        "unique_spis": sorted(
            set(item["spi"] for item in spis)
        ),

        "directions": dict(directions),

        "packet_size_statistics": {
            "average": round(average_size, 2),
            "minimum": minimum_size,
            "maximum": maximum_size
        },

        "timing_statistics": {
            "average_inter_arrival_seconds":
                round(average_inter_arrival, 6),
            "observed_intervals":
                len(inter_arrival_times)
        }
    }