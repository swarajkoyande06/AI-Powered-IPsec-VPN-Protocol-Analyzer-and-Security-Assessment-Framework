"""
Shared packet helpers so every analyzer classifies packets the same way.

Handles:
- ESP over IPv4 (protocol 50) and IPv6 (next-header 50)
- ESP-in-UDP (NAT-T, UDP/4500, no 4-byte zero "non-ESP marker")
- IKE over UDP/500 and UDP/4500 (with the 4-byte non-ESP marker stripped)
"""

from scapy.all import IP, IPv6, UDP

IKE_PORTS = (500, 4500)
NON_ESP_MARKER = b"\x00\x00\x00\x00"
IKE_HEADER_LEN = 28


def ip_addresses(packet):
    """Return (source, destination) for IPv4/IPv6, else (None, None)."""
    if IP in packet:
        return packet[IP].src, packet[IP].dst
    if IPv6 in packet:
        return packet[IPv6].src, packet[IPv6].dst
    return None, None


def ip_protocol(packet):
    """Return the IP protocol / IPv6 next-header number, or None."""
    if IP in packet:
        return packet[IP].proto
    if IPv6 in packet:
        return packet[IPv6].nh
    return None


def _declared_esp_length(packet):
    """
    ESP length as declared by the IP / IPv6 / UDP header. Using the header
    (not the captured bytes) keeps Ethernet padding and capture trailers out
    of the measured ESP length, which the cipher inference depends on.
    """
    try:
        if IP in packet and packet[IP].proto == 50:
            ip = packet[IP]
            if ip.len:
                return ip.len - ip.ihl * 4
        elif IPv6 in packet and packet[IPv6].nh == 50:
            if packet[IPv6].plen:
                return packet[IPv6].plen
        elif UDP in packet and packet[UDP].len:
            return packet[UDP].len - 8
    except Exception:
        pass
    return None


def _trim_to_declared(packet, raw):
    declared = _declared_esp_length(packet)
    if declared and 8 <= declared <= len(raw):
        return raw[:declared]
    return raw


def esp_bytes(packet):
    """
    Return the raw ESP bytes (starting at the SPI) if the packet carries
    ESP, otherwise None. Also recognises ESP encapsulated in UDP/4500.
    """
    proto = ip_protocol(packet)

    if proto == 50:
        layer = packet[IP] if IP in packet else packet[IPv6]
        return _trim_to_declared(packet, bytes(layer.payload))

    if UDP in packet and 4500 in (packet[UDP].sport, packet[UDP].dport):
        payload = bytes(packet[UDP].payload)
        # NAT-T: IKE has a zero marker, ESP does not (SPI is never 0).
        # Keepalives are a single 0xFF byte and are ignored here.
        if len(payload) >= 8 and payload[:4] != NON_ESP_MARKER:
            return _trim_to_declared(packet, payload)

    return None


def ike_bytes(packet):
    """
    Return the raw IKE message (starting at the IKE header) if the packet is
    IKE on UDP/500 or UDP/4500, otherwise None.
    """
    if UDP not in packet:
        return None

    sport, dport = packet[UDP].sport, packet[UDP].dport

    if sport not in IKE_PORTS and dport not in IKE_PORTS:
        return None

    payload = bytes(packet[UDP].payload)

    if 4500 in (sport, dport):
        if payload[:4] != NON_ESP_MARKER:
            return None  # ESP-in-UDP or keepalive, not IKE
        payload = payload[4:]

    if len(payload) < IKE_HEADER_LEN:
        return None

    return payload
