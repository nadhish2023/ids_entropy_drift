from scapy.all import rdpcap, IP, TCP, UDP, Raw
from typing import List, Dict, Any

def read_pcap_and_extract_payloads(pcap_file: str, min_payload_size: int) -> List[Dict[str, Any]]:
    print(f"[*] Reading PCAP file: {pcap_file}")
    packets_data = []
    try:
        packets = rdpcap(pcap_file)
    except FileNotFoundError:
        print(f"[!] Error: PCAP file '{pcap_file}' not found.")
        return []
    except Exception as e:
        print(f"[!] Error reading PCAP: {e}")
        return []

    for i, packet in enumerate(packets):
        if i % 1000 == 0 and i > 0:
            print(f"    Processed {i} packets...")

        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            timestamp = packet.time

            transport_layer = None
            src_port = None
            dst_port = None
            protocol = None

            if TCP in packet:
                transport_layer = packet[TCP]
                src_port = transport_layer.sport
                dst_port = transport_layer.dport
                protocol = 'tcp'
            elif UDP in packet:
                transport_layer = packet[UDP]
                src_port = transport_layer.sport
                dst_port = transport_layer.dport
                protocol = 'udp'

            if Raw in packet and transport_layer is not None:
                payload = bytes(packet[Raw].load)
                if len(payload) >= min_payload_size:
                    packets_data.append({
                        'timestamp': timestamp,
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'src_port': src_port,
                        'dst_port': dst_port,
                        'protocol': protocol,
                        'payload': payload,
                        'payload_len': len(payload)
                    })
    print(f"[*] Finished reading PCAP. Extracted {len(packets_data)} packets with sufficient payload.")
    return packets_data

if __name__ == "__main__":
    from config import PCAP_FILE, MIN_PAYLOAD_SIZE
    extracted_packets = read_pcap_and_extract_payloads(PCAP_FILE, MIN_PAYLOAD_SIZE)
    if extracted_packets:
        print("\nSample extracted packet data:")
        for i, pkt in enumerate(extracted_packets[:5]):
            print(f"Packet {i+1}:")
            print(f"  Timestamp: {pkt['timestamp']}")
            print(f"  Flow: {pkt['src_ip']}:{pkt['src_port']} -> {pkt['dst_ip']}:{pkt['dst_port']} ({pkt['protocol']})")
            print(f"  Payload Length: {pkt['payload_len']}")
            print("-" * 20)