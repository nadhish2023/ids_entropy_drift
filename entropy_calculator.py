import math
from collections import Counter
from typing import List, Dict, Any

def calculate_shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0

    byte_counts = Counter(data)
    total_bytes = len(data)

    entropy = 0.0
    for count in byte_counts.values():
        probability = count / total_bytes
        entropy -= probability * math.log2(probability)

    return entropy

def process_packets_for_entropy(packets_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    print("[*] Calculating entropy for packet payloads...")
    for i, packet in enumerate(packets_data):
        if i % 1000 == 0 and i > 0:
            print(f"    Calculated entropy for {i} packets...")
        packet['entropy'] = calculate_shannon_entropy(packet['payload'])
    print(f"[*] Finished entropy calculation for {len(packets_data)} packets.")
    return packets_data

if __name__ == "__main__":
    from packet_processor import read_pcap_and_extract_payloads
    from config import PCAP_FILE, MIN_PAYLOAD_SIZE

    dummy_encrypted_data = bytes([i % 256 for i in range(1000)])
    dummy_text_data = b"This is a sample text with low entropy values."
    dummy_zero_data = b'\x00' * 100

    print(f"Entropy of highly random data: {calculate_shannon_entropy(dummy_encrypted_data):.4f}")
    print(f"Entropy of text data: {calculate_shannon_entropy(dummy_text_data):.4f}")
    print(f"Entropy of all zero data: {calculate_shannon_entropy(dummy_zero_data):.4f}")

    extracted_packets = read_pcap_and_extract_payloads(PCAP_FILE, MIN_PAYLOAD_SIZE)
    if extracted_packets:
        packets_with_entropy = process_packets_for_entropy(extracted_packets)
        print("\nSample packets with entropy:")
        for i, pkt in enumerate(packets_with_entropy[:5]):
            print(f"Packet {i+1}:")
            print(f"  Flow: {pkt['src_ip']}:{pkt['src_port']} -> {pkt['dst_ip']}:{pkt['dst_port']}")
            print(f"  Payload Length: {pkt['payload_len']}")
            print(f"  Entropy: {pkt['entropy']:.4f}")
            print("-" * 20)