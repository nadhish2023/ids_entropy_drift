from typing import Dict, List, Any, Tuple
import time

class Flow:
    def __init__(self, flow_key: Tuple[str, ...], initial_packet: Dict[str, Any]):
        self.flow_key = flow_key
        self.packets_data: List[Dict[str, Any]] = []
        self.entropy_history: List[Tuple[float, float]] = []
        self.last_seen_time: float = 0.0
        self.add_packet(initial_packet)

    def add_packet(self, packet: Dict[str, Any]):
        self.packets_data.append(packet)
        self.entropy_history.append((packet['timestamp'], packet['entropy']))
        self.last_seen_time = packet['timestamp']

    def get_flow_info(self) -> Dict[str, Any]:
        return {
            'flow_key': self.flow_key,
            'num_packets': len(self.packets_data),
            'first_packet_time': self.packets_data[0]['timestamp'],
            'last_packet_time': self.last_seen_time
        }

class FlowTracker:
    def __init__(self, flow_timeout_seconds: int):
        self.flow_timeout_seconds = flow_timeout_seconds
        self.active_flows: Dict[Tuple[str, ...], Flow] = {}
        self.closed_flows: Dict[Tuple[str, ...], Flow] = {}
        print(f"[*] FlowTracker initialized with timeout: {flow_timeout_seconds} seconds.")

    def _get_flow_key(self, packet: Dict[str, Any]) -> Tuple[str, ...]:
        src_ip = packet['src_ip']
        dst_ip = packet['dst_ip']
        src_port = packet['src_port']
        dst_port = packet['dst_port']
        protocol = packet['protocol']

        if (src_ip, src_port) < (dst_ip, dst_port):
            return (src_ip, str(src_port), dst_ip, str(dst_port), protocol)
        else:
            return (dst_ip, str(dst_port), src_ip, str(src_port), protocol)

    def add_packet_to_flow(self, packet: Dict[str, Any]):
        flow_key = self._get_flow_key(packet)

        if flow_key in self.active_flows:
            self.active_flows[flow_key].add_packet(packet)
        else:
            self.active_flows[flow_key] = Flow(flow_key, packet)

    def cleanup_inactive_flows(self, current_time: float):
        closed_keys = []
        for key, flow in self.active_flows.items():
            if (current_time - flow.last_seen_time) > self.flow_timeout_seconds:
                closed_keys.append(key)

        for key in closed_keys:
            self.closed_flows[key] = self.active_flows.pop(key)

        if closed_keys:
            print(f"[*] Cleaned up {len(closed_keys)} inactive flows. Active: {len(self.active_flows)}, Closed: {len(self.closed_flows)}")

    def get_all_flows(self) -> Dict[Tuple[str, ...], Flow]:
        all_flows = {}
        all_flows.update(self.active_flows)
        all_flows.update(self.closed_flows)
        return all_flows

if __name__ == "__main__":
    from packet_processor import read_pcap_and_extract_payloads
    from entropy_calculator import process_packets_for_entropy
    from config import PCAP_FILE, MIN_PAYLOAD_SIZE, FLOW_TIMEOUT_SECONDS

    extracted_packets = read_pcap_and_extract_payloads(PCAP_FILE, MIN_PAYLOAD_SIZE)
    if not extracted_packets:
        print("No packets to process. Exiting flow_tracker test.")
        exit()
    packets_with_entropy = process_packets_for_entropy(extracted_packets)

    flow_tracker = FlowTracker(FLOW_TIMEOUT_SECONDS)

    print("\n[*] Adding packets to flows...")
    last_cleanup_time = packets_with_entropy[0]['timestamp']
    for i, pkt in enumerate(packets_with_entropy):
        flow_tracker.add_packet_to_flow(pkt)
        if pkt['timestamp'] - last_cleanup_time > FLOW_TIMEOUT_SECONDS / 2:
            flow_tracker.cleanup_inactive_flows(pkt['timestamp'])
            last_cleanup_time = pkt['timestamp']

    if packets_with_entropy:
        flow_tracker.cleanup_inactive_flows(packets_with_entropy[-1]['timestamp'] + FLOW_TIMEOUT_SECONDS + 1)

    all_flows = flow_tracker.get_all_flows()
    print(f"\n[*] Total flows identified: {len(all_flows)}")

    print("\nSample of identified flows:")
    for i, (key, flow) in enumerate(list(all_flows.items())[:5]):
        print(f"Flow {i+1}:")
        print(f"  Key: {key}")
        print(f"  Number of packets: {len(flow.packets_data)}")
        print(f"  Entropy History Points: {len(flow.entropy_history)}")
        print(f"  First packet: {time.ctime(flow.packets_data[0]['timestamp'])}")
        print(f"  Last packet: {time.ctime(flow.last_seen_time)}")
        print("-" * 20)

    if all_flows:
        sample_flow_key = list(all_flows.keys())[0]
        sample_flow = all_flows[sample_flow_key]
        print(f"\nEntropy history for flow {sample_flow_key} (first 5 points):")
        for ts, ent in sample_flow.entropy_history[:5]:
            print(f"  Timestamp: {time.ctime(ts)}, Entropy: {ent:.4f}")