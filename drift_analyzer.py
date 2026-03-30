import numpy as np
from typing import List, Dict, Any, Tuple

def analyze_flow_for_drift(
    flow_id: str,
    entropy_history: List[Tuple[float, float]],
    window_size: int
) -> List[Dict[str, Any]]:
    if len(entropy_history) < window_size:
        return []

    analysis_results = []
    for i in range(len(entropy_history) - window_size + 1):
        window_data = entropy_history[i : i + window_size]
        window_timestamps = [ts for ts, _ in window_data]
        window_entropies = [ent for _, ent in window_data]

        mean_entropy = np.mean(window_entropies)
        entropy_variance = np.var(window_entropies)
        entropy_drift = np.max(window_entropies) - np.min(window_entropies)

        window_end_timestamp = window_timestamps[-1]

        analysis_results.append({
            'flow_id': flow_id,
            'window_end_timestamp': window_end_timestamp,
            'mean_entropy': mean_entropy,
            'entropy_variance': entropy_variance,
            'entropy_drift': entropy_drift
        })

    return analysis_results

def analyze_all_flows_for_drift(
    flows: Dict[Tuple[str, ...], Any],
    window_size: int
) -> Dict[Tuple[str, ...], List[Dict[str, Any]]]:
    print(f"[*] Analyzing entropy drift for {len(flows)} flows with window size {window_size}...")
    all_flows_analysis = {}
    for i, (flow_key, flow) in enumerate(flows.items()):
        if i % 100 == 0 and i > 0:
            print(f"    Analyzed {i} flows...")
        analysis = analyze_flow_for_drift(str(flow_key), flow.entropy_history, window_size)
        if analysis:
            all_flows_analysis[flow_key] = analysis
    print(f"[*] Finished drift analysis for {len(all_flows_analysis)} flows.")
    return all_flows_analysis

if __name__ == "__main__":
    from packet_processor import read_pcap_and_extract_payloads
    from entropy_calculator import process_packets_for_entropy
    from flow_tracker import FlowTracker
    from config import PCAP_FILE, MIN_PAYLOAD_SIZE, FLOW_TIMEOUT_SECONDS, SLIDING_WINDOW_SIZE
    import time

    extracted_packets = read_pcap_and_extract_payloads(PCAP_FILE, MIN_PAYLOAD_SIZE)
    if not extracted_packets:
        print("No packets to process. Exiting drift_analyzer test.")
        exit()
    packets_with_entropy = process_packets_for_entropy(extracted_packets)

    flow_tracker = FlowTracker(FLOW_TIMEOUT_SECONDS)
    for pkt in packets_with_entropy:
        flow_tracker.add_packet_to_flow(pkt)
    if packets_with_entropy:
        flow_tracker.cleanup_inactive_flows(packets_with_entropy[-1]['timestamp'] + FLOW_TIMEOUT_SECONDS + 1)

    all_flows = flow_tracker.get_all_flows()

    flows_analysis_results = analyze_all_flows_for_drift(all_flows, SLIDING_WINDOW_SIZE)

    print(f"\n[*] Total flows with sufficient data for drift analysis: {len(flows_analysis_results)}")

    print("\nSample of flow analysis results (first window for first 2 flows):")
    for i, (flow_key, analysis_data) in enumerate(list(flows_analysis_results.items())[:2]):
        if analysis_data:
            first_window = analysis_data[0]
            print(f"Flow {i+1} ({flow_key}):")
            print(f"  Window End Time: {time.ctime(first_window['window_end_timestamp'])}")
            print(f"  Mean Entropy: {first_window['mean_entropy']:.4f}")
            print(f"  Entropy Variance: {first_window['entropy_variance']:.4f}")
            print(f"  Entropy Drift (Max-Min): {first_window['entropy_drift']:.4f}")
            print("-" * 20)