import time
import os
from typing import List, Dict, Any, Tuple

from config import (
    PCAP_FILE, MIN_PAYLOAD_SIZE, FLOW_TIMEOUT_SECONDS,
    SLIDING_WINDOW_SIZE, DETECTION_THRESHOLDS,
    MALICIOUS_IPS, RESULTS_DIR, PLOT_MAX_FLOWS
)
from packet_processor import read_pcap_and_extract_payloads
from entropy_calculator import process_packets_for_entropy
from flow_tracker import FlowTracker, Flow
from drift_analyzer import analyze_all_flows_for_drift
from detection_engine import DetectionEngine
from evaluation_metrics import evaluate_performance
from visualizer import plot_entropy_over_time, plot_comparison_of_flows

def main():
    print("--- Starting Entropy Drift IDS ---")
    start_time_total = time.time()

    extracted_packets = read_pcap_and_extract_payloads(PCAP_FILE, MIN_PAYLOAD_SIZE)
    if not extracted_packets:
        print("[!] No packets found or processed. Exiting.")
        return

    packets_with_entropy = process_packets_for_entropy(extracted_packets)

    flow_tracker = FlowTracker(FLOW_TIMEOUT_SECONDS)
    
    print("\n[*] Adding packets to flows and performing periodic cleanup...")
    last_cleanup_time = packets_with_entropy[0]['timestamp'] if packets_with_entropy else time.time()
    for i, pkt in enumerate(packets_with_entropy):
        flow_tracker.add_packet_to_flow(pkt)
        if pkt['timestamp'] - last_cleanup_time > FLOW_TIMEOUT_SECONDS / 2:
            flow_tracker.cleanup_inactive_flows(pkt['timestamp'])
            last_cleanup_time = pkt['timestamp']

    if packets_with_entropy:
        flow_tracker.cleanup_inactive_flows(packets_with_entropy[-1]['timestamp'] + FLOW_TIMEOUT_SECONDS + 1)
    
    all_flows_raw: Dict[Tuple[str, ...], Flow] = flow_tracker.get_all_flows()
    print(f"\n[*] Total {len(all_flows_raw)} flows identified.")

    print("\n[DEBUG] Packet counts per flow:")
    for flow_key, flow_obj in all_flows_raw.items():
        print(f"  Flow {flow_key}: {len(flow_obj.packets_data)} packets")
    print("[DEBUG] End of flow packet counts.")

    flows_analysis_results = analyze_all_flows_for_drift(all_flows_raw, SLIDING_WINDOW_SIZE)
    if not flows_analysis_results:
        print("[!] No flows had enough data for drift analysis. Exiting.")
        return

    detection_engine = DetectionEngine(DETECTION_THRESHOLDS)
    detection_results = detection_engine.classify_all_flows(flows_analysis_results)
    
    detection_results_with_gt = detection_engine.assign_ground_truth_labels(detection_results)
    
    evaluate_performance(detection_results_with_gt)

    print(f"\n[*] Generating visualizations in '{RESULTS_DIR}' directory...")
    
    normal_flows_results = [res for res in detection_results_with_gt if res['true_label'] == 'NORMAL']
    attack_flows_results = [res for res in detection_results_with_gt if res['true_label'] == 'ATTACK']

    print("\n[*] Plotting individual attack flows...")
    for i, result in enumerate(attack_flows_results[:PLOT_MAX_FLOWS]):
        flow_key = result['flow_key']
        flow_obj = all_flows_raw.get(flow_key)
        if flow_obj and flow_key in flows_analysis_results:
            plot_entropy_over_time(
                flow_key,
                flow_obj.entropy_history,
                flows_analysis_results[flow_key],
                result,
                f"_attack_flow_{i+1}"
            )

    print("\n[*] Plotting individual normal flows...")
    for i, result in enumerate(normal_flows_results[:PLOT_MAX_FLOWS]):
        flow_key = result['flow_key']
        flow_obj = all_flows_raw.get(flow_key)
        if flow_obj and flow_key in flows_analysis_results:
            plot_entropy_over_time(
                flow_key,
                flow_obj.entropy_history,
                flows_analysis_results[flow_key],
                result,
                f"_normal_flow_{i+1}"
            )
            
    comparison_flows = []
    for result in attack_flows_results:
        flow_obj = all_flows_raw.get(result['flow_key'])
        if flow_obj and result['flow_key'] in flows_analysis_results:
            comparison_flows.append({
                'flow_key': result['flow_key'],
                'entropy_history': flow_obj.entropy_history,
                'analysis_data': flows_analysis_results[result['flow_key']],
                'detection_result': result
            })
        if len(comparison_flows) >= PLOT_MAX_FLOWS / 2:
            break

    normal_flows_added = 0
    for result in normal_flows_results:
        if normal_flows_added >= PLOT_MAX_FLOWS / 2:
            break
        flow_obj = all_flows_raw.get(result['flow_key'])
        if flow_obj and result['flow_key'] in flows_analysis_results:
            comparison_flows.append({
                'flow_key': result['flow_key'],
                'entropy_history': flow_obj.entropy_history,
                'analysis_data': flows_analysis_results[result['flow_key']],
                'detection_result': result
            })
            normal_flows_added += 1

    if comparison_flows:
        plot_comparison_of_flows(
            comparison_flows,
            "Comparison of Sample Normal and Attack Flow Entropies",
            "comparison_all_flows.png"
        )
    else:
        print("[!] Not enough flows with analysis data to generate a comparison plot.")

    end_time_total = time.time()
    print(f"\n--- Entropy Drift IDS finished in {end_time_total - start_time_total:.2f} seconds ---")

if __name__ == "__main__":
    main()