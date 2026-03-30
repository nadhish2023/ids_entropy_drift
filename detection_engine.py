from typing import Dict, List, Any, Tuple
from config import DETECTION_THRESHOLDS, MALICIOUS_IPS

class DetectionEngine:
    def __init__(self, thresholds: Dict[str, float]):
        self.thresholds = thresholds
        print(f"[*] DetectionEngine initialized with thresholds: {thresholds}")

    def _is_window_anomalous(self, window_analysis: Dict[str, Any]) -> bool:
        is_low_entropy = window_analysis['mean_entropy'] < self.thresholds['low_entropy_mean']
        is_high_variance = window_analysis['entropy_variance'] > self.thresholds['high_entropy_variance']
        is_high_drift = window_analysis['entropy_drift'] > self.thresholds['high_entropy_drift']

        return is_low_entropy or is_high_variance or is_high_drift

    def classify_flow(
        self,
        flow_key: Tuple[str, ...],
        flow_analysis_data: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        if not flow_analysis_data:
            return {
                'flow_key': flow_key,
                'predicted_label': 'NORMAL',
                'anomaly_windows_count': 0,
                'total_windows': 0,
                'anomaly_ratio': 0.0,
                'triggered_rules': []
            }

        anomaly_windows_count = 0
        total_windows = len(flow_analysis_data)
        triggered_rules_per_window = []

        for window_data in flow_analysis_data:
            is_anomalous = False
            current_window_rules = []

            if window_data['mean_entropy'] < self.thresholds['low_entropy_mean']:
                is_anomalous = True
                current_window_rules.append('low_entropy_mean')
            if window_data['entropy_variance'] > self.thresholds['high_entropy_variance']:
                is_anomalous = True
                current_window_rules.append('high_entropy_variance')
            if window_data['entropy_drift'] > self.thresholds['high_entropy_drift']:
                is_anomalous = True
                current_window_rules.append('high_entropy_drift')

            if is_anomalous:
                anomaly_windows_count += 1
                triggered_rules_per_window.append({'window_end_timestamp': window_data['window_end_timestamp'], 'rules': current_window_rules})

        anomaly_ratio = anomaly_windows_count / total_windows if total_windows > 0 else 0.0

        predicted_label = 'NORMAL'
        if anomaly_ratio >= self.thresholds['anomaly_ratio_threshold']:
            predicted_label = 'ATTACK'

        return {
            'flow_key': flow_key,
            'predicted_label': predicted_label,
            'anomaly_windows_count': anomaly_windows_count,
            'total_windows': total_windows,
            'anomaly_ratio': anomaly_ratio,
            'triggered_rules': triggered_rules_per_window
        }

    def classify_all_flows(
        self,
        all_flows_analysis: Dict[Tuple[str, ...], List[Dict[str, Any]]]
    ) -> List[Dict[str, Any]]:
        print(f"[*] Classifying {len(all_flows_analysis)} flows using detection thresholds...")
        detection_results = []
        for flow_key, analysis_data in all_flows_analysis.items():
            result = self.classify_flow(flow_key, analysis_data)
            detection_results.append(result)
        print(f"[*] Finished classifying flows. Detected {sum(1 for r in detection_results if r['predicted_label'] == 'ATTACK')} attack flows.")
        return detection_results

    def assign_ground_truth_labels(self, detection_results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        print("[*] Assigning simplified ground truth labels based on MALICIOUS_IPS...")
        for result in detection_results:
            flow_key = result['flow_key']
            ip1, _, ip2, _, _ = flow_key

            is_malicious = False
            if ip1 in MALICIOUS_IPS or ip2 in MALICIOUS_IPS:
                is_malicious = True
            
            result['true_label'] = 'ATTACK' if is_malicious else 'NORMAL'
        print("[*] Ground truth assignment complete.")
        return detection_results

if __name__ == "__main__":
    from packet_processor import read_pcap_and_extract_payloads
    from entropy_calculator import process_packets_for_entropy
    from flow_tracker import FlowTracker
    from drift_analyzer import analyze_all_flows_for_drift
    from config import PCAP_FILE, MIN_PAYLOAD_SIZE, FLOW_TIMEOUT_SECONDS, SLIDING_WINDOW_SIZE
    import time

    extracted_packets = read_pcap_and_extract_payloads(PCAP_FILE, MIN_PAYLOAD_SIZE)
    if not extracted_packets:
        print("No packets to process. Exiting detection_engine test.")
        exit()
    packets_with_entropy = process_packets_for_entropy(extracted_packets)

    flow_tracker = FlowTracker(FLOW_TIMEOUT_SECONDS)
    for pkt in packets_with_entropy:
        flow_tracker.add_packet_to_flow(pkt)
    if packets_with_entropy:
        flow_tracker.cleanup_inactive_flows(packets_with_entropy[-1]['timestamp'] + FLOW_TIMEOUT_SECONDS + 1)
    all_flows = flow_tracker.get_all_flows()

    flows_analysis_results = analyze_all_flows_for_drift(all_flows, SLIDING_WINDOW_SIZE)

    detection_engine = DetectionEngine(DETECTION_THRESHOLDS)
    detection_results = detection_engine.classify_all_flows(flows_analysis_results)
    detection_results = detection_engine.assign_ground_truth_labels(detection_results)

    print(f"\n[*] Total flows classified: {len(detection_results)}")
    print("\nSample of detection results (first 5 flows):")
    for i, result in enumerate(detection_results[:5]):
        print(f"Flow {i+1}: {result['flow_key']}")
        print(f"  Predicted Label: {result['predicted_label']}")
        print(f"  True Label: {result['true_label']}")
        print(f"  Anomaly Ratio: {result['anomaly_ratio']:.2f} ({result['anomaly_windows_count']}/{result['total_windows']})")
        print(f"  Triggered Rules in windows: {result['triggered_rules']}")
        print("-" * 20)