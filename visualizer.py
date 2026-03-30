import matplotlib.pyplot as plt
import os
from typing import List, Dict, Any, Tuple
import time
import numpy as np
from config import RESULTS_DIR

def plot_entropy_over_time(
    flow_key: Tuple[str, ...],
    entropy_history: List[Tuple[float, float]],
    analysis_data: List[Dict[str, Any]],
    detection_result: Dict[str, Any],
    filename_suffix: str = "",
    save_path: str = RESULTS_DIR
):
    if not entropy_history:
        print(f"[!] No entropy history for flow {flow_key}, skipping plot.")
        return

    timestamps = np.array([ts for ts, _ in entropy_history])
    entropies = np.array([ent for _, ent in entropy_history])

    start_time = timestamps[0]
    relative_timestamps = timestamps - start_time

    fig, ax = plt.subplots(figsize=(14, 6))

    ax.plot(relative_timestamps, entropies, label='Packet Entropy', marker='.', markersize=4, linestyle='-', alpha=0.6)

    if analysis_data:
        window_end_timestamps = np.array([d['window_end_timestamp'] for d in analysis_data])
        window_mean_entropies = np.array([d['mean_entropy'] for d in analysis_data])
        ax.plot(window_end_timestamps - start_time, window_mean_entropies, label='Window Mean Entropy', color='orange', linewidth=2, alpha=0.8)

        anomalous_windows = [
            window['window_end_timestamp'] for window in detection_result.get('triggered_rules', [])
        ]
        for aw_ts in anomalous_windows:
            idx = np.where(window_end_timestamps == aw_ts)[0]
            if len(idx) > 0:
                ax.axvline(x=aw_ts - start_time, color='red', linestyle='--', alpha=0.7, label='_Anomalous Window')

    title_label = f"Flow {flow_key}\nPredicted: {detection_result['predicted_label']} | True: {detection_result.get('true_label', 'N/A')}"
    if 'anomaly_ratio' in detection_result:
        title_label += f" | Anomaly Ratio: {detection_result['anomaly_ratio']:.2f}"

    ax.set_title(title_label, fontsize=14)
    ax.set_xlabel("Time (seconds relative to flow start)", fontsize=12)
    ax.set_ylabel("Shannon Entropy (bits)", fontsize=12)
    ax.grid(True, linestyle='--', alpha=0.7)
    ax.legend()

    if relative_timestamps[-1] > 3600:
        ax.xaxis.set_major_formatter(plt.FuncFormatter(lambda x, p: time.strftime('%H:%M:%S', time.gmtime(x))))
    elif relative_timestamps[-1] > 60:
        ax.xaxis.set_major_formatter(plt.FuncFormatter(lambda x, p: time.strftime('%M:%S', time.gmtime(x))))

    plt.tight_layout()
    
    flow_id_str = str(flow_key).replace('(', '').replace(')', '').replace("'", "").replace(', ', '_')
    plot_filename = f"flow_entropy_{flow_id_str}{filename_suffix}.png"
    plt.savefig(os.path.join(save_path, plot_filename))
    plt.close(fig)
    print(f"[*] Saved plot for flow {flow_key} to {os.path.join(save_path, plot_filename)}")

def plot_comparison_of_flows(
    flows_to_plot: List[Dict[str, Any]],
    title: str,
    filename: str,
    save_path: str = RESULTS_DIR
):
    if not flows_to_plot:
        print(f"[!] No flows to plot for comparison: {title}, skipping.")
        return

    fig, ax = plt.subplots(figsize=(16, 8))
    
    colors = plt.cm.get_cmap('tab10', len(flows_to_plot))

    max_relative_time = 0

    for i, flow_data in enumerate(flows_to_plot):
        flow_key = flow_data['flow_key']
        entropy_history = flow_data['entropy_history']
        detection_result = flow_data['detection_result']

        if not entropy_history:
            continue

        timestamps = np.array([ts for ts, _ in entropy_history])
        entropies = np.array([ent for _, ent in entropy_history])

        start_time = timestamps[0]
        relative_timestamps = timestamps - start_time
        max_relative_time = max(max_relative_time, relative_timestamps[-1])

        label = f"Flow {flow_key} (Pred: {detection_result['predicted_label']}, True: {detection_result.get('true_label', 'N/A')})"
        ax.plot(relative_timestamps, entropies, label=label, marker='.', markersize=2, linestyle='-', alpha=0.6, color=colors(i))

    ax.set_title(title, fontsize=16)
    ax.set_xlabel("Time (seconds relative to individual flow start)", fontsize=12)
    ax.set_ylabel("Shannon Entropy (bits)", fontsize=12)
    ax.grid(True, linestyle='--', alpha=0.7)
    ax.legend(loc='upper right', bbox_to_anchor=(1.25, 1))

    ax.set_xlim(left=0, right=max_relative_time + 10)

    plt.tight_layout()
    plt.savefig(os.path.join(save_path, filename))
    plt.close(fig)
    print(f"[*] Saved comparison plot '{title}' to {os.path.join(save_path, filename)}")

if __name__ == "__main__":
    print("This module is typically tested as part of the main execution flow.")
    print("To test, run main.py and check the 'results/' directory for plots.")

    flow_key_single = ('192.168.1.1', '80', '10.0.0.1', '54321', 'tcp')
    entropy_hist_single = [(100.0 + i, 7.5 + np.sin(i/10.0)*0.1 + (i/1000.0 if i < 500 else 0)) for i in range(1000)]
    analysis_data_single = [{'window_end_timestamp': 100.0 + i*10 + 9, 'mean_entropy': np.mean([e for ts, e in entropy_hist_single[i*10:(i+1)*10]]), 'entropy_variance': 0.05, 'entropy_drift': 0.2} for i in range(len(entropy_hist_single)//10)]
    detection_result_single = {
        'predicted_label': 'NORMAL',
        'true_label': 'NORMAL',
        'anomaly_ratio': 0.05,
        'triggered_rules': [{'window_end_time': 100.0 + 50*10 + 9, 'rules': ['high_entropy_drift']}]
    }

    flows_for_comparison = [
        {
            'flow_key': ('192.168.1.1', '80', '10.0.0.1', '54321', 'tcp'),
            'entropy_history': [(100.0 + i, 7.5 + np.sin(i/10.0)*0.1 + (i/1000.0 if i < 500 else 0)) for i in range(200)],
            'detection_result': {'predicted_label': 'NORMAL', 'true_label': 'NORMAL'}
        },
        {
            'flow_key': ('192.168.1.100', '443', '10.0.0.2', '12345', 'tcp'),
            'entropy_history': [(200.0 + i, 7.0 + np.cos(i/5.0)*0.5 + (i/50.0 if i > 100 else 0)) for i in range(150)],
            'detection_result': {'predicted_label': 'ATTACK', 'true_label': 'ATTACK'}
        }
    ]