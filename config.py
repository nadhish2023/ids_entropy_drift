import os

PCAP_FILE = os.path.join('data', 'botnet-capture-20110815-rbot-dos.pcap')

RESULTS_DIR = 'results'
os.makedirs(RESULTS_DIR, exist_ok=True)

MIN_PAYLOAD_SIZE = 50

FLOW_TIMEOUT_SECONDS = 60

SLIDING_WINDOW_SIZE = 20

DETECTION_THRESHOLDS = {
    'low_entropy_mean': 6.0,
    'high_entropy_variance': 0.1,
    'high_entropy_drift': 1.0,
    'anomaly_ratio_threshold': 0.3
}

MALICIOUS_IPS = {
    '147.32.84.165',
    '147.32.84.200',
    '147.32.84.204'
}

PLOT_MAX_FLOWS = 5