
# Encrypted Traffic IDS: Entropy Drift Analyzer

This project implements a research-level Intrusion Detection System (IDS) for **encrypted network traffic**. It operates without decryption, analyzing the statistical randomness (Shannon entropy) of packet payloads to detect anomalies. The core idea is to identify "entropy drift"—significant changes in payload randomness over time within network flows—as an indicator of potential intrusions.

## Key Features

*   **Payload-Agnostic:** Analyzes encrypted traffic without decryption.
*   **Entropy Drift Detection:** Monitors mean, variance, and max-min drift of Shannon entropy in packet payloads.
*   **Flow-Based Analysis:** Groups packets into network flows for temporal anomaly detection.
*   **Lightweight & Interpretable:** Uses simple statistical features and threshold-based rules.
*   **Visualization:** Generates plots to illustrate entropy behavior in flows.


## Getting Started

### Prerequisites

*   Python 3.8+
*   **Npcap (Windows users):** Required for `Scapy`. Download from [Npcap.com](https://npcap.com/) and install with "WinPcap API-compatible Mode" enabled.

### Installation

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/nadhish2023/ids_entropy_drift.git
    cd ids_entropy_drift
    ```

2.  **Activate a virtual environment:**
    ```bash
    python -m venv venv
    .\venv\Scripts\Activate.ps1   # Windows PowerShell
    # source venv/bin/activate    # Linux/macOS
    ```

3.  **Install dependencies:**
    ```bash
    pip install -r requirements.txt
    ```

### Dataset

*   A small `sample.pcap` is included in the `data/` directory for quick testing.
*   For meaningful results, download a research-grade dataset like **CTU-13** (e.g., Scenario 8: `botnet-capture-20110815-rbot-dos.pcap` [10]) or CICIDS 2017.
*   **Update `config.py`:**
    *   Set `PCAP_FILE` to your chosen dataset.
    *   Update `MALICIOUS_IPS` with known attacker IPs from your dataset's labels for evaluation.
    *   Adjust `MIN_PAYLOAD_SIZE` and `SLIDING_WINDOW_SIZE` for optimal analysis (e.g., `50` and `20` respectively for encrypted traffic).

## Running the IDS

```bash
(venv) python main.py
```

The script will process the PCAP, perform analysis, output detection metrics, and save visualization plots in the `results/` directory.