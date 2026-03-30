from typing import List, Dict, Tuple, Any

def evaluate_performance(
    detection_results: List[Dict[str, Any]]
) -> Dict[str, float]:
    if not detection_results:
        print("[!] No detection results to evaluate.")
        return {}

    true_positives = 0
    false_positives = 0
    true_negatives = 0
    false_negatives = 0

    for result in detection_results:
        predicted = result['predicted_label']
        true = result['true_label']

        if predicted == 'ATTACK' and true == 'ATTACK':
            true_positives += 1
        elif predicted == 'ATTACK' and true == 'NORMAL':
            false_positives += 1
        elif predicted == 'NORMAL' and true == 'NORMAL':
            true_negatives += 1
        elif predicted == 'NORMAL' and true == 'ATTACK':
            false_negatives += 1

    total_samples = len(detection_results)

    accuracy = (true_positives + true_negatives) / total_samples if total_samples > 0 else 0.0
    
    precision = true_positives / (true_positives + false_positives) if (true_positives + false_positives) > 0 else 0.0
    
    recall = true_positives / (true_positives + false_negatives) if (true_positives + false_negatives) > 0 else 0.0
    
    f1_score = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

    metrics = {
        'Total Samples': total_samples,
        'True Positives (TP)': true_positives,
        'False Positives (FP)': false_positives,
        'True Negatives (TN)': true_negatives,
        'False Negatives (FN)': false_negatives,
        'Accuracy': accuracy,
        'Precision': precision,
        'Recall': recall,
        'F1-Score': f1_score
    }

    print("\n--- Evaluation Metrics ---")
    for k, v in metrics.items():
        if isinstance(v, float):
            print(f"{k}: {v:.4f}")
        else:
            print(f"{k}: {v}")
    print("--------------------------")

    return metrics

if __name__ == "__main__":
    dummy_results = [
        {'predicted_label': 'ATTACK', 'true_label': 'ATTACK'},
        {'predicted_label': 'NORMAL', 'true_label': 'ATTACK'},
        {'predicted_label': 'ATTACK', 'true_label': 'NORMAL'},
        {'predicted_label': 'NORMAL', 'true_label': 'NORMAL'},
        {'predicted_label': 'ATTACK', 'true_label': 'ATTACK'},
        {'predicted_label': 'NORMAL', 'true_label': 'NORMAL'},
        {'predicted_label': 'NORMAL', 'true_label': 'ATTACK'},
        {'predicted_label': 'ATTACK', 'true_label': 'ATTACK'},
    ]
    evaluate_performance(dummy_results)

    dummy_results_no_attacks = [
        {'predicted_label': 'NORMAL', 'true_label': 'NORMAL'},
        {'predicted_label': 'NORMAL', 'true_label': 'NORMAL'},
        {'predicted_label': 'NORMAL', 'true_label': 'NORMAL'},
    ]
    evaluate_performance(dummy_results_no_attacks)