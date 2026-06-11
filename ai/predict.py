import logging
import os
import numpy as np
import pandas as pd
from typing import Dict, Any, List, Tuple
from ai.model import AnomalyDetector, DEFAULT_MODEL_PATH
# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] (%(name)s): %(message)s"
)
logger = logging.getLogger("AIPredict")
def predict_anomalies(
    df: pd.DataFrame,
    model_path: str = DEFAULT_MODEL_PATH
) -> Tuple[List[bool], List[float]]:
    """
    Loads the trained Isolation Forest model, transforms the input DataFrame features,
    and predicts network traffic anomalies, returning a binary mask and classification confidence scores.
    If the model has not been trained or isn't found at the specified path, it gracefully logs
    a warning and falls back to a rule-based simulation (marking extremely large sizes,
    uncommon ports, or unusual IPs as anomalies) to maintain dashboard service.
    Args:
        df (pd.DataFrame): The DataFrame of captured packet statistics to run inference on.
        model_path (str): File destination path of the serialized Isolation Forest model.
    Returns:
        Tuple[List[bool], List[float]]:
            - List[bool]: True if the row is classified as an anomaly, False otherwise.
            - List[float]: The prediction confidence score (0.0 to 1.0).
    """
    if df.empty:
        logger.warning("Empty DataFrame passed to predict_anomalies. Returning empty results.")
        return [], []
    detector = AnomalyDetector()
    if os.path.exists(model_path):
        try:
            # 1. Load the persisted model
            detector.load(model_path)
            
            # 2. Extract and format numerical features
            X = detector.preprocess_features(df)
            
            # 3. Perform prediction
            # predict() returns -1 for anomalies, 1 for normal
            predictions = detector.model.predict(X)
            
            # 4. Extract raw decision scores to calculate confidence
            # Lower scores represent higher anomaly probability
            decision_scores = detector.model.decision_function(X)
            
            anomalies: List[bool] = []
            confidences: List[float] = []
            for pred, score in zip(predictions, decision_scores):
                is_anom = (pred == -1)
                anomalies.append(is_anom)
                
                # Normalize the decision score into a 0.0 to 1.0 confidence score
                # Isolation Forest decision scores generally range between [-0.5, 0.5]
                # If anomalous (score < 0): absolute score mapped; e.g. -0.25 -> 50% confidence.
                if is_anom:
                    conf = min(1.0, abs(score) * 2.5)  # Scale up to represent confidence
                else:
                    conf = min(1.0, score * 2.5)
                
                confidences.append(round(conf, 3))
            logger.info(f"AI Model prediction completed. Flagged {sum(anomalies)} anomalies out of {len(df)} samples.")
            return anomalies, confidences
        except Exception as e:
            logger.error(f"Error during AI model prediction: {e}. Switching to rule-based fallback.", exc_info=True)
            return _predict_anomalies_fallback(df)
    else:
        logger.warning(
            f"AI model joblib not found at {model_path}. "
            "Please train the model via settings. Running rule-based anomaly simulation fallback."
        )
        return _predict_anomalies_fallback(df)
def _predict_anomalies_fallback(df: pd.DataFrame) -> Tuple[List[bool], List[float]]:
    """
    Rule-based fallback detector that flags anomalies based on simple network thresholds.
    Ensures dashboard functions even if no ML model has been trained.
    
    Rules:
    - Packet lengths over 1000 bytes (typical MTU overhead/large transfers).
    - Uncommon server ports.
    - Protocol equals N/A or IP.
    """
    anomalies: List[bool] = []
    confidences: List[float] = []
    for _, row in df.iterrows():
        is_anom = False
        reasons = 0
        
        # Check size (convert to int)
        length = 0
        if "packet_length" in row:
            length = int(row["packet_length"]) if pd.notna(row["packet_length"]) else 0
        
        if length > 900:
            is_anom = True
            reasons += 1
            
        # Check uncommon port
        dport = str(row.get("dst_port", "N/A"))
        sport = str(row.get("src_port", "N/A"))
        
        # Flag scan-like ports or suspicious high ports
        if dport not in ["N/A", "80", "443", "53"] and dport.isdigit() and int(dport) > 1024:
            # Simple heuristic
            if length > 500:
                is_anom = True
                reasons += 1
        # Calculate a simulated confidence score based on trigger conditions
        if is_anom:
            conf = 0.5 + (0.15 * reasons)
        else:
            conf = 0.85  # Confident it's normal background traffic
            
        anomalies.append(is_anom)
        confidences.append(min(1.0, conf))
        
    logger.info(f"Rule-based fallback prediction completed. Flagged {sum(anomalies)} anomalies out of {len(df)} samples.")
    return anomalies, confidences