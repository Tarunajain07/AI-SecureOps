import logging
import os
import ipaddress
from typing import Dict, Any, List, Tuple
import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib
# Configure logging for the AI module
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] (%(name)s): %(message)s"
)
logger = logging.getLogger("AIModel")
DEFAULT_MODEL_PATH = "/Users/taru/.gemini/antigravity/scratch/AI-SecureOps/models/anomaly_model.joblib"
class AnomalyDetector:
    """Wrapper class for scikit-learn Isolation Forest model training, serialization, and features."""
    def __init__(self, contamination: float = 0.05) -> None:
        """
        Initializes the anomaly detector.
        Args:
            contamination (float): The proportion of outliers in the data set.
        """
        self.contamination = contamination
        self.model: Optional[IsolationForest] = None
        logger.info(f"Initialized AnomalyDetector with contamination={contamination}")
    @staticmethod
    def ip_to_int(ip_str: Any) -> float:
        """
        Converts an IP address string to its integer representation.
        Handles IPv4, IPv6, and unknown values gracefully.
        Args:
            ip_str (Any): The IP address representation (string or object).
        Returns:
            float: Integer value of IP, or 0 if conversion fails.
        """
        if not isinstance(ip_str, str):
            return 0.0
            
        ip_str = ip_str.strip()
        try:
            # Handle local or loopback domains
            if ip_str.lower() in ["localhost", "localhost.localdomain"]:
                return 2130706433.0  # 127.0.0.1 as int
            return float(int(ipaddress.ip_address(ip_str)))
        except ValueError:
            # Default fallback for unparseable IPs or hostnames
            return 0.0
    @staticmethod
    def preprocess_features(df: pd.DataFrame) -> pd.DataFrame:
        """
        Preprocesses a network traffic DataFrame into pure numerical features
        suitable for training or running predictions with scikit-learn.
        Args:
            df (pd.DataFrame): Input DataFrame containing packet features.
        Returns:
            pd.DataFrame: Numerical features DataFrame.
        """
        logger.debug("Preprocessing DataFrame for Isolation Forest.")
        
        # Make a copy to prevent SettingWithCopyWarning
        processed_df = pd.DataFrame()
        # 1. Packet Length (Numeric)
        if "packet_length" in df.columns:
            processed_df["packet_length"] = pd.to_numeric(df["packet_length"], errors="coerce").fillna(0.0)
        elif "size_bytes" in df.columns:
            processed_df["packet_length"] = pd.to_numeric(df["size_bytes"], errors="coerce").fillna(0.0)
        else:
            processed_df["packet_length"] = 0.0
        # 2. Protocol Label Encoding
        # Common protocols mapped to integers, others as 0
        if "protocol" in df.columns:
            proto_map = {"TCP": 6, "UDP": 17, "ICMP": 1, "IP": 0}
            processed_df["protocol_encoded"] = df["protocol"].map(proto_map).fillna(0).astype(float)
        else:
            processed_df["protocol_encoded"] = 0.0
        # 3. Port Numbers
        # Parse ports as numeric; fill 'N/A' or empty values with 0
        for port_col, new_name in [("src_port", "src_port_num"), ("dst_port", "dst_port_num")]:
            if port_col in df.columns:
                processed_df[new_name] = pd.to_numeric(df[port_col], errors="coerce").fillna(0.0)
            else:
                processed_df[new_name] = 0.0
        # 4. IP Addresses transformed to numeric integers
        src_ip_col = "source_ip" if "source_ip" in df.columns else "src_ip"
        dst_ip_col = "destination_ip" if "destination_ip" in df.columns else "dst_ip"
        if src_ip_col in df.columns:
            processed_df["src_ip_int"] = df[src_ip_col].apply(AnomalyDetector.ip_to_int)
        else:
            processed_df["src_ip_int"] = 0.0
        if dst_ip_col in df.columns:
            processed_df["dst_ip_int"] = df[dst_ip_col].apply(AnomalyDetector.ip_to_int)
        else:
            processed_df["dst_ip_int"] = 0.0
        # 5. Timestamp hour extraction
        if "timestamp" in df.columns:
            try:
                times = pd.to_datetime(df["timestamp"], errors="coerce")
                processed_df["hour"] = times.dt.hour.fillna(12.0)
            except Exception:
                processed_df["hour"] = 12.0
        else:
            processed_df["hour"] = 12.0
        return processed_df
    def train(self, df: pd.DataFrame) -> None:
        """
        Trains the Isolation Forest model on the numerical features of the DataFrame.
        Args:
            df (pd.DataFrame): Training data containing packet features.
        """
        try:
            logger.info("Starting training of Isolation Forest anomaly detector.")
            X = self.preprocess_features(df)
            
            # Instantiate and fit Isolation Forest
            self.model = IsolationForest(
                contamination=self.contamination,
                random_state=42,
                n_jobs=-1
            )
            self.model.fit(X)
            logger.info("Model training completed successfully.")
            
        except Exception as e:
            logger.error(f"Error during model training: {e}", exc_info=True)
            raise e
    def save(self, file_path: str = DEFAULT_MODEL_PATH) -> None:
        """
        Saves the trained Isolation Forest model to a joblib file.
        Args:
            file_path (str): Path to write the joblib file.
        """
        if self.model is None:
            logger.error("No model is trained yet. Cannot save.")
            raise ValueError("Cannot save an untrained model.")
        try:
            # Ensure folder exists
            os.makedirs(os.path.dirname(file_path), exist_ok=True)
            logger.info(f"Saving Isolation Forest model to: {file_path}")
            joblib.dump(self.model, file_path)
            logger.info("Model saved successfully.")
        except Exception as e:
            logger.error(f"Error saving model: {e}", exc_info=True)
            raise e
    def load(self, file_path: str = DEFAULT_MODEL_PATH) -> None:
        """
        Loads a pre-trained Isolation Forest model from a joblib file.
        Args:
            file_path (str): Path to load the model from.
        """
        if not os.path.exists(file_path):
            logger.warning(f"Model file not found at {file_path}. Load aborted.")
            raise FileNotFoundError(f"Model file not found: {file_path}")
        try:
            logger.info(f"Loading Isolation Forest model from: {file_path}")
            self.model = joblib.load(file_path)
            logger.info("Model loaded successfully.")
        except Exception as e:
            logger.error(f"Error loading model: {e}", exc_info=True)
            raise e
