import logging
import os
from typing import List, Dict, Any, Optional
import pandas as pd
# Configure logging for the analyzer module
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] (%(name)s): %(message)s"
)
logger = logging.getLogger("FeatureExtractor")
class PacketFeatureExtractor:
    """Extracts features from network packets and handles tabular conversion and export."""
    @staticmethod
    def to_dataframe(packets: List[Dict[str, Any]]) -> pd.DataFrame:
        """
        Converts a list of parsed packet dictionaries into a sanitized pandas DataFrame.
        Ensures the required machine learning and security analysis columns exist.
        Args:
            packets (List[Dict[str, Any]]): A list of parsed packet metadata dicts.
        Returns:
            pd.DataFrame: A DataFrame with normalized columns:
                          - source_ip
                          - destination_ip
                          - protocol
                          - packet_length
                          - timestamp
                          - (and optional ports/summaries if present)
        """
        logger.info(f"Extracting features and converting {len(packets)} packets to DataFrame.")
        
        if not packets:
            logger.warning("No packets provided for feature extraction. Returning empty DataFrame.")
            return pd.DataFrame(columns=[
                "timestamp", "source_ip", "destination_ip", "protocol", "packet_length"
            ])
        try:
            # Load raw dictionaries into DataFrame
            df = pd.DataFrame(packets)
            # Map the parsed fields to the requested feature names
            column_mapping = {
                "src_ip": "source_ip",
                "dst_ip": "destination_ip",
                "size_bytes": "packet_length",
                "timestamp": "timestamp",
                "protocol": "protocol"
            }
            # Rename columns if they exist in the input dictionaries
            rename_dict = {k: v for k, v in column_mapping.items() if k in df.columns}
            df = df.rename(columns=rename_dict)
            # Ensure all requested columns are present (fill with defaults if missing)
            required_cols = ["timestamp", "source_ip", "destination_ip", "protocol", "packet_length"]
            for col in required_cols:
                if col not in df.columns:
                    df[col] = None
                    logger.debug(f"Required column '{col}' missing from packet data; initialized as None.")
            # Reorder DataFrame to prioritize requested features
            all_cols = required_cols + [col for col in df.columns if col not in required_cols]
            df = df[all_cols]
            logger.info("Feature extraction completed successfully.")
            return df
        except Exception as e:
            logger.error(f"Error during packet feature extraction: {e}", exc_info=True)
            # Return empty skeleton on failure
            return pd.DataFrame(columns=[
                "timestamp", "source_ip", "destination_ip", "protocol", "packet_length"
            ])
    @staticmethod
    def export_to_csv(df: pd.DataFrame, file_path: str) -> bool:
        """
        Exports the extracted features DataFrame to a CSV file.
        Args:
            df (pd.DataFrame): The DataFrame to export.
            file_path (str): Output path to write the CSV.
        Returns:
            bool: True if export was successful, False otherwise.
        """
        if df.empty:
            logger.warning("Attempted to export an empty DataFrame. CSV not written.")
            return False
        try:
            # Ensure the output directory exists
            output_dir = os.path.dirname(file_path)
            if output_dir:
                os.makedirs(output_dir, exist_ok=True)
            logger.info(f"Exporting packet features to CSV at: {file_path}")
            df.to_csv(file_path, index=False, encoding="utf-8")
            logger.info("CSV export finished successfully.")
            return True
        except Exception as e:
            logger.error(f"Failed to export features to CSV: {e}", exc_info=True)
            return False
