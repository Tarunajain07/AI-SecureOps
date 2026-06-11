import logging
import pandas as pd
from ai.model import AnomalyDetector, DEFAULT_MODEL_PATH
# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] (%(name)s): %(message)s"
)
logger = logging.getLogger("AITrain")
def train_and_persist_model(
    df: pd.DataFrame,
    model_path: str = DEFAULT_MODEL_PATH,
    contamination: float = 0.05
) -> bool:
    """
    Utility function to train an Isolation Forest anomaly detection model
    on a DataFrame of traffic features and persist it using joblib.
    Args:
        df (pd.DataFrame): Training DataFrame containing packet metadata.
        model_path (str): File destination path for the trained model.
        contamination (float): The proportion of outliers in the data set.
    Returns:
        bool: True if training and saving succeeded, False otherwise.
    """
    logger.info(f"Initiating training script. Dataset rows: {len(df)}")
    
    if df.empty:
        logger.error("Dataset is empty. Cannot train model.")
        return False
    try:
        # Instantiate model wrapper
        detector = AnomalyDetector(contamination=contamination)
        
        # Train model
        detector.train(df)
        
        # Save model to disk
        detector.save(model_path)
        
        logger.info(f"AI model successfully trained and persisted at {model_path}")
        return True
    except Exception as e:
        logger.error(f"Failed to train and persist AI model: {e}", exc_info=True)
        return False
