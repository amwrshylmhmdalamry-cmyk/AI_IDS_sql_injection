# config_settings.py - الإعدادات والثوابت
import os

WINDOW_WIDTH = 1400
WINDOW_HEIGHT = 900
MODELS_DIR = "ai_models"
os.makedirs(MODELS_DIR, exist_ok=True)

DATASET_IDS = os.path.join(MODELS_DIR, "KDDTest+.csv")
DATASET_SQLI = os.path.join(MODELS_DIR, "sql_injection_dataset.csv")
DATASET_XSS = os.path.join(MODELS_DIR, "XSS_dataset.csv")
DATASET_CMDI = os.path.join(MODELS_DIR, "command_injection.csv")



MODEL_IDS_SVM = os.path.join(MODELS_DIR, "ids_svm.pkl")
MODEL_IDS_RF = os.path.join(MODELS_DIR, "ids_rf.pkl")
MODEL_IDS_CNN = os.path.join(MODELS_DIR, "ids_cnn.h5")
MODEL_IDS_SCALER = os.path.join(MODELS_DIR, "ids_scaler.pkl")
MODEL_IDS_ENCODER = os.path.join(MODELS_DIR, "ids_encoder.pkl")

MODEL_SQLI = os.path.join(MODELS_DIR, "sqli_model.pkl")
MODEL_XSS = os.path.join(MODELS_DIR, "xss_model.pkl")
MODEL_CMDI = os.path.join(MODELS_DIR, "cmdi_model.pkl")