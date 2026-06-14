# ai_trainer.py - تدريب نماذج الذكاء الاصطناعي
import os
import time
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.svm import SVC
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
import tensorflow as tf
from tensorflow.keras.models import Sequential, load_model, Model
from tensorflow.keras.layers import Dense, Dropout, Flatten, GlobalAveragePooling2D, Input
from tensorflow.keras.utils import to_categorical
from tensorflow.keras.applications import MobileNetV2
from tensorflow.keras.applications.mobilenet_v2 import preprocess_input
from tensorflow.keras.preprocessing.image import load_img, img_to_array
import joblib
from PIL import Image

from config_settings import (
     DATASET_IDS, DATASET_SQLI, DATASET_XSS,
    DATASET_CMDI,
    MODEL_IDS_SVM, MODEL_IDS_CNN,
     MODEL_SQLI, MODEL_XSS, MODEL_CMDI,
    
)

os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3'
os.environ['TF_ENABLE_ONEDNN_OPTS'] = '0'
import warnings
warnings.filterwarnings('ignore')

AI_AVAILABLE = False
try:
    AI_AVAILABLE = True
    print("✅ مكتبات الذكاء الاصطناعي تم تحميلها بنجاح")
except ImportError as e:
    print(f"⚠️ بعض مكتبات الذكاء الاصطناعي غير مثبتة: {e}")

class SecurityTrainer:
    def __init__(self, force_retrain=True):
       
        self.ids_svm = None
        self.ids_rf = None
        self.ids_cnn = None
        self.ids_scaler = None
        self.ids_encoder = None
        self.sqli_model = None
        self.sqli_vec = None
        self.xss_model = None
        self.xss_vec = None
        self.cmdi_model = None
        self.cmdi_vec = None
        self.force_retrain = force_retrain

        print("\n" + "="*80)
        print("🛡️ بدء تهيئة نظام التدريب المتكامل")
        print("="*80)

        total_start = time.time()
        self.train_all()
        total_time = time.time() - total_start

        print("\n" + "="*80)
        print(f"✅ جميع النماذج جاهزة! (إجمالي الوقت: {total_time:.1f} ثانية)")
        print("="*80)

    def train_all(self):
       
        self.train_ids()
        self.train_sqli()
        self.train_xss()
        self.train_cmdi()
        
        

    def _parse_labels(self, y_series, name):
        bad_indicators = ["bad", "malicious", "1", "true", "anomalous", "attack", "sqli", "xss", "cmdi"]
        cleaned = y_series.astype(str).str.lower().str.strip()
        y_numeric = cleaned.apply(lambda x: 1 if any(b in x for b in bad_indicators) else 0).values
        print(f"   📊 [{name}]: {sum(y_numeric==1)} ضار | {sum(y_numeric==0)} آمن")
        return y_numeric

    
    def train_ids(self):
        print("\n🛡️ تدريب نماذج IDS")
        if not self.force_retrain and os.path.exists(MODEL_IDS_SVM):
            try:
                self.ids_svm = joblib.load(MODEL_IDS_SVM)
                self.ids_rf = joblib.load(MODEL_IDS_RF)
                self.ids_cnn = load_model(MODEL_IDS_CNN)
                self.ids_scaler = joblib.load(MODEL_IDS_SCALER)
                self.ids_encoder = joblib.load(MODEL_IDS_ENCODER)
                print(f"   ✅ تم تحميل النماذج المحفوظة")
                return
            except: pass
        
        if not os.path.exists(DATASET_IDS):
            print(f"   ⚠️ {DATASET_IDS} غير موجود")
            return
        
        try:
            cols = ['duration','protocol_type','service','flag','src_bytes','dst_bytes','land',
                   'wrong_fragment','urgent','hot','num_failed_logins','logged_in','num_compromised',
                   'root_shell','su_attempted','num_root','num_file_creations','num_shells',
                   'num_access_files','num_outbound_cmds','is_host_login','is_guest_login','count',
                   'srv_count','serror_rate','srv_serror_rate','rerror_rate','srv_rerror_rate',
                   'same_srv_rate','diff_srv_rate','srv_diff_host_rate','dst_host_count',
                   'dst_host_srv_count','dst_host_same_srv_rate','dst_host_diff_srv_rate',
                   'dst_host_same_src_port_rate','dst_host_srv_diff_host_rate','dst_host_serror_rate',
                   'dst_host_srv_serror_rate','dst_host_rerror_rate','dst_host_srv_rerror_rate',
                   'label','difficulty']
            
            df = pd.read_csv(DATASET_IDS, names=cols)
            for c in ['protocol_type','service','flag']:
                df[c] = pd.Categorical(df[c]).codes
            
            X = df.drop(['label','difficulty'], axis=1, errors='ignore').values
            self.ids_encoder = LabelEncoder()
            y = self.ids_encoder.fit_transform(df['label'].values)
            self.ids_scaler = StandardScaler()
            X = self.ids_scaler.fit_transform(X)
            
            n = min(10000, len(X))
            self.ids_svm = SVC(kernel='rbf', probability=True, random_state=42)
            self.ids_svm.fit(X[:n], y[:n])
            
            self.ids_rf = RandomForestClassifier(n_estimators=50, random_state=42, n_jobs=-1)
            self.ids_rf.fit(X[:n], y[:n])
            
            y_cnn = to_categorical(y[:n])
            self.ids_cnn = Sequential([
                Dense(128, activation='relu', input_shape=(X.shape[1],)),
                Dropout(0.3), Dense(64, activation='relu'), Dropout(0.2),
                Dense(y_cnn.shape[1], activation='softmax')
            ])
            self.ids_cnn.compile(optimizer='adam', loss='categorical_crossentropy', metrics=['accuracy'])
            self.ids_cnn.fit(X[:n], y_cnn, epochs=10, batch_size=64, verbose=0)
            
            joblib.dump(self.ids_svm, MODEL_IDS_SVM)
            joblib.dump(self.ids_rf, MODEL_IDS_RF)
            
            print(f"   ✅ تم التدريب")
        except Exception as e: print(f"   ❌ خطأ: {e}")

    def train_sqli(self):
        print("\n💉 تدريب نموذج SQL Injection")
        if not self.force_retrain and os.path.exists(MODEL_SQLI):
            try:
                saved = joblib.load(MODEL_SQLI)
                self.sqli_model = saved['model']
                self.sqli_vec = saved['vectorizer']
                print(f"   ✅ تم تحميل النموذج المحفوظ")
                return
            except: pass
        
        if not os.path.exists(DATASET_SQLI):
            print(f"   ⚠️ {DATASET_SQLI} غير موجود")
            return
        
        try:
            df = pd.read_csv(DATASET_SQLI)
            col1, col2 = df.columns[0], df.columns[-1]
            df = df.dropna(subset=[col1, col2])
            df[col1] = df[col1].astype(str).str.lower().str.strip()
            y = self._parse_labels(df[col2], "SQLi")
            if sum(y == 1) == 0: return
            
            self.sqli_vec = TfidfVectorizer(analyzer='char', ngram_range=(2,4), max_features=10000)
            X = self.sqli_vec.fit_transform(df[col1])
            self.sqli_model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
            self.sqli_model.fit(X, y)
            
            joblib.dump({'model': self.sqli_model, 'vectorizer': self.sqli_vec}, MODEL_SQLI)
            print(f"   ✅ تم التدريب")
        except Exception as e: print(f"   ❌ خطأ: {e}")

    def predict_sqli(self, payload):
        if self.sqli_model is None or self.sqli_vec is None:
            return None, 0.0
        try:
            payload = payload.lower().strip()
            vec = self.sqli_vec.transform([payload])
            prob = self.sqli_model.predict_proba(vec)[0]
            is_malicious = self.sqli_model.predict(vec)[0] == 1
            confidence = prob[1] if is_malicious else prob[0]
            return is_malicious, confidence
        except:
            return None, 0.0

    def train_xss(self):
        print("\n📜 تدريب نموذج XSS")
        if not self.force_retrain and os.path.exists(MODEL_XSS):
            try:
                saved = joblib.load(MODEL_XSS)
                self.xss_model = saved['model']
                self.xss_vec = saved['vectorizer']
                print(f"   ✅ تم تحميل النموذج المحفوظ")
                return
            except: pass
        
        if not os.path.exists(DATASET_XSS):
            print(f"   ⚠️ {DATASET_XSS} غير موجود")
            return
        
        try:
            df = pd.read_csv(DATASET_XSS)
            col1 = df.columns[1] if len(df.columns) > 1 else df.columns[0]
            col2 = df.columns[2] if len(df.columns) > 2 else df.columns[-1]
            df = df.dropna(subset=[col1, col2])
            df[col1] = df[col1].astype(str).str.lower().str.strip()
            y = self._parse_labels(df[col2], "XSS")
            if sum(y == 1) == 0: return
            
            self.xss_vec = TfidfVectorizer(analyzer='char', ngram_range=(2,4), max_features=10000)
            X = self.xss_vec.fit_transform(df[col1])
            self.xss_model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
            self.xss_model.fit(X, y)
            
            joblib.dump({'model': self.xss_model, 'vectorizer': self.xss_vec}, MODEL_XSS)
            print(f"   ✅ تم التدريب")
        except Exception as e: print(f"   ❌ خطأ: {e}")

    def predict_xss(self, payload):
        if self.xss_model is None or self.xss_vec is None:
            return None, 0.0
        try:
            payload = payload.lower().strip()
            vec = self.xss_vec.transform([payload])
            prob = self.xss_model.predict_proba(vec)[0]
            is_malicious = self.xss_model.predict(vec)[0] == 1
            confidence = prob[1] if is_malicious else prob[0]
            return is_malicious, confidence
        except:
            return None, 0.0

    def train_cmdi(self):
        print("\n⚡ تدريب نموذج Command Injection")
        if not self.force_retrain and os.path.exists(MODEL_CMDI):
            try:
                saved = joblib.load(MODEL_CMDI)
                self.cmdi_model = saved['model']
                self.cmdi_vec = saved['vectorizer']
                print(f"   ✅ تم تحميل النموذج المحفوظ")
                return
            except: pass
        
        if not os.path.exists(DATASET_CMDI):
            print(f"   ⚠️ {DATASET_CMDI} غير موجود")
            return
        
        try:
            df = pd.read_csv(DATASET_CMDI)
            col1, col2 = df.columns[0], df.columns[-1]
            df = df.dropna(subset=[col1, col2])
            df[col1] = df[col1].astype(str).str.lower().str.strip()
            y = self._parse_labels(df[col2], "CMDi")
            if sum(y == 1) == 0: return
            
            self.cmdi_vec = TfidfVectorizer(analyzer='char', ngram_range=(2,4), max_features=10000)
            X = self.cmdi_vec.fit_transform(df[col1])
            self.cmdi_model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
            self.cmdi_model.fit(X, y)
            
            joblib.dump({'model': self.cmdi_model, 'vectorizer': self.cmdi_vec}, MODEL_CMDI)
            print(f"   ✅ تم التدريب")
        except Exception as e: print(f"   ❌ خطأ: {e}")

    def predict_cmdi(self, payload):
        if self.cmdi_model is None or self.cmdi_vec is None:
            return None, 0.0
        try:
            payload = payload.lower().strip()
            vec = self.cmdi_vec.transform([payload])
            prob = self.cmdi_model.predict_proba(vec)[0]
            is_malicious = self.cmdi_model.predict(vec)[0] == 1
            confidence = prob[1] if is_malicious else prob[0]
            return is_malicious, confidence
        except:
            return None, 0.0