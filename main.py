# main.py - نقطة بدء IDS مع الذكاء الاصطناعي
import os
import sys
import socket
import threading
import warnings
import tkinter as tk
from tkinter import messagebox

os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3'
os.environ['TF_ENABLE_ONEDNN_OPTS'] = '0'
warnings.filterwarnings('ignore')

from ai_trainer import SecurityTrainer
from ids_system import start_ids_server, ids_server_running
from ui_ids import IDSDashboardEmbedded

# ========== المتغيرات العامة ==========
trainer_global = None
parent_window_ref = None
ids_dashboard_ref = None

class IDSApp:
    def __init__(self, trainer):
        global parent_window_ref, trainer_global, ids_dashboard_ref
        
        self.trainer = trainer
        trainer_global = trainer
        
        self.root = tk.Tk()
        self.root.title("🛡️ نظام كشف الاختراق - IDS")
        self.root.configure(bg='#0a0a1a')
        
        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        window_width = int(screen_width * 0.8)
        window_height = int(screen_height * 0.7)
        x = (screen_width - window_width) // 2
        y = (screen_height - window_height) // 2
        self.root.geometry(f'{window_width}x{window_height}+{x}+{y}')
        self.root.minsize(900, 600)
        
        parent_window_ref = self.root
        
        import ids_system
        ids_system.parent_window_ref = self.root
        ids_system.trainer_global = trainer
        ids_system.ids_server_running = True
        
        self.ids_dashboard = IDSDashboardEmbedded(self.root)
        ids_dashboard_ref = self.ids_dashboard
        ids_system.ids_dashboard_ref = self.ids_dashboard
        
        threading.Thread(target=start_ids_server, daemon=True).start()
        
        self.root.protocol("WM_DELETE_WINDOW", self.on_closing)
    
    def on_closing(self):
        if messagebox.askyesno("تأكيد", "هل تريد إيقاف خادم IDS والخروج؟"):
            import ids_system
            ids_system.ids_server_running = False
            self.root.quit()
            self.root.destroy()
    
    def run(self):
        self.root.mainloop()

if __name__ == "__main__":
    print("=" * 80)
    print("🛡️ نظام كشف الاختراق - IDS (مع الذكاء الاصطناعي)")
    print("=" * 80)
    print("\n✅ خادم IDS: المنفذ 9999 (يستمع على 0.0.0.0)")
    print("✅ كشف الهجمات: SQL Injection, XSS, Command Injection, Path Traversal")
    print("✅ النماذج: SVM + Random Forest + CNN")
    print("✅ تنبيهات صوتية ومنبثقة")
    print("✅ قاعدة بيانات لتسجيل الهجمات")
    
    try:
        hostname = socket.gethostname()
        local_ip = socket.gethostbyname(hostname)
        print(f"\n🌐 عنوان جهازك على الشبكة: {local_ip}")
        print(f"📡 اختبر الهجوم: http://{local_ip}:9999/?q=<script>alert('XSS')</script>")
        print(f"📡 اختبار SQL: http://{local_ip}:9999/?q=' OR '1'='1' --")
    except:
        pass
    
    print("\n🚀 بدء التدريب...\n")
    trainer = SecurityTrainer(force_retrain=True)
    
    print("\n✅ اكتمل التدريب. جاري تشغيل النظام...\n")
    app = IDSApp(trainer)
    app.run()