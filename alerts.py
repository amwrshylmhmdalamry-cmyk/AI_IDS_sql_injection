# alerts.py - نظام التنبيهات والصوت (نسخة معدلة)
import tkinter as tk
from tkinter import messagebox
from datetime import datetime
import time

try:
    import winsound
    HAS_WINSOUND = True
except ImportError:
    HAS_WINSOUND = False

def play_alert_sound():
    if HAS_WINSOUND:
        try:
            for freq in [1000, 800, 1200, 800, 1500]:
                winsound.Beep(freq, 200)
                time.sleep(0.05)
        except:
            pass

class IDSAlertPopup:
    """نافذة تنبيه الهجوم - نسخة واحدة كاملة المعلومات"""
    def __init__(self, parent, attack_type, ip, port, payload_info, confidence):
        self.window = tk.Toplevel(parent)
        self.window.title("🚨 تنبيه أمني عاجل!")
        self.window.geometry("800x700")
        self.window.configure(bg='#8B0000')
        self.window.attributes('-topmost', True)
        self.window.grab_set()
        self.window.focus_force()
        
        # توسيط النافذة
        self.window.update_idletasks()
        x = (self.window.winfo_screenwidth() // 2) - (800 // 2)
        y = (self.window.winfo_screenheight() // 2) - (700 // 2)
        self.window.geometry(f'800x700+{x}+{y}')
        
        emojis = {"SQL Injection": "💉", "XSS Attack": "📜", "Command Injection": "⚡", "Path Traversal": "📂"}
        emoji = emojis.get(attack_type, "⚠️")
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # مستوى الخطورة
        if confidence >= 0.9:
            severity = "🔴 حرج جداً"
            severity_color = "#ff0000"
        elif confidence >= 0.7:
            severity = "🟠 عالية"
            severity_color = "#ff6600"
        else:
            severity = "🟡 متوسطة"
            severity_color = "#ffcc00"
        
        # ========== إطار العنوان ==========
        title_frame = tk.Frame(self.window, bg='#8B0000')
        title_frame.pack(fill=tk.X, pady=10)
        
        tk.Label(title_frame, text=f"{emoji} {attack_type} {emoji}", 
                font=('Arial', 22, 'bold'), fg='yellow', bg='#8B0000').pack()
        tk.Label(title_frame, text="⚠️ تم اكتشاف هجوم خطير! ⚠️", 
                font=('Arial', 14), fg='white', bg='#8B0000').pack(pady=5)
        
        # ========== إطار معلومات الهجوم ==========
        info_frame = tk.LabelFrame(self.window, text="🎯 معلومات الهجوم", 
                                   font=('Arial', 13, 'bold'), bg='#2d1a1a', fg='#ff6666')
        info_frame.pack(fill=tk.X, padx=20, pady=10)
        
        info_text = f"""
📌 نوع الهجوم: {attack_type}
📊 نسبة الثقة: {confidence:.1%}
⚠️ مستوى الخطورة: {severity}
🖥️ عنوان IP المهاجم: {ip}
🔌 المنفذ: {port}
⏰ الوقت: {now}
"""
        tk.Label(info_frame, text=info_text, font=('Consolas', 12), 
                bg='#2d1a1a', fg='white', justify='left').pack(pady=10, padx=10, anchor='w')
        
        # ========== إطار الحمولة (Payload) الكاملة ==========
        payload_frame = tk.LabelFrame(self.window, text="📦 الحمولة (Payload) - تفاصيل الطلب كاملة", 
                                      font=('Arial', 13, 'bold'), bg='#1a1a2e', fg='#ffaa00')
        payload_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=10)
        
        # إطار مع شريط تمرير
        text_container = tk.Frame(payload_frame, bg='#1a1a2e')
        text_container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        scrollbar = tk.Scrollbar(text_container)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.payload_text = tk.Text(text_container, font=('Consolas', 10), 
                                    bg='#0a0a1a', fg='#88ff88', wrap=tk.WORD,
                                    yscrollcommand=scrollbar.set)
        self.payload_text.pack(fill=tk.BOTH, expand=True)
        scrollbar.config(command=self.payload_text.yview)
        
        # إدراج معلومات الـ payload
        self.payload_text.insert(tk.END, payload_info)
        self.payload_text.config(state=tk.DISABLED)
        
        # ========== إطار الإجراءات الموصى بها ==========
        actions_frame = tk.LabelFrame(self.window, text="🛡️ الإجراءات الموصى بها", 
                                      font=('Arial', 13, 'bold'), bg='#0f3460', fg='#ffd700')
        actions_frame.pack(fill=tk.X, padx=20, pady=10)
        
        actions_text = f"""
• ✓ تم اكتشاف {attack_type} وحماية النظام تلقائياً
• ✓ تم تسجيل الهجوم في قاعدة البيانات
• 🚫 لا تتفاعل مع الرابط أو المحتوى الضار
• 🔍 قم بفحص النظام باستخدام برامج مكافحة الفيروسات
• 📊 راجع سجل الهجمات في لوحة التحكم
"""
        tk.Label(actions_frame, text=actions_text, font=('Arial', 11), 
                bg='#0f3460', fg='#88ff88', justify='left').pack(pady=10, padx=10, anchor='w')
        
        # ========== أزرار التحكم ==========
        btn_frame = tk.Frame(self.window, bg='#8B0000')
        btn_frame.pack(fill=tk.X, pady=15)
        
        tk.Button(btn_frame, text="✓ تأكيد (قرأت التحذير)", command=self.close_window, 
                 bg='#2E7D32', fg='white', font=('Arial', 12, 'bold'), padx=30, pady=5).pack(side=tk.LEFT, padx=10, expand=True)
        
        tk.Button(btn_frame, text="📋 نسخ التقرير", command=self.copy_report, 
                 bg='#1565C0', fg='white', font=('Arial', 12, 'bold'), padx=20, pady=5).pack(side=tk.LEFT, padx=10, expand=True)
        
        tk.Button(btn_frame, text="❌ إغلاق", command=self.close_window, 
                 bg='#555555', fg='white', font=('Arial', 12, 'bold'), padx=20, pady=5).pack(side=tk.LEFT, padx=10, expand=True)
        
        # إغلاق تلقائي بعد 60 ثانية
        self.window.after(60000, self.close_window)
        
        # تشغيل الصوت
        play_alert_sound()
        
        # حفظ البيانات للتقرير
        self.attack_type = attack_type
        self.ip = ip
        self.port = port
        self.confidence = confidence
        self.payload_info = payload_info
        
        print(f"🔴 [تنبيه] {attack_type} من {ip}:{port} (ثقة: {confidence:.1%})")
        print(f"✅ تم عرض نافذة التنبيه بنجاح")
    
    def close_window(self):
        """إغلاق النافذة"""
        try:
            self.window.destroy()
        except:
            pass
    
    def copy_report(self):
        """نسخ التقرير إلى الحافظة"""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        report = f"""
{'='*60}
🚨 تقرير الهجوم - نظام كشف الاختراق (IDS)
{'='*60}

📌 نوع الهجوم: {self.attack_type}
📊 نسبة الثقة: {self.confidence:.1%}
🖥️ عنوان IP المهاجم: {self.ip}
🔌 المنفذ: {self.port}
⏰ الوقت: {now}

{'='*60}
📦 تفاصيل الحمولة (Payload):
{'='*60}

{self.payload_info}

{'='*60}
🛡️ تم حماية النظام تلقائياً
{'='*60}
"""
        self.window.clipboard_clear()
        self.window.clipboard_append(report)
        messagebox.showinfo("✅ تم النسخ", "تم نسخ التقرير إلى الحافظة بنجاح")