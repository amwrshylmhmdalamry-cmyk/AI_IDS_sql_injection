# ui_ids.py - واجهة IDS Dashboard
import tkinter as tk
from tkinter import ttk, messagebox
import socket
import urllib.parse
from datetime import datetime
from database import get_all_attacks, get_ids_stats, delete_all_attacks

class IDSDashboardEmbedded:
    def __init__(self, parent):
        self.parent = parent
        self.setup_ui()
        self.refresh_table()
        self.update_stats_display()

    def setup_ui(self):
        self.canvas = tk.Canvas(self.parent, bg='#1a1a2e', highlightthickness=0)
        scrollbar = tk.Scrollbar(self.parent, orient="vertical", command=self.canvas.yview)
        self.scrollable_frame = tk.Frame(self.canvas, bg='#1a1a2e')
        
        self.scrollable_frame.bind(
            "<Configure>",
            lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all"))
        )
        
        self.canvas.create_window((0, 0), window=self.scrollable_frame, anchor="nw")
        self.canvas.configure(yscrollcommand=scrollbar.set)
        
        self.canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        main_frame = self.scrollable_frame

        tk.Label(main_frame, text="🛡️ نظام كشف الاختراق - IDS", font=('Arial', 14, 'bold'), bg='#1a1a2e', fg='#00ff00').pack(pady=10)

        try:
            hostname = socket.gethostname()
            local_ip = socket.gethostbyname(hostname)
            tk.Label(main_frame, text=f"🌐 {local_ip}:9999", font=('Arial', 10), bg='#1a1a2e', fg='#00ff88').pack(pady=5)
            tk.Label(main_frame, text=f"📡 اختبار: http://{local_ip}:9999/?q=<script>", font=('Arial', 9), bg='#1a1a2e', fg='#ffd93d').pack(pady=5)
        except: pass

        quick_stats = tk.Frame(main_frame, bg='#16213e')
        quick_stats.pack(fill=tk.X, padx=10, pady=5)

        self.stats_labels = {}
        for name, key, color in [("إجمالي الهجمات", "total", "#ff4444"), ("هجمات اليوم", "today", "#ffaa44")]:
            frame = tk.Frame(quick_stats, bg='#0f3460', relief=tk.RAISED, bd=1)
            frame.pack(side=tk.LEFT, padx=3, pady=5, expand=True, fill=tk.BOTH)
            tk.Label(frame, text=name, font=('Arial', 8), bg='#0f3460', fg='#cccccc').pack(pady=2)
            label = tk.Label(frame, text="0", font=('Arial', 12, 'bold'), bg='#0f3460', fg=color)
            label.pack(pady=2)
            self.stats_labels[key] = label

        log_frame = tk.LabelFrame(main_frame, text="📝 سجل التنبيهات", font=('Arial', 10, 'bold'), bg='#16213e', fg='#ff6666')
        log_frame.pack(fill=tk.X, padx=10, pady=5)
        self.log_text = tk.Text(log_frame, height=4, font=('Consolas', 9), bg='#0a0a1a', fg='#00ff88', wrap=tk.WORD)
        self.log_text.pack(fill=tk.X, padx=10, pady=5)
        self.log_text.insert(tk.END, "✅ النظام جاهز - يستمع على 0.0.0.0:9999\n")

        table_frame = tk.LabelFrame(main_frame, text="📋 سجل الهجمات", font=('Arial', 10, 'bold'), bg='#16213e', fg='white')
        table_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        table_container = tk.Frame(table_frame, bg='#16213e')
        table_container.pack(fill=tk.BOTH, expand=True)
        
        scroll_y = tk.Scrollbar(table_container)
        scroll_y.pack(side=tk.RIGHT, fill=tk.Y)
        
        columns = ('ID', 'الوقت', 'IP', 'المنفذ', 'نوع الهجوم', 'الثقة', 'الشدة')
        self.tree = ttk.Treeview(table_container, columns=columns, show='headings', yscrollcommand=scroll_y.set, height=15)
        scroll_y.config(command=self.tree.yview)
        
        for col in columns:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=100)
        self.tree.column('الوقت', width=150)
        self.tree.column('نوع الهجوم', width=150)
        self.tree.pack(fill=tk.BOTH, expand=True)

        btn_frame = tk.Frame(main_frame, bg='#1a1a2e')
        btn_frame.pack(fill=tk.X, padx=10, pady=10)
        tk.Button(btn_frame, text="🔄 تحديث", command=self.refresh_table, bg='#1565C0', fg='white', font=('Arial', 10, 'bold'), width=12).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="🗑️ مسح الكل", command=self.clear_all, bg='#C62828', fg='white', font=('Arial', 10, 'bold'), width=12).pack(side=tk.LEFT, padx=5)
        # tk.Button(btn_frame, text="🧪 اختبار هجوم", command=self.test_attack, bg='#FF6F00', fg='white', font=('Arial', 10, 'bold'), width=12).pack(side=tk.LEFT, padx=5)

    def update_stats_display(self):
        stats = get_ids_stats()
        self.stats_labels['total'].config(text=str(stats['total']))
        self.stats_labels['today'].config(text=str(stats['today']))
        self.parent.after(5000, self.update_stats_display)

    def refresh_table(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        for attack in get_all_attacks(100):
            try: confidence_str = f"{float(attack[5]):.1%}" if attack[5] else "N/A"
            except: confidence_str = "N/A"
            self.tree.insert('', tk.END, values=(attack[0], attack[1][:19], attack[2], attack[3] if attack[3] else '-', attack[4], confidence_str, attack[7] if len(attack) > 7 else 'متوسطة'))

    def add_alert_to_log(self, attack_type, ip, port, payload, confidence):
        now = datetime.now().strftime("%H:%M:%S")
        self.log_text.insert(tk.END, f"[{now}] 🚨 {attack_type} من {ip}:{port} (ثقة: {confidence:.1%})\n")
        self.log_text.see(tk.END)

    # def test_attack(self):
    #     test_window = tk.Toplevel(self.parent)
    #     test_window.title("🧪 اختبار كشف الهجمات")
    #     test_window.geometry("500x450")
    #     test_window.configure(bg='#1a1a2e')
        
    #     test_window.update_idletasks()
    #     x = (test_window.winfo_screenwidth() // 2) - (500 // 2)
    #     y = (test_window.winfo_screenheight() // 2) - (450 // 2)
    #     test_window.geometry(f'500x450+{x}+{y}')
        
    #     tk.Label(test_window, text="اختر نوع الهجوم للتجربة:", font=('Arial', 12), bg='#1a1a2e', fg='white').pack(pady=20)

        # def send_test(attack_type, payload):
        #     try:
        #         sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        #         sock.connect(('127.0.0.1', 9999))
        #         request = f"GET /?q={urllib.parse.quote(payload)} HTTP/1.1\r\nHost: localhost\r\n\r\n"
        #         sock.send(request.encode())
        #         sock.close()
        #         messagebox.showinfo("✅", f"تم إرسال اختبار {attack_type}")
        #         test_window.destroy()
        #     except Exception as e:
        #         messagebox.showerror("خطأ", f"فشل الاتصال: {e}")

        # for name, payload in [("💉 SQL Injection", "' OR '1'='1' --"), ("📜 XSS Attack", "<script>alert('XSS')</script>"),
        #                       ("⚡ Command Injection", "; ls -la"), ("📂 Path Traversal", "../../../etc/passwd")]:
        #     tk.Button(test_window, text=f"🧪 {name}", command=lambda p=payload: send_test("", p),
        #              bg='#FF6F00', fg='white', font=('Arial', 11), width=30, height=2).pack(pady=5)

        # try:
        #     local_ip = socket.gethostbyname(socket.gethostname())
        #     tk.Label(test_window, text=f"\n🔴 من جهاز آخر:\nhttp://{local_ip}:9999/?q=<script>alert('XSS')</script>",
        #             font=('Arial', 9), bg='#1a1a2e', fg='#00ff88').pack(pady=10)
        # except: pass

    def clear_all(self):
        if messagebox.askyesno("تأكيد", "مسح جميع سجلات الهجمات؟"):
            delete_all_attacks()
            self.refresh_table()
            self.update_stats_display()
            self.log_text.delete(1.0, tk.END)
            self.log_text.insert(tk.END, "✅ تم مسح جميع السجلات\n")
            messagebox.showinfo("✅", "تم مسح جميع الهجمات")