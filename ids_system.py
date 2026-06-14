# ids_system.py - نظام كشف الاختراق (نسخة معدلة)
import socket
import threading
import time
import re
import urllib.parse
from collections import defaultdict
from datetime import datetime
from database import save_attack
from alerts import IDSAlertPopup, play_alert_sound

ids_server_running = True
ids_dashboard_ref = None
trainer_global = None
parent_window_ref = None

# قاموس لمنع التكرار (مفتاح = ip:نوع_الهجوم)
last_attack_time = defaultdict(float)
ATTACK_COOLDOWN = 5  # 5 ثواني بين كل تنبيه لنفس IP ونفس نوع الهجوم

def extract_full_payload(raw_request):
    """استخراج الـ payload كاملاً مع تفاصيل الطلب"""
    lines = raw_request.split('\r\n')
    method_line = lines[0] if lines else ""
    
    # استخراج المعلمات من GET
    full_query = ""
    get_match = re.search(r'GET\s+[^?]*\?(.*?)\s+HTTP', raw_request, re.IGNORECASE)
    if get_match:
        full_query = urllib.parse.unquote(get_match.group(1))
    
    # بناء تقرير كامل
    report = []
    report.append("=" * 60)
    report.append(f"📨 الطلب الخام:")
    report.append("=" * 60)
    report.append(method_line)
    report.append("-" * 40)
    
    # إضافة الـ Headers (ما عدا السطر الأول)
    for line in lines[1:]:
        if line.strip():
            report.append(line)
    
    if full_query:
        report.append("")
        report.append("=" * 60)
        report.append(f"🔍 المعلمات المستخرجة (Payload):")
        report.append("=" * 60)
        report.append(full_query)
    
    return "\n".join(report)

def detect_attack(payload, raw_request, trainer):
    """كشف الهجمات - يعيد نوع الهجوم والثقة"""
    if not payload:
        return None, 0.0
    
    # قائمة النتائج لكل نموذج
    results = []
    
    # 1. SQL Injection
    if trainer and hasattr(trainer, 'sqli_model') and trainer.sqli_model:
        try:
            is_sqli, conf = trainer.predict_sqli(payload)
            if is_sqli and conf > 0.6:
                results.append(("SQL Injection", conf))
        except:
            pass
    
    # 2. XSS
    if trainer and hasattr(trainer, 'xss_model') and trainer.xss_model:
        try:
            is_xss, conf = trainer.predict_xss(payload)
            if is_xss and conf > 0.6:
                results.append(("XSS Attack", conf))
        except:
            pass
    
    # 3. Command Injection
    if trainer and hasattr(trainer, 'cmdi_model') and trainer.cmdi_model:
        try:
            is_cmdi, conf = trainer.predict_cmdi(payload)
            if is_cmdi and conf > 0.6:
                results.append(("Command Injection", conf))
        except:
            pass

    # 4. قواعد تقليدية (إذا لم يكتشفه AI)
    p = payload.lower()
    
    # قواعد XSS (الأولوية)
    if re.search(r'<script|javascript:|onerror=|alert\(|onload=|onclick=|prompt\(|confirm\(|\.innerHTML|\.src|document\.|window\.', p):
        # تأكد أنه XSS وليس SQL
        if not any(sql_pattern in p for sql_pattern in ["' or '", "union select", "drop table"]):
            results.append(("XSS Attack", 0.90))
    
    # قواعد SQL Injection
    if re.search(r"'\s*or\s*'|union\s+select|drop\s+table|--|#|/\*|\*/|;.*select|insert\s+into|update\s+set", p):
        # تأكد أنه SQL وليس XSS
        if not re.search(r'<script|javascript:', p):
            results.append(("SQL Injection", 0.90))
    
    # قواعد Command Injection
    if re.search(r';\s*ls|;\s*cat|\|\s*ls|&&\s*ls|\|\|\s*ls|;\s*dir|\|\s*dir|;\s*whoami|;\s*id', p):
        results.append(("Command Injection", 0.85))
    
    # قواعد Path Traversal
    if re.search(r'\.\./|\.\.\\|%2e%2e|%252e%252e|\.\.\%2f|\.\.\%5c', p):
        results.append(("Path Traversal", 0.80))
    
    # اختر أفضل نتيجة (أعلى ثقة)
    if results:
        results.sort(key=lambda x: x[1], reverse=True)
        return results[0]
    
    return None, 0.0

def handle_ids_client(client_socket, address):
    """معالجة طلب العميل - نسخة معدلة مع منع التكرار"""
    global ids_dashboard_ref, trainer_global, parent_window_ref
    ip, port = address

    try:
        client_socket.settimeout(5)
        data = client_socket.recv(8192)
        if not data:
            client_socket.close()
            return

        raw_data = data.decode('utf-8', errors='ignore')
        
        # استخراج الـ Payload من الـ GET parameters
        payload = raw_data
        get_match = re.search(r'GET\s+[^?]*\?(.*?)\s+HTTP', raw_data, re.IGNORECASE)
        if get_match:
            payload = urllib.parse.unquote(get_match.group(1))
        
        # استخراج الـ payload الكامل مع التفاصيل
        full_payload_info = extract_full_payload(raw_data)
        
        # كشف الهجوم
        attack_type, confidence = detect_attack(payload, raw_data, trainer_global)

        if attack_type and confidence > 0.55:
            current_time = time.time()
            
            # مفتاح فريد: IP + نوع الهجوم (لمنع التكرار لنفس IP ونفس النوع)
            attack_key = f"{ip}:{attack_type}"
            
            # التحقق من عدم التكرار خلال 5 ثواني
            if current_time - last_attack_time[attack_key] >= ATTACK_COOLDOWN:
                last_attack_time[attack_key] = current_time
                
                # تنظيف المفاتيح القديمة (اختياري)
                if len(last_attack_time) > 100:
                    old_keys = [k for k, t in last_attack_time.items() if current_time - t > 60]
                    for k in old_keys:
                        del last_attack_time[k]
                
                print(f"\n{'='*60}")
                print(f"🚨 {attack_type} من {ip}:{port}")
                print(f"📊 الثقة: {confidence:.1%}")
                print(f"📦 الـ Payload: {payload[:200]}")
                print(f"{'='*60}")
                
                # حفظ في قاعدة البيانات
                save_attack(ip, port, attack_type, confidence, full_payload_info[:3000])
                
                # تشغيل الصوت
                play_alert_sound()
                
                # إظهار نافذة تنبيه واحدة فقط تحتوي على جميع المعلومات
                if parent_window_ref:
                    try:
                        parent_window_ref.after_idle(lambda: IDSAlertPopup(
                            parent_window_ref, 
                            attack_type, 
                            ip, 
                            port, 
                            full_payload_info,  # إرسال المعلومات الكاملة
                            confidence
                        ))
                        print(f"✅ تم عرض نافذة التنبيه لـ {attack_type}")
                    except Exception as e:
                        print(f"❌ خطأ في إظهار نافذة التنبيه: {e}")
                        try:
                            threading.Thread(target=lambda: IDSAlertPopup(
                                None, attack_type, ip, port, full_payload_info, confidence
                            ), daemon=True).start()
                        except Exception as e2:
                            print(f"❌ فشل إظهار النافذة: {e2}")
                else:
                    threading.Thread(target=lambda: IDSAlertPopup(
                        None, attack_type, ip, port, full_payload_info, confidence
                    ), daemon=True).start()
                
                # تحديث لوحة التحكم
                if ids_dashboard_ref:
                    try:
                        ids_dashboard_ref.add_alert_to_log(attack_type, ip, port, payload[:200], confidence)
                        ids_dashboard_ref.refresh_table()
                    except Exception as e:
                        print(f"خطأ في تحديث لوحة التحكم: {e}")
            else:
                print(f"⏱️ تم تجاهل التكرار: {attack_type} من {ip} (آخر تنبيه قبل {current_time - last_attack_time[attack_key]:.1f} ثانية)")

        # إرسال رد بسيط
        response = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body><h1>IDS Active</h1></body></html>"
        client_socket.send(response)
        
    except Exception as e:
        print(f"خطأ في معالجة العميل: {e}")
    finally:
        try:
            client_socket.close()
        except:
            pass

def start_ids_server(port=9999):
    """بدء خادم IDS"""
    global ids_server_running
    server = None
    try:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(('0.0.0.0', port))
        server.listen(50)
        print(f"✅ خادم IDS يعمل على 0.0.0.0:{port}")
        print(f"📡 اختبر الهجوم: http://127.0.0.1:{port}/?q=<script>alert('XSS')</script>")
        
        while ids_server_running:
            try:
                server.settimeout(1)
                client, addr = server.accept()
                threading.Thread(target=handle_ids_client, args=(client, addr), daemon=True).start()
            except socket.timeout:
                continue
            except Exception as e:
                if ids_server_running:
                    print(f"خطأ: {e}")
    except Exception as e:
        print(f"❌ خطأ في بدء الخادم: {e}")
    finally:
        if server:
            server.close()
    print("🛑 خادم IDS توقف")