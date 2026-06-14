# database.py - فقط دوال IDS
import sqlite3
from datetime import datetime

IDS_DB_PATH = 'ids_database.db'


def init_ids_database():
    conn = sqlite3.connect(IDS_DB_PATH)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS attacks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        date TEXT NOT NULL,
        time TEXT NOT NULL,
        ip TEXT NOT NULL,
        port INTEGER,
        attack_type TEXT NOT NULL,
        confidence REAL,
        payload TEXT,
        severity TEXT DEFAULT 'متوسطة'
    )''')
    conn.commit()
    conn.close()


init_ids_database()


def save_attack(ip, port, attack_type, confidence, payload):
    conn = sqlite3.connect(IDS_DB_PATH)
    c = conn.cursor()
    now = datetime.now()
    if confidence >= 0.9:
        severity = "حرج"
    elif confidence >= 0.7:
        severity = "عالية"
    else:
        severity = "متوسطة"
    c.execute('''INSERT INTO attacks (timestamp, date, time, ip, port, attack_type, confidence, payload, severity)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
              (now.strftime("%Y-%m-%d %H:%M:%S"), now.strftime("%Y-%m-%d"), now.strftime("%H:%M:%S"),
               ip, port, attack_type, confidence, str(payload)[:2000], severity))
    conn.commit()
    conn.close()


def get_all_attacks(limit=500):
    conn = sqlite3.connect(IDS_DB_PATH)
    c = conn.cursor()
    c.execute('''SELECT id, timestamp, ip, port, attack_type, confidence, payload, severity 
                 FROM attacks ORDER BY id DESC LIMIT ?''', (limit,))
    rows = c.fetchall()
    conn.close()
    return rows


def get_ids_stats():
    conn = sqlite3.connect(IDS_DB_PATH)
    c = conn.cursor()
    total = c.execute("SELECT COUNT(*) FROM attacks").fetchone()[0]
    today = datetime.now().strftime("%Y-%m-%d")
    today_attacks = c.execute("SELECT COUNT(*) FROM attacks WHERE date = ?", (today,)).fetchone()[0]
    conn.close()
    return {'total': total, 'today': today_attacks}


def delete_all_attacks():
    conn = sqlite3.connect(IDS_DB_PATH)
    c = conn.cursor()
    c.execute("DELETE FROM attacks")
    conn.commit()
    conn.close()