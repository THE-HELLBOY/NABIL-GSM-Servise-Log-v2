import csv
from datetime import datetime, timedelta
import sqlite3
import tkinter as tk
from tkinter import filedialog, messagebox, ttk, simpledialog, colorchooser
import subprocess
import hashlib
import os
import webbrowser
import json
import urllib.request
import urllib.error
import urllib.parse
import re
import shutil
import traceback
import uuid
import html
import hmac
import math
try:
    import winreg
except ImportError:
    winreg = None

# ==========================================
# 0. إعدادات السيرفر السحابي (Firebase) والحماية
# ==========================================
FIREBASE_URL = "https://nabil-gsm-auth-default-rtdb.europe-west1.firebasedatabase.app"
DATA_DIR = "Data"
AUTO_BACKUP_DIR = os.path.join(DATA_DIR, "AutoBackups")

for d in [DATA_DIR, AUTO_BACKUP_DIR]:
    if not os.path.exists(d):
        os.makedirs(d)

CONFIG_FILE = os.path.join(DATA_DIR, "config.json")
DB_FILE = os.path.join(DATA_DIR, "gsm_services.db")
RECEIPT_FILE = os.path.join(DATA_DIR, "last_receipt.html")

# Local-only PIN configuration integrity salt; not a cloud licence secret.
LOCAL_CONFIG_KEY = "NABIL_GSM_LOCAL_CONFIG_V2"

def get_hwid():
    startupinfo = None
    creationflags = 0
    if os.name == 'nt':
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        creationflags = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)

    commands = [
        'wmic baseboard get serialnumber',
        'powershell -NoProfile -Command "(Get-CimInstance -ClassName Win32_BaseBoard).SerialNumber"',
        'wmic diskdrive get serialnumber',
        'powershell -NoProfile -Command "(Get-CimInstance -ClassName Win32_DiskDrive | Select-Object -First 1).SerialNumber"',
        'powershell -NoProfile -Command "(Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID"'
    ]

    invalid_values = {"", "none", "default string", "to be filled by o.e.m.", "serialnumber"}

    for cmd in commands:
        try:
            output = subprocess.check_output(
                cmd, shell=True, stderr=subprocess.DEVNULL,
                startupinfo=startupinfo, creationflags=creationflags
            ).decode(errors="ignore").strip()
            lines = [line.strip() for line in output.splitlines() if line.strip()]
            if not lines:
                continue
            candidate = lines[1] if cmd.startswith('wmic') and len(lines) > 1 else lines[0]
            if candidate and candidate.lower() not in invalid_values:
                return hashlib.md5(candidate.encode()).hexdigest().upper()[:16]
        except Exception:
            continue

    # خيار احتياطي موثوق عبر Windows Registry MachineGuid
    if winreg is not None:
        try:
            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
                0,
                winreg.KEY_READ | getattr(winreg, 'KEY_WOW64_64KEY', 0x0100)
            )
            guid, _ = winreg.QueryValueEx(key, "MachineGuid")
            winreg.CloseKey(key)
            if guid and str(guid).strip():
                return hashlib.sha256(str(guid).strip().encode()).hexdigest().upper()[:16]
        except Exception:
            pass

    try:
        node_val = uuid.getnode()
        return hashlib.md5(str(node_val).encode()).hexdigest().upper()[:16]
    except Exception:
        fallback_id = f"{os.environ.get('COMPUTERNAME', 'PC')}-{os.environ.get('USERNAME', 'USER')}"
        return hashlib.sha256(fallback_id.encode()).hexdigest().upper()[:16]

# ------------------------------------------
# دوال الاتصال بسيرفر Firebase والفحص الأمني المتقدم
# ------------------------------------------
def get_internet_date():
    https_Time_sources = [
        "https://www.google.com",
        "https://www.cloudflare.com",
        "https://www.microsoft.com"
    ]
    for url in https_Time_sources:
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'}, method='HEAD')
            with urllib.request.urlopen(req, timeout=4) as response:
                date_str = response.headers.get('Date')
                if date_str:
                    dt = datetime.strptime(date_str, "%a, %d %b %Y %H:%M:%S %Z")
                    return dt.strftime("%Y-%m-%d")
        except Exception:
            continue

    try:
        req = urllib.request.Request("https://timeapi.io/api/Time/current/zone?timeZone=UTC", headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=4) as response:
            data = json.loads(response.read().decode())
            if "dateTime" in data:
                return data["dateTime"][:10]
    except Exception:
        pass
    return None

def fetch_cloud_license(hwid):
    """Read only nonpersonal public licensing fields. Never writes to Firebase."""
    if not re.fullmatch(r"[A-F0-9]{16}", hwid):
        return None
    try:
        url = f"{FIREBASE_URL}/license_checks/{hwid}.json"
        req = urllib.request.Request(url, headers={'User-Agent': 'NABIL-GSM/2'})
        with urllib.request.urlopen(req, timeout=8) as response:
            record = json.loads(response.read(4096).decode('utf-8'))
        return record if isinstance(record, dict) else None
    except urllib.error.HTTPError as exc:
        # 401/403 means Firebase Rules rejected the request, not lost internet.
        if exc.code in (401, 403):
            return "RULES_DENIED"
        return "SERVER_ERROR"
    except (urllib.error.URLError, TimeoutError, OSError):
        return "OFFLINE"
    except (ValueError, json.JSONDecodeError):
        return "SERVER_ERROR"
    except Exception:
        return "SERVER_ERROR"

def calculate_remaining_time(exp_date_str, today_str):
    if exp_date_str == "LIFETIME":
        return "مدى الحياة"
    try:
        exp_date = datetime.strptime(exp_date_str, "%Y-%m-%d").date()
        today = datetime.strptime(today_str, "%Y-%m-%d").date()
        delta = (exp_date - today).days
        
        if delta < 0:
            return "EXPIRED"
        elif delta == 0:
            return "ينتهي اليوم!"
        elif delta < 30:
            return f"باقي {delta} أيام"
        else:
            months = delta // 30
            days = delta % 30
            if days == 0:
                return f"باقي {months} أشهر"
            else:
                return f"باقي {months} أشهر و {days} يوم"
    except Exception:
        return "ERROR"

def verify_online_license():
    hwid = get_hwid()
    cloud_data = fetch_cloud_license(hwid)
    if cloud_data == "OFFLINE":
        return False, "OFFLINE", None
    if cloud_data in ("RULES_DENIED", "SERVER_ERROR"):
        return False, cloud_data, None
    if not isinstance(cloud_data, dict):
        return False, "NEW", None
    if cloud_data.get("status") == "banned":
        return False, "BANNED", cloud_data
    if cloud_data.get("status") != "active":
        return False, "NEW", None
    exp = cloud_data.get("exp_date")
    if not isinstance(exp, str) or (exp != "LIFETIME" and not re.fullmatch(r"20[0-9]{2}-(0[1-9]|1[0-2])-([0-2][0-9]|3[01])", exp)):
        return False, "NEW", None
    today = get_internet_date()
    if not today:
        return False, "TIME_ERROR", None
    remaining = calculate_remaining_time(exp, today)
    if remaining == "EXPIRED":
        return False, "EXPIRED", cloud_data
    if remaining == "ERROR":
        return False, "NEW", None
    return True, remaining, cloud_data

# ==========================================
# 1. نافذة التفعيل (Activation Window)
# ==========================================
class ActivationWindow:
    def __init__(self, mode="NEW", custom_msg=""):
        self.root = tk.Tk()
        self.root.title("تفعيل نظام Nabil GSM")
        self.root.geometry("560x400")
        self.root.configure(bg="#050811")
        self.root.eval('tk::PlaceWindow . center')
        self.root.resizable(False, False)
        
        self.hwid = get_hwid()
        self.mode = mode
        self.custom_msg = custom_msg
        self.setup_ui()
        self.root.mainloop()

    def open_link(self, url):
        webbrowser.open(url)

    def setup_ui(self):
        if self.mode == "PUNISHED":
            msg = "⚠️ تم اكتشاف تلاعب في الوقت! تم إيقاف النسخة نهائياً للحماية."
            color = "#EF4444"
        elif self.mode == "BANNED":
            msg = "⚠️ تم حظر هذا الجهاز من قبل الإدارة. يرجى التواصل مع المبرمج."
            color = "#EF4444"
        elif self.mode == "EXPIRED":
            msg = "⚠️ انتهت صلاحية اشتراكك. يرجى التواصل مع المبرمج للتجديد."
            color = "#F59E0B"
        elif self.mode == "TIME_ERROR":
            msg = "⚠️ تعذر التحقق من التوقيت العالمي الموثوق.\nيرجى التأكد من استقرار اتصال الإنترنت لديك وحاول مجدداً."
            color = "#F59E0B"
        elif self.mode == "OFFLINE":
            msg = f"⚠️ {self.custom_msg}"
            color = "#38BDF8"
        else:
            msg = "⚠️ النسخة غير مفعلة، يرجى تزويد المبرمج برقم جهازك (HWID)\nللحصول على التفعيل أو التجربة."
            color = "#7DD3FC"

        tk.Label(self.root, text=msg, font=("Segoe UI", 11), fg=color, bg="#050811", justify="center").pack(pady=(15, 10))

        social_frame = tk.Frame(self.root, bg="#050811")
        social_frame.pack(pady=(0, 15))

        tk.Button(social_frame, text="📘 فيسبوك", bg="#1877F2", fg="white", font=("Segoe UI", 9), relief="flat", cursor="hand2", command=lambda: self.open_link("https://www.facebook.com/ElectroNabil7")).pack(side="left", padx=5, ipady=2, ipadx=5)
        tk.Button(social_frame, text="💬 واتساب", bg="#25D366", fg="white", font=("Segoe UI", 9), relief="flat", cursor="hand2", command=lambda: self.open_link("https://wa.me/+212671294567")).pack(side="left", padx=5, ipady=2, ipadx=5)
        tk.Button(social_frame, text="✈️ تيليجرام", bg="#0088cc", fg="white", font=("Segoe UI", 9), relief="flat", cursor="hand2", command=lambda: self.open_link("https://t.me/NabilGS")).pack(side="left", padx=5, ipady=2, ipadx=5)

        tk.Label(self.root, text="رقم جهازك (HWID):", font=("Segoe UI", 10), fg="white", bg="#050811").pack()
        
        hwid_frame = tk.Frame(self.root, bg="#050811")
        hwid_frame.pack(pady=5)
        
        hwid_entry = tk.Entry(hwid_frame, font=("Segoe UI", 11), justify="center", width=22, bg="#0D1527", fg="#00F2FE", relief="flat")
        hwid_entry.insert(0, self.hwid)
        hwid_entry.config(state="readonly")
        hwid_entry.pack(side="left", ipady=4, padx=(0, 5))

        def copy_to_clipboard():
            self.root.clipboard_clear()
            self.root.clipboard_append(self.hwid)
            messagebox.showinfo("نجاح", "تم نسخ رقم الجهاز بنجاح!", parent=self.root)

        tk.Button(hwid_frame, text="📋 نسخ", bg="#38BDF8", fg="#050811", font=("Segoe UI", 9), relief="flat", cursor="hand2", command=copy_to_clipboard).pack(side="left", ipady=2, ipadx=5)

        tk.Button(self.root, text="🔄 تحقق من التفعيل الآن", bg="#10B981", fg="white", font=("Segoe UI", 11), relief="flat", cursor="hand2", command=self.check_activation_again).pack(pady=25, ipady=5, ipadx=40)

    def check_activation_again(self):
        self.root.destroy()
        main_start()

# ==========================================
# 2. البرنامج الرئيسي (GSMProfitApp)
# ==========================================
class GSMProfitApp:

    def __init__(self, root, title_status, cloud_license_data=None):
        self.root = root
        self.title_status = title_status
        self.cloud_license_data = cloud_license_data if cloud_license_data else {}
        self.root.geometry("1160x730")
        self.root.minsize(1050, 640)

        self.PADDING_X = 20
        self.currency_full = "المغرب (DH)"
        self.currency_abbr = "DH"
        self.work_mode = "صاحب المحل فقط (فردي)"
        self.shop_name = "Nabil GSM"
        self.shop_specialty = "سوفتوير فقط"
        self.btn_theme = "Cyber Neon"
        self.app_pin = ""  # ميزة قفل البرنامج برمز PIN
        self.overdue_days = 7  # عدد الأيام قبل اعتبار العملية متأخرة (قابل للتعديل من الإعدادات)
        self.active_record_date = datetime.now().strftime("%Y-%m-%d")
        self.active_popup = None

        # إعدادات الخطوط الافتراضية
        self.font_family = "Segoe UI"
        self.font_weight = "عادي (Regular)"
        self.tree_font_size = "عادي (10)"
        self.tree_font_weight = "عادي (Regular)"
        # تخصيص الخطوط والألوان: إعدادات عامة، مع إمكانية تخصيص كل ثيم بشكل مستقل.
        # افتراضياً نحافظ على خلفيات صناديق الحساب كما هي، ونخصص لون الكتابة فقط.
        self.default_accounting_text_colors = {
            "المدخول العام": "#FB923C",
            "صافي الأرباح المحصلة": "#22D3EE",
            "نصف الربح": "#34D399",
            "مصاريف السيرفر": "#FBBF24",
            "ثمن القطع": "#A78BFA",
            "الديون والباقي": "#F87171",
        }
        self.font_customizations = {
            "general": {"family": "Segoe UI", "size": 10, "weight": "عادي (Regular)", "color": ""},
            "accounting": {"family": "Segoe UI", "size": 10, "weight": "عادي (Regular)", "color": "", "box_text_colors": dict(self.default_accounting_text_colors)},
            "service_form": {"family": "Segoe UI", "size": 10, "weight": "عادي (Regular)", "color": ""},
            "service_table": {"family": "Segoe UI", "size": 10, "weight": "عادي (Regular)", "color": ""},
            "inventory_table": {"family": "Segoe UI", "size": 10, "weight": "عادي (Regular)", "color": ""},
            "buttons": {"family": "Segoe UI", "size": 10, "weight": "عادي (Regular)", "color": ""},
        }
        self.general_font_customizations = json.loads(json.dumps(self.font_customizations, ensure_ascii=False))
        self.theme_font_customizations = {}

        self.available_themes = [
            "Cyber Neon",
            "Dark Mode",
            "Light Mode",
            "Royal Purple",
            "Dark Web",
            "Passion Crimson",
            "Warm Terracotta"
        ]

        self.light_themes_list = ["Light Mode"]

        if os.path.exists(CONFIG_FILE):
            self.load_config()
            if self.btn_theme == "Classic Solid":
                self.btn_theme = "Dark Mode"
                self.save_config()
            elif self.btn_theme not in self.available_themes:
                self.btn_theme = "Cyber Neon"
                self.save_config()

        self.update_repair_states_by_specialty()
        self.apply_theme_colors()
        self.root.configure(bg=self.COLOR_BG_MAIN)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        self.pin_failed_attempts = 0
        self.pin_locked_until = 0.0
        self.conn = sqlite3.connect(DB_FILE)
        self.cursor = self.conn.cursor()
        self.create_table()
        self.sync_security_pin()

        self.software_services = [
            "FRP Unlock", "Bypass iCloud", "Flash Firmware", "IMEI / Network Unlock",
            "Mi Account Unlock", "Samsung Account / Knox Removal", "MDM Bypass / Corporate Lock",
            "KG Lock / Knox Guard Bypass", "Honor / Huawei ID Removal", "Passcode / Disabled iPhone Unlock",
            "Bootloader Unlock", "Software Repair / Unbrick", "IMEI Repair", "Root / Jailbreak",
            "eSIM Activation / QR Setup", "Format & Windows Install", "PC Driver Installation",
            "BIOS Update & Recovery", "Software & Antivirus Installation", "Data Recovery",
            "CONFIG IAM", "CONFIG Orange", "CONFIG Inwi", "Fiber Optic Router Config",
            "Starlink Setup & Config", "Router Firmware Update / Flashing",
            "Router Unlock / 4G Box Unlock", "APN & Network Configuration",
        ]

        self.hardware_services = [
            "Screen Replacement (LCD/OLED)",
            "Screen Glass Refurbish (OCA)",
            "Battery Replacement",
            "True Tone / Battery Health Restore",
            "Charging Port / Flex Replacement",
            "Back Glass Replacement",
            "Laser Back Glass Removal",
            "Camera Replacement (Rear/Front)",
            "Camera Lens Glass Repair",
            "Speaker / Earpiece Replacement",
            "Microphone Repair / Replacement",
            "Power / Volume Button Flex Repair",
            "Housing / Middle Frame Replacement",
            "Motherboard Short Circuit Repair",
            "CPU / NAND Reballing",
            "Power IC / Charging IC Repair",
            "Audio IC / Baseband Repair",
            "Water Damage Cleaning & Repair",
            "Face ID / Touch ID Repair",
            "SIM Tray / SIM Card Reader Repair",
            "Antenna / Wi-Fi / Network Repair",
            "Thermal Paste / Fan Cleaning (PC/Console)",
        ]
        
        self.rows_mapping = {}
        self.arch_mapping = {}

        self.setup_styles()

        if not os.path.exists(CONFIG_FILE):
            self.root.withdraw()
            self.show_onboarding_window()
        else:
            if self.app_pin:
                self.root.withdraw()
                if not self.verify_pin_dialog("يرجى إدخال الرمز السري (PIN) لفتح البرنامج:"):
                    self.root.destroy()
                    return
            self.init_main_window()

    def legacy_hash_pin(self, raw_pin):
        raw_pin = str(raw_pin).strip()
        if not raw_pin:
            return ""
        salted = f"{raw_pin}_{get_hwid()}_NABIL_GSM_PIN_SALT"
        return hashlib.sha256(salted.encode("utf-8")).hexdigest()

    def hash_pin(self, raw_pin):
        raw_pin = str(raw_pin).strip()
        if not raw_pin:
            return ""
        salt = f"{get_hwid()}_NABIL_GSM_PIN_SALT_V2".encode("utf-8")
        dk = hashlib.pbkdf2_hmac("sha256", raw_pin.encode("utf-8"), salt, 100000)
        return f"pbkdf2${dk.hex()}"

    def is_sha256_hash(self, val):
        if not val:
            return False
        val = str(val).strip()
        if val.startswith("pbkdf2$") and len(val) == 71:
            return all(c in "0123456789abcdefABCDEF" for c in val[7:])
        return bool(len(val) == 64 and all(c in "0123456789abcdefABCDEF" for c in val))

    def compute_config_sig(self, pin_val):
        payload = f"{get_hwid()}|PIN:{pin_val}".encode("utf-8")
        return hmac.new(LOCAL_CONFIG_KEY.encode("utf-8"), payload, hashlib.sha256).hexdigest()

    def save_security_pin_to_db(self, pin_val):
        try:
            if hasattr(self, "cursor") and self.cursor:
                self.cursor.execute(
                    "INSERT OR REPLACE INTO app_security (sec_key, sec_val) VALUES ('app_pin', ?)",
                    (str(pin_val or ""),)
                )
                self.conn.commit()
        except Exception:
            pass

    def sync_security_pin(self):
        """مزامنة الرمز السري مع قاعدة البيانات لمنع تجاوز القفل عبر تعديل أو حذف ملف config.json"""
        try:
            self.cursor.execute("SELECT sec_val FROM app_security WHERE sec_key = 'app_pin'")
            row = self.cursor.fetchone()
            if row is not None:
                db_pin = str(row[0] or "").strip()
                if db_pin and self.app_pin != db_pin:
                    # استرجاع الرمز السري المحمي من قاعدة البيانات في حال تم مسحه أو التلاعب به في config.json
                    self.app_pin = db_pin
                    self.save_config()
            elif self.app_pin:
                self.save_security_pin_to_db(self.app_pin)
        except Exception:
            pass

    def verify_pin_value(self, raw_pin):
        raw_pin = str(raw_pin).strip()
        stored = str(self.app_pin).strip()
        if not stored:
            return True
        if stored.startswith("pbkdf2$"):
            return hmac.compare_digest(self.hash_pin(raw_pin), stored)
        # دعم التحقق من الرمز السري المشفر بالطريقة القديمة وترقيته تلقائياً إلى PBKDF2
        if hmac.compare_digest(self.legacy_hash_pin(raw_pin), stored):
            self.app_pin = self.hash_pin(raw_pin)
            self.save_security_pin_to_db(self.app_pin)
            self.save_config()
            return True
        return False

    def verify_pin_dialog(self, prompt_text="أدخل الرمز السري (PIN):"):
        self.sync_security_pin()
        if not self.app_pin:
            return True
        pin_win = tk.Toplevel(self.root)
        pin_win.title("حماية النظام - PIN Lock")
        pin_win.geometry("360x210")
        pin_win.configure(bg=self.COLOR_BG_MAIN)
        pin_win.resizable(False, False)
        pin_win.grab_set()
        pin_win.update_idletasks()
        x = (pin_win.winfo_screenwidth() - 360) // 2
        y = (pin_win.winfo_screenheight() - 210) // 2
        pin_win.geometry(f"360x210+{x}+{y}")

        result = {"ok": False}

        tk.Label(pin_win, text="🔒 قفل الحماية المحلي", font=self.get_font(13), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_MAIN).pack(pady=(15, 5))
        tk.Label(pin_win, text=prompt_text, font=self.get_font(9), fg=self.COLOR_TEXT_MUTED, bg=self.COLOR_BG_MAIN).pack(pady=(0, 10))

        pin_entry = tk.Entry(pin_win, font=("Consolas", 14), show="●", justify="center", width=14, bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat")
        pin_entry.pack(ipady=4, pady=5)
        pin_entry.focus_set()

        def check_pin(event=None):
            now_ts = datetime.now().timestamp()
            if now_ts < getattr(self, "pin_locked_until", 0.0):
                rem_sec = int(self.pin_locked_until - now_ts) + 1
                messagebox.showwarning("حماية مؤقتة", f"تم إدخال الرمز بشكل خاطئ عدة مرات.\nيرجى الانتظار {rem_sec} ثانية قبل المحاولة مجدداً.", parent=pin_win)
                return

            entered_raw = pin_entry.get().strip()
            if self.verify_pin_value(entered_raw):
                self.pin_failed_attempts = 0
                result["ok"] = True
                pin_win.destroy()
            else:
                self.pin_failed_attempts = getattr(self, "pin_failed_attempts", 0) + 1
                if self.pin_failed_attempts >= 5:
                    self.pin_locked_until = datetime.now().timestamp() + 30
                    self.pin_failed_attempts = 0
                    messagebox.showerror("قفل مؤقت", "تم تجاوز 5 محاولات خاطئة! تم قفل المحاولة لمدة 30 ثانية للحماية.", parent=pin_win)
                else:
                    messagebox.showerror("خطأ", "الرمز السري غير صحيح!", parent=pin_win)
                pin_entry.delete(0, tk.END)

        pin_entry.bind("<Return>", check_pin)
        btn = self.create_modern_btn(pin_win, "🔓 تأكيد الدخول", "#059669", "#10B981", "#03231B", "#064E3B", "#059669", "#6EE7B7", "#00F2FE", padx=20, pady=4, command=check_pin)
        btn.pack(pady=12)

        self.root.wait_window(pin_win)
        return result["ok"]

    def update_repair_states_by_specialty(self):
        if self.shop_specialty == "سوفتوير فقط":
            self.repair_states_list = [
                "جاهز للتسليم ✅",
                "تم التسليم للزبون 🤝",
                "قيد المعالجة / السيرفر ⏳",
                "قيد البرمجة 🔧",
                "تعذر / مرفوض ❌"
            ]
        else:
            self.repair_states_list = [
                "جاهز للتسليم ✅",
                "تم التسليم للزبون 🤝",
                "قيد الإصلاح 🔧",
                "في انتظار القطعة ⏳",
                "تعذر الإصلاح ❌"
            ]

    def get_font(self, size, weight_override=None):
        if weight_override:
            w = weight_override
        else:
            w = "bold" if "غليظ" in self.font_weight else "normal"
        return (self.font_family, size, w)

    def get_category_font(self, category, default_size=10, size_offset=0):
        """Return the independent font configured for one UI category."""
        settings = getattr(self, "font_customizations", {}).get(category, {})
        family = settings.get("family") or self.font_family
        try:
            size = int(settings.get("size", default_size))
        except (TypeError, ValueError):
            size = default_size
        size = max(7, min(32, size + size_offset))
        weight = "bold" if "غليظ" in str(settings.get("weight", self.font_weight)) else "normal"
        return (family, size, weight)

    def get_category_color(self, category, fallback_color):
        color = str(getattr(self, "font_customizations", {}).get(category, {}).get("color", "") or "").strip()
        return color if re.fullmatch(r"#[0-9A-Fa-f]{6}", color) else fallback_color

    def get_accounting_text_color(self, title, fallback_color):
        """Return an independently selected text color for an accounting card."""
        accounting = getattr(self, "font_customizations", {}).get("accounting", {})
        colors = accounting.get("box_text_colors", {}) if isinstance(accounting, dict) else {}
        color = str(colors.get(title, "") or "").strip()
        return color if re.fullmatch(r"#[0-9A-Fa-f]{6}", color) else fallback_color

    def get_input_border_color(self):
        return self.COLOR_BORDER

    def get_theme_hover_colors(self):
        hover_map = {
            "Cyber Neon":      ("#0F2B48", "#00F2FE"),
            "Dark Mode":       ("#373737", "#FFFFFF"),
            "Light Mode":      ("#BAE6FD", "#0369A1"),
            "Royal Purple":    ("#361863", "#F3E8FF"),
            "Dark Web":        ("#0E291B", "#00FF66"),
            "Passion Crimson": ("#470E32", "#FF007F"),
            "Warm Terracotta": ("#4A322C", "#F4A261"),
        }
        return hover_map.get(self.btn_theme, (self.COLOR_BORDER, self.COLOR_NEON_CYAN))

    def close_active_popup(self, event=None):
        if self.active_popup is not None:
            try:
                if event is not None:
                    x, y = self.root.winfo_pointerxy()
                    hovered = self.root.winfo_containing(x, y)
                    if hovered == self.active_popup or (hovered and str(hovered).startswith(str(self.active_popup))):
                        return
                self.active_popup.destroy()
            except Exception:
                self.active_popup = None
            self.active_popup = None

    def show_styled_context_menu(self, event, items_list):
        if self.active_popup is not None:
            try:
                self.active_popup.destroy()
            except Exception:
                self.active_popup = None
            self.active_popup = None

        parent_top = event.widget.winfo_toplevel() if event and getattr(event, "widget", None) else self.root

        popup = tk.Toplevel(parent_top)
        popup.overrideredirect(True)
        popup.attributes("-topmost", True)

        inp_border = self.get_input_border_color()
        hover_bg, hover_fg = self.get_theme_hover_colors()
        outer_frame = tk.Frame(popup, bg=self.COLOR_INPUT_BG, highlightbackground=inp_border, highlightthickness=1, padx=1, pady=1)
        outer_frame.pack(fill="both", expand=True)

        for item in items_list:
            if item == "SEPARATOR":
                tk.Frame(outer_frame, bg=inp_border, height=1).pack(fill="x", padx=4, pady=2)
            else:
                lbl_txt, cmd_func = item
                btn = tk.Button(
                    outer_frame,
                    text=lbl_txt,
                    bg=self.COLOR_INPUT_BG,
                    fg=self.COLOR_TEXT_MAIN,
                    activebackground=hover_bg,
                    activeforeground=hover_fg,
                    font=self.get_font(9),
                    relief="flat",
                    bd=0,
                    cursor="hand2",
                    anchor="e",
                    justify="right",
                    padx=14,
                    pady=5
                )

                def on_enter(e, b=btn, hbg=hover_bg, hfg=hover_fg):
                    b.config(bg=hbg, fg=hfg)

                def on_leave(e, b=btn):
                    b.config(bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN)

                def on_click(c=cmd_func):
                    if self.active_popup is not None:
                        try:
                            self.active_popup.destroy()
                        except Exception:
                            self.active_popup = None
                        self.active_popup = None
                    c()

                btn.bind("<Enter>", on_enter)
                btn.bind("<Leave>", on_leave)
                btn.config(command=on_click)
                btn.pack(fill="x")

        popup.update_idletasks()
        pw = popup.winfo_reqwidth()
        ph = popup.winfo_reqheight()
        sw = popup.winfo_screenwidth()
        sh = popup.winfo_screenheight()

        pos_x = event.x_root
        pos_y = event.y_root
        if pos_x + pw > sw:
            pos_x = sw - pw - 5
        if pos_y + ph > sh - 40:
            pos_y = pos_y - ph

        popup.geometry(f"{pw}x{ph}+{pos_x}+{pos_y}")
        self.active_popup = popup

        def check_app_focus():
            if self.active_popup == popup:
                try:
                    if not popup.winfo_exists():
                        return
                    if self.root.focus_displayof() is None:
                        self.close_active_popup()
                        return
                    popup.after(250, check_app_focus)
                except Exception:
                    return

        popup.after(250, check_app_focus)

    def enable_copy_paste(self, widget):
        def do_copy():
            try:
                text = widget.selection_get()
            except Exception:
                text = widget.get()
            if text:
                self.root.clipboard_clear()
                self.root.clipboard_append(str(text))
                self.root.update()
            return "break"

        def do_cut():
            try:
                text = widget.selection_get()
                self.root.clipboard_clear()
                self.root.clipboard_append(str(text))
                self.root.update()
                try:
                    widget.delete("sel.first", "sel.last")
                except Exception:
                    widget.event_generate("<<Cut>>")
            except Exception:
                text = widget.get()
                if text:
                    self.root.clipboard_clear()
                    self.root.clipboard_append(str(text))
                    self.root.update()
                    if isinstance(widget, ttk.Combobox):
                        widget.set("")
                    else:
                        widget.delete(0, tk.END)
            return "break"

        def do_paste():
            try:
                text = self.root.clipboard_get()
            except Exception:
                return "break"
            if text:
                try:
                    widget.delete("sel.first", "sel.last")
                except Exception:
                    pass
                try:
                    widget.insert(tk.INSERT, text)
                except Exception:
                    if isinstance(widget, ttk.Combobox):
                        current = widget.get()
                        widget.set(current + text)
            return "break"

        def do_select_all():
            widget.focus_set()
            try:
                if hasattr(widget, "select_range"):
                    widget.select_range(0, tk.END)
                elif hasattr(widget, "selection_range"):
                    widget.selection_range(0, tk.END)
                widget.icursor(tk.END)
            except Exception:
                return "break"
            return "break"

        def do_clear_field():
            if isinstance(widget, ttk.Combobox):
                widget.set("")
            else:
                widget.delete(0, tk.END)
            return "break"

        menu_items = [
            ("📋 نسخ (Copy)", do_copy),
            ("📥 لصق (Paste)", do_paste),
            ("✂️ قص (Cut)", do_cut),
            "SEPARATOR",
            ("🔲 تحديد الكل (Select All)", do_select_all),
            ("🧹 مسح الحقل (Clear)", do_clear_field)
        ]

        def show_context_menu(event):
            widget.focus_set()
            self.show_styled_context_menu(event, menu_items)

        widget.bind("<Button-3>", show_context_menu, add="+")

        def on_ctrl_key(event):
            if event.keycode == 67:
                return do_copy()
            elif event.keycode == 86:
                return do_paste()
            elif event.keycode == 88:
                return do_cut()
            elif event.keycode == 65:
                return do_select_all()

        widget.bind("<Control-KeyPress>", on_ctrl_key, add="+")

    def enable_tree_copy_menu(self, tv, is_debt=False, is_main_tree=False):
        def copy_val(col_name, target_row):
            sel = tv.selection()
            item_to_copy = sel[0] if sel else target_row
            if not item_to_copy:
                return
            try:
                val = tv.set(item_to_copy, col_name)
                if val is not None and str(val) != "":
                    self.root.clipboard_clear()
                    self.root.clipboard_append(str(val))
                    self.root.update()
            except Exception:
                return

        def copy_full_row(target_row):
            sel = tv.selection()
            items_to_copy = sel if sel else ([target_row] if target_row else [])
            if not items_to_copy:
                return
            rows_txt = []
            for item in items_to_copy:
                vals = tv.item(item, "values")
                rows_txt.append(" | ".join(str(v) for v in vals))
            if rows_txt:
                self.root.clipboard_clear()
                self.root.clipboard_append("\n".join(rows_txt))
                self.root.update()

        def quick_set_repair(new_rep):
            sel = tv.selection()
            if not sel:
                return
            rec_ids = [self.rows_mapping[i] for i in sel if i in self.rows_mapping]
            if not rec_ids:
                return
            placeholders = ",".join(["?"] * len(rec_ids))
            self.cursor.execute(f"UPDATE services SET repair_status = ? WHERE id IN ({placeholders})", [new_rep] + rec_ids)
            self.conn.commit()
            self.repair_status_cb.set(new_rep)
            self.load_data()
            for item in tv.get_children():
                if self.rows_mapping.get(item) in rec_ids:
                    tv.selection_add(item)

        def quick_set_payment(new_pay):
            sel = tv.selection()
            if not sel:
                return
            rec_ids = [self.rows_mapping[i] for i in sel if i in self.rows_mapping]
            if not rec_ids:
                return
            placeholders = ",".join(["?"] * len(rec_ids))
            if new_pay == "مدفوع":
                self.cursor.execute(f"UPDATE services SET payment_status = 'مدفوع', paid_amount = customer_price WHERE id IN ({placeholders})", rec_ids)
            elif new_pay == "غير مدفوع":
                self.cursor.execute(f"UPDATE services SET payment_status = 'غير مدفوع', paid_amount = 0 WHERE id IN ({placeholders})", rec_ids)
            self.conn.commit()
            self.status_cb.set(new_pay)
            self.load_data()
            for item in tv.get_children():
                if self.rows_mapping.get(item) in rec_ids:
                    tv.selection_add(item)

        def show_tree_menu(event):
            row_id = tv.identify_row(event.y)
            if not row_id:
                return
            if row_id not in tv.selection():
                tv.selection_set(row_id)
            tv.focus(row_id)

            if not is_debt:
                def copy_imei_from_db(target_row):
                    sel = tv.selection()
                    item_to_copy = sel[0] if sel else target_row
                    rec_id = self.rows_mapping.get(item_to_copy) or self.arch_mapping.get(item_to_copy)
                    if not rec_id:
                        return
                    self.cursor.execute("SELECT device_imei FROM services WHERE id=?", (rec_id,))
                    r = self.cursor.fetchone()
                    if r and r[0]:
                        self.root.clipboard_clear()
                        self.root.clipboard_append(str(r[0]))
                        self.root.update()

                menu_items = [
                    ("📋 نسخ اسم الزبون", lambda r=row_id: copy_val("client", r)),
                    ("📱 نسخ نوع الهاتف", lambda r=row_id: copy_val("device", r)),
                    ("🔢 نسخ رقم IMEI / Serial", lambda r=row_id: copy_imei_from_db(r)),
                    ("🛠 نسخ الخدمة", lambda r=row_id: copy_val("service", r)),
                    ("📞 نسخ رقم الهاتف", lambda r=row_id: copy_val("notes", r)),
                    ("📄 نسخ السطر بالكامل", lambda r=row_id: copy_full_row(r))
                ]
                if is_main_tree:
                    menu_items.append("SEPARATOR")
                    for st_item in self.repair_states_list:
                        menu_items.append((f"تعيين الحالة: {st_item}", lambda s=st_item: quick_set_repair(s)))
                    menu_items.extend([
                        "SEPARATOR",
                        ("💰 تحويل الدفع إلى: مدفوع بالكامل", lambda: quick_set_payment("مدفوع")),
                        ("🔴 تحويل الدفع إلى: غير مدفوع", lambda: quick_set_payment("غير مدفوع"))
                    ])
            else:
                menu_items = [
                    ("📋 نسخ السبب", lambda r=row_id: copy_val("reason", r)),
                    ("💰 نسخ المبلغ", lambda r=row_id: copy_val("amount", r)),
                    "SEPARATOR",
                    ("📄 نسخ السطر بالكامل", lambda r=row_id: copy_full_row(r))
                ]

            self.show_styled_context_menu(event, menu_items)

        tv.bind("<Button-3>", show_tree_menu, add="+")

    def bind_window_popup_dismiss(self, win):
        win.bind("<Button-1>", self.close_active_popup, add="+")
        win.bind("<Escape>", lambda e: self.close_active_popup(), add="+")

    def apply_theme_colors(self):
        if self.btn_theme == "Cyber Neon":
            self.COLOR_BG_MAIN = "#050811"
            self.COLOR_BG_CARD = "#0B1120"
            self.COLOR_BG_ROW_ALT = "#10192E"
            self.COLOR_TEXT_MAIN = "#FFFFFF"
            self.COLOR_TEXT_MUTED = "#38BDF8"
            self.COLOR_NEON_CYAN = "#00F2FE"
            self.COLOR_NEON_BLUE = "#2563EB"
            self.COLOR_BTN_GREEN = "#059669"
            self.COLOR_BTN_RED = "#E11D48"
            self.COLOR_BTN_YELLOW = "#D97706"
            self.COLOR_BORDER = "#0284C7"
            self.COLOR_INPUT_BG = "#060A14"
            self.COLOR_INPUT_BORDER = "#0284C7"
        elif self.btn_theme == "Light Mode":
            self.COLOR_BG_MAIN = "#F1F5F9"
            self.COLOR_BG_CARD = "#FFFFFF"
            self.COLOR_BG_ROW_ALT = "#F8FAFC"
            self.COLOR_TEXT_MAIN = "#0F172A"
            self.COLOR_TEXT_MUTED = "#64748B"
            self.COLOR_NEON_CYAN = "#0284C7"
            self.COLOR_NEON_BLUE = "#2563EB"
            self.COLOR_BTN_GREEN = "#059669"
            self.COLOR_BTN_RED = "#DC2626"
            self.COLOR_BTN_YELLOW = "#D97706"
            self.COLOR_BORDER = "#CBD5E1"
            self.COLOR_INPUT_BG = "#F8FAFC"
            self.COLOR_INPUT_BORDER = "#CBD5E1"
        elif self.btn_theme == "Royal Purple":
            self.COLOR_BG_MAIN = "#0F071A"
            self.COLOR_BG_CARD = "#1A0C2E"
            self.COLOR_BG_ROW_ALT = "#24103F"
            self.COLOR_TEXT_MAIN = "#FFFFFF"
            self.COLOR_TEXT_MUTED = "#C084FC"
            self.COLOR_NEON_CYAN = "#D8B4FE"
            self.COLOR_NEON_BLUE = "#9333EA"
            self.COLOR_BTN_GREEN = "#059669"
            self.COLOR_BTN_RED = "#E11D48"
            self.COLOR_BTN_YELLOW = "#D97706"
            self.COLOR_BORDER = "#A855F7"
            self.COLOR_INPUT_BG = "#130924"
            self.COLOR_INPUT_BORDER = "#A855F7"
        elif self.btn_theme == "Dark Web":
            self.COLOR_BG_MAIN = "#020408"
            self.COLOR_BG_CARD = "#070A0F"
            self.COLOR_BG_ROW_ALT = "#0D1117"
            self.COLOR_TEXT_MAIN = "#FFFFFF"
            self.COLOR_TEXT_MUTED = "#4ADE80"
            self.COLOR_NEON_CYAN = "#00FF66"
            self.COLOR_NEON_BLUE = "#059669"
            self.COLOR_BTN_GREEN = "#059669"
            self.COLOR_BTN_RED = "#DC2626"
            self.COLOR_BTN_YELLOW = "#D97706"
            self.COLOR_BORDER = "#10B981"
            self.COLOR_INPUT_BG = "#04060A"
            self.COLOR_INPUT_BORDER = "#10B981"
        elif self.btn_theme == "Passion Crimson":
            self.COLOR_BG_MAIN = "#0B0207"
            self.COLOR_BG_CARD = "#170510"
            self.COLOR_BG_ROW_ALT = "#240819"
            self.COLOR_TEXT_MAIN = "#FFFFFF"
            self.COLOR_TEXT_MUTED = "#FB7185"
            self.COLOR_NEON_CYAN = "#FF007F"
            self.COLOR_NEON_BLUE = "#E11D48"
            self.COLOR_BTN_GREEN = "#059669"
            self.COLOR_BTN_RED = "#E11D48"
            self.COLOR_BTN_YELLOW = "#D97706"
            self.COLOR_BORDER = "#F43F5E"
            self.COLOR_INPUT_BG = "#0F030B"
            self.COLOR_INPUT_BORDER = "#F43F5E"
        elif self.btn_theme == "Warm Terracotta":
            self.COLOR_BG_MAIN = "#1C1412"
            self.COLOR_BG_CARD = "#261C19"
            self.COLOR_BG_ROW_ALT = "#302320"
            self.COLOR_TEXT_MAIN = "#F4F1DE"
            self.COLOR_TEXT_MUTED = "#E07A5F"
            self.COLOR_NEON_CYAN = "#F4A261"
            self.COLOR_NEON_BLUE = "#C85A32"
            self.COLOR_BTN_GREEN = "#059669"
            self.COLOR_BTN_RED = "#DC2626"
            self.COLOR_BTN_YELLOW = "#D97706"
            self.COLOR_BORDER = "#E07A5F"
            self.COLOR_INPUT_BG = "#160F0D"
            self.COLOR_INPUT_BORDER = "#E07A5F"
        else:
            self.COLOR_BG_MAIN = "#191919"
            self.COLOR_BG_CARD = "#202020"
            self.COLOR_BG_ROW_ALT = "#262626"
            self.COLOR_TEXT_MAIN = "#FFFFFF"
            self.COLOR_TEXT_MUTED = "#B0B0B0"
            self.COLOR_NEON_CYAN = "#FFFFFF"
            self.COLOR_NEON_BLUE = "#373737"
            self.COLOR_BTN_GREEN = "#107C41"
            self.COLOR_BTN_RED = "#C42B1C"
            self.COLOR_BTN_YELLOW = "#9D5D00"
            self.COLOR_BORDER = "#4D4D4D"
            self.COLOR_INPUT_BG = "#191919"
            self.COLOR_INPUT_BORDER = "#666666"

    def setup_styles(self):
        self.style = ttk.Style()
        try:
            self.style.theme_use("clam")
        except Exception:
            self.style.theme_use("default")

        sz = 10
        if "صغير" in self.tree_font_size:
            sz = 9
        elif "كبير" in self.tree_font_size:
            sz = 11

        tw = "bold" if "غليظ" in self.tree_font_weight else "normal"
        row_h = 32 if sz == 9 else (38 if sz == 11 else 35)

        if self.btn_theme == "Cyber Neon":
            tree_bg = "#050B17"
            heading_bg = "#020617"
            heading_fg = "#38BDF8"
            sel_bg = "#0F2B48"
            sel_fg = "#00F2FE"
            txt_color = "#F8FAFC"
        else:
            tree_bg = self.COLOR_BG_CARD
            txt_color = self.COLOR_TEXT_MAIN

            theme_style_map = {
                "Light Mode":      ("#E2E8F0", "#0F172A", "#BAE6FD", "#0369A1", "#CBD5E1"),
                "Dark Mode":       ("#282828", "#FFFFFF", "#373737", "#FFFFFF", "#4D4D4D"),
                "Royal Purple":    ("#2A124C", "#D8B4FE", "#361863", "#F3E8FF", "#9333EA"),
                "Dark Web":        ("#0F1D15", "#4ADE80", "#0E291B", "#00FF66", "#059669"),
                "Passion Crimson": ("#310A22", "#FB7185", "#470E32", "#FF007F", "#E11D48"),
                "Warm Terracotta": ("#382824", "#F4A261", "#4A322C", "#F4F1DE", "#C85A32"),
            }
            heading_bg, heading_fg, sel_bg, sel_fg, _ = theme_style_map.get(
                self.btn_theme,
                (self.COLOR_BG_ROW_ALT, self.COLOR_TEXT_MUTED, self.COLOR_BORDER, self.COLOR_NEON_CYAN, self.COLOR_NEON_BLUE)
            )

        self.style.configure(
            "TCombobox",
            fieldbackground=self.COLOR_INPUT_BG,
            background=self.COLOR_BG_CARD,
            foreground=self.COLOR_TEXT_MAIN,
            arrowcolor=self.COLOR_NEON_CYAN,
            bordercolor=self.COLOR_INPUT_BG,
            lightcolor=self.COLOR_INPUT_BG,
            darkcolor=self.COLOR_INPUT_BG,
            borderwidth=0,
            relief="flat",
            font=self.get_font(10)
        )
        self.style.map("TCombobox",
            fieldbackground=[("readonly", self.COLOR_INPUT_BG)],
            selectbackground=[("readonly", self.COLOR_INPUT_BG)],
            selectforeground=[("readonly", self.COLOR_TEXT_MAIN)],
            background=[("readonly", self.COLOR_BG_CARD)],
            foreground=[("readonly", self.COLOR_TEXT_MAIN)],
            bordercolor=[("readonly", self.COLOR_INPUT_BG), ("focus", self.COLOR_INPUT_BG)],
            lightcolor=[("readonly", self.COLOR_INPUT_BG), ("focus", self.COLOR_INPUT_BG)],
            darkcolor=[("readonly", self.COLOR_INPUT_BG), ("focus", self.COLOR_INPUT_BG)]
        )

        self.root.option_add("*TCombobox*Listbox.background", self.COLOR_INPUT_BG)
        self.root.option_add("*TCombobox*Listbox.foreground", self.COLOR_TEXT_MAIN)
        self.root.option_add("*TCombobox*Listbox.selectBackground", sel_bg)
        self.root.option_add("*TCombobox*Listbox.selectForeground", sel_fg)
        self.root.option_add("*TCombobox*Listbox.font", self.get_font(10))
        
        self.style.layout("Treeview", [('Treeview.treearea', {'sticky': 'nswe'})])
        self.style.configure("Treeview", background=tree_bg, foreground=txt_color, rowheight=row_h, fieldbackground=tree_bg, font=(self.font_family, sz, tw), borderwidth=0, relief="flat")
        self.style.map("Treeview", 
            background=[("selected", sel_bg), ("active", tree_bg)], 
            foreground=[("selected", sel_fg)], 
            fieldbackground=[("!selected", tree_bg), ("selected", tree_bg), ("active", tree_bg)]
        )
        
        self.style.configure("Treeview.Heading", background=heading_bg, foreground=heading_fg, font=self.get_font(10), padding=(8, 8), borderwidth=0, relief="flat", cursor="hand2")
        self.style.map("Treeview.Heading", background=[('active', sel_bg)], foreground=[('active', sel_fg)])

        # Comboboxes used in input forms follow the independent form typography.
        input_text = self.get_category_color("service_form", self.COLOR_TEXT_MAIN)
        input_font = self.get_category_font("service_form", 10)
        self.style.configure(
            "Input.TCombobox", fieldbackground=self.COLOR_INPUT_BG,
            background=self.COLOR_BG_CARD, foreground=input_text,
            arrowcolor=self.COLOR_NEON_CYAN, bordercolor=self.COLOR_INPUT_BG,
            lightcolor=self.COLOR_INPUT_BG, darkcolor=self.COLOR_INPUT_BG,
            borderwidth=0, relief="flat", font=input_font
        )
        self.style.map(
            "Input.TCombobox",
            fieldbackground=[("readonly", self.COLOR_INPUT_BG), ("focus", self.COLOR_INPUT_BG)],
            foreground=[("readonly", input_text), ("focus", input_text)],
            selectbackground=[("readonly", self.COLOR_INPUT_BG)],
            selectforeground=[("readonly", input_text)],
            bordercolor=[("readonly", self.COLOR_INPUT_BG), ("focus", self.COLOR_INPUT_BG)],
            lightcolor=[("readonly", self.COLOR_INPUT_BG), ("focus", self.COLOR_INPUT_BG)],
            darkcolor=[("readonly", self.COLOR_INPUT_BG), ("focus", self.COLOR_INPUT_BG)]
        )

        # Separate ttk styles prevent the inventory/archive table settings from
        # changing the main services table (and vice versa).
        for style_name, category in (("Service.Treeview", "service_table"), ("Inventory.Treeview", "inventory_table")):
            table_fg = self.get_category_color(category, txt_color)
            table_font = self.get_category_font(category, 10)
            heading_color = self.get_category_color(category, heading_fg)
            self.style.configure(
                style_name, background=tree_bg, foreground=table_fg,
                rowheight=row_h, fieldbackground=tree_bg, font=table_font,
                borderwidth=0, relief="flat"
            )
            self.style.map(
                style_name,
                background=[("selected", sel_bg), ("active", tree_bg)],
                foreground=[("selected", sel_fg)],
                fieldbackground=[("!selected", tree_bg), ("selected", tree_bg), ("active", tree_bg)]
            )
            self.style.configure(
                style_name + ".Heading", background=heading_bg, foreground=heading_color,
                font=self.get_category_font(category, 10, 1), padding=(8, 8),
                borderwidth=0, relief="flat", cursor="hand2"
            )
            self.style.map(style_name + ".Heading", background=[("active", sel_bg)], foreground=[("active", sel_fg)])

        self.style.configure("Vertical.TScrollbar", gripcount=0, background=self.COLOR_BORDER, darkcolor=self.COLOR_BG_MAIN, lightcolor=self.COLOR_BG_MAIN, troughcolor=self.COLOR_BG_MAIN, bordercolor=self.COLOR_BG_MAIN, arrowcolor=self.COLOR_NEON_CYAN, borderwidth=0, relief="flat")

    def create_modern_btn(self, parent, text, solid_bg, solid_hover, neon_bg, neon_hover, neon_border, neon_fg, neon_hover_fg, font=None, width=None, padx=12, pady=4, command=None):
        if self.btn_theme == "Cyber Neon":
            b_bg, h_bg, b_border, b_fg, h_fg = neon_bg, neon_hover, neon_border, neon_fg, neon_hover_fg
        elif self.btn_theme in self.light_themes_list:
            if "E11D48" in solid_bg or "DC2626" in solid_bg:
                b_bg, h_bg, b_border, b_fg, h_fg = "#FFF1F2", "#FFE4E6", "#CBD5E1", "#BE123C", "#E11D48"
            elif "D97706" in solid_bg:
                b_bg, h_bg, b_border, b_fg, h_fg = "#FFFBEB", "#FEF3C7", "#CBD5E1", "#B45309", "#D97706"
            elif "0284C7" in solid_bg or "7C3AED" in solid_bg:
                b_bg, h_bg, b_border, b_fg, h_fg = "#F0F9FF", "#E0F2FE", "#CBD5E1", "#0369A1", "#0284C7"
            elif "10B981" in solid_bg or "059669" in solid_bg:
                b_bg, h_bg, b_border, b_fg, h_fg = "#ECFDF5", "#D1FAE5", "#CBD5E1", "#047857", "#059669"
            elif "2563EB" in solid_bg:
                b_bg, h_bg, b_border, b_fg, h_fg = "#EFF6FF", "#DBEAFE", "#CBD5E1", "#0284C7", "#2563EB"
            else:
                b_bg, h_bg, b_border, b_fg, h_fg = "#F8FAFC", "#E2E8F0", "#CBD5E1", self.COLOR_TEXT_MAIN, "#0284C7"
        elif self.btn_theme == "Dark Mode":
            if "E11D48" in solid_bg or "DC2626" in solid_bg:
                b_bg, h_bg, b_border, b_fg, h_fg = "#202020", "#373737", "#555555", "#FDA4AF", "#FFFFFF"
            elif "D97706" in solid_bg:
                b_bg, h_bg, b_border, b_fg, h_fg = "#202020", "#373737", "#555555", "#FDE047", "#FFFFFF"
            elif "0284C7" in solid_bg or "7C3AED" in solid_bg:
                b_bg, h_bg, b_border, b_fg, h_fg = "#202020", "#373737", "#555555", "#7DD3FC", "#FFFFFF"
            elif "10B981" in solid_bg or "059669" in solid_bg:
                b_bg, h_bg, b_border, b_fg, h_fg = "#202020", "#373737", "#555555", "#6EE7B7", "#FFFFFF"
            elif "2563EB" in solid_bg:
                b_bg, h_bg, b_border, b_fg, h_fg = "#202020", "#373737", "#555555", "#FFFFFF", "#FFFFFF"
            else:
                b_bg, h_bg, b_border, b_fg, h_fg = "#202020", "#373737", "#555555", "#E0E0E0", "#FFFFFF"
        else:
            if "E11D48" in solid_bg or "DC2626" in solid_bg:
                b_bg, h_bg, b_border, b_fg, h_fg = "#1F121B", "#3B1523", "#F43F5E", "#FDA4AF", "#FFFFFF"
            elif "D97706" in solid_bg:
                b_bg, h_bg, b_border, b_fg, h_fg = "#1E1910", "#332811", "#FACC15", "#FDE047", "#FFFFFF"
            elif "0284C7" in solid_bg or "7C3AED" in solid_bg:
                b_bg, h_bg, b_border, b_fg, h_fg = "#0F1E2E", "#16304B", "#00E5FF", "#7DD3FC", "#00E5FF"
            elif "10B981" in solid_bg or "059669" in solid_bg:
                b_bg, h_bg, b_border, b_fg, h_fg = "#0D2324", "#13393B", "#00E5FF", "#6EE7B7", self.COLOR_NEON_CYAN
            elif "2563EB" in solid_bg:
                b_bg, h_bg, b_border, b_fg, h_fg = self.COLOR_BG_ROW_ALT, self.COLOR_BG_CARD, self.COLOR_BORDER, self.COLOR_TEXT_MUTED, self.COLOR_NEON_CYAN
            else:
                b_bg, h_bg, b_border, b_fg, h_fg = self.COLOR_BG_CARD, self.COLOR_BG_ROW_ALT, self.COLOR_BORDER, self.COLOR_TEXT_MAIN, self.COLOR_NEON_CYAN

        actual_font = self.get_category_font("buttons", 10)
        custom_button_color = self.get_category_color("buttons", "")
        if custom_button_color:
            b_fg = custom_button_color
            h_fg = custom_button_color
        btn_frame = tk.Frame(parent, bg=b_border, padx=1, pady=1)
        btn = tk.Button(
            btn_frame, 
            text=text, 
            bg=b_bg, 
            fg=b_fg, 
            font=actual_font, 
            relief="flat", 
            cursor="hand2", 
            padx=padx, 
            pady=pady,
            width=width,
            activebackground=h_bg,
            activeforeground=h_fg,
            command=command
        )
        btn.pack(fill="both", expand=True)

        btn_frame.btn = btn
        btn_frame.base_bg = b_bg
        btn_frame.hover_bg = h_bg
        btn_frame.base_fg = b_fg
        btn_frame.hover_fg = h_fg
        btn_frame.base_border = b_border

        def on_enter(e):
            btn.config(bg=btn_frame.hover_bg, fg=btn_frame.hover_fg)
            if self.btn_theme == "Dark Mode":
                btn_frame.config(bg="#777777")
            elif self.btn_theme in self.light_themes_list:
                btn_frame.config(bg="#94A3B8")
            else:
                btn_frame.config(bg=self.COLOR_NEON_CYAN)

        def on_leave(e):
            btn.config(bg=btn_frame.base_bg, fg=btn_frame.base_fg)
            btn_frame.config(bg=btn_frame.base_border)

        btn.bind("<Enter>", on_enter)
        btn.bind("<Leave>", on_leave)
        return btn_frame

    def update_debt_button_style(self, btn_frame, has_debt, role="my"):
        btn = btn_frame.btn
        prefix = "ديوني:" if role == "my" else "ديون الشريك:"

        if self.btn_theme in self.light_themes_list:
            if has_debt:
                text = f"🔴 {prefix} توجد ديون!"
                btn_frame.base_bg = "#FFF1F2"
                btn_frame.hover_bg = "#FFE4E6"
                btn_frame.base_fg = "#BE123C"
                btn_frame.hover_fg = "#E11D48"
                btn_frame.base_border = "#CBD5E1"
            else:
                text = f"🟢 {prefix} لا توجد ديون"
                btn_frame.base_bg = "#ECFDF5"
                btn_frame.hover_bg = "#D1FAE5"
                btn_frame.base_fg = "#047857"
                btn_frame.hover_fg = "#059669"
                btn_frame.base_border = "#CBD5E1"
        elif self.btn_theme == "Dark Mode":
            if has_debt:
                text = f"🔴 {prefix} توجد ديون!"
                btn_frame.base_bg = "#2A161A"
                btn_frame.hover_bg = "#373737"
                btn_frame.base_fg = "#FDA4AF"
                btn_frame.hover_fg = "#FFFFFF"
                btn_frame.base_border = "#F43F5E"
            else:
                text = f"🟢 {prefix} لا توجد ديون"
                btn_frame.base_bg = "#202020"
                btn_frame.hover_bg = "#373737"
                btn_frame.base_fg = "#E0E0E0"
                btn_frame.hover_fg = "#FFFFFF"
                btn_frame.base_border = "#555555"
        else:
            if has_debt:
                text = f"🔴 {prefix} توجد ديون!"
                btn_frame.base_bg = "#28111B"
                btn_frame.hover_bg = "#421526"
                btn_frame.base_fg = "#FDA4AF"
                btn_frame.hover_fg = "#FFFFFF"
                btn_frame.base_border = "#F43F5E"
            else:
                text = f"🟢 {prefix} لا توجد ديون"
                btn_frame.base_bg = self.COLOR_BG_CARD
                btn_frame.hover_bg = self.COLOR_BG_ROW_ALT
                btn_frame.base_fg = self.COLOR_TEXT_MUTED
                btn_frame.hover_fg = self.COLOR_NEON_CYAN
                btn_frame.base_border = self.COLOR_BORDER

        custom_button_color = self.get_category_color("buttons", "")
        if custom_button_color:
            btn_frame.base_fg = custom_button_color
            btn_frame.hover_fg = custom_button_color
        btn.config(
            text=text,
            bg=btn_frame.base_bg,
            fg=btn_frame.base_fg,
            activebackground=btn_frame.hover_bg,
            activeforeground=btn_frame.hover_fg,
            font=self.get_category_font("buttons", 10)
        )
        btn_frame.config(bg=btn_frame.base_border)

    def get_system_title_phrase(self):
        if self.shop_specialty == "هاردوير فقط":
            return "نظام إدارة خدمات الهاردوير"
        elif self.shop_specialty == "ميكس (سوفتوير وهاردوير)":
            return "نظام إدارة خدمات السوفتوير والهاردوير"
        else:
            return "نظام إدارة خدمات السوفتوير"

    def update_window_titles(self):
        self.root.title(f"NABIL GSM Services Log v2 | [الاشتراك: {self.title_status}]")
        system_phrase = self.get_system_title_phrase()
        if hasattr(self, 'header_title_lbl'):
            self.header_title_lbl.config(text=f"⚡ {self.shop_name} - {system_phrase}", font=self.get_font(15), fg=self.COLOR_NEON_CYAN)

    def save_config(self):
        try:
            config = {
                "geometry": self.root.geometry(),
                "state": self.root.state(),
                "currency_full": self.currency_full,
                "currency_abbr": self.currency_abbr,
                "work_mode": self.work_mode,
                "shop_name": self.shop_name,
                "shop_specialty": self.shop_specialty,
                "btn_theme": self.btn_theme,
                "app_pin": self.app_pin,
                "config_sig": self.compute_config_sig(self.app_pin),
                "font_family": self.font_family,
                "font_weight": self.font_weight,
                "tree_font_size": self.tree_font_size,
                "tree_font_weight": self.tree_font_weight,
                "font_customizations": self.font_customizations,
                "general_font_customizations": self.general_font_customizations,
                "theme_font_customizations": self.theme_font_customizations,
                "overdue_days": int(getattr(self, "overdue_days", 7))
            }
            if hasattr(self, 'current_sort_col'):
                config["sort_col"] = self.current_sort_col
                config["sort_state"] = self.current_sort_state
            with open(CONFIG_FILE, "w", encoding="utf-8") as f:
                json.dump(config, f, ensure_ascii=False, indent=4)
            return True
        except Exception:
            return False

    def load_config(self):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                config = json.load(f)
                if "geometry" in config:
                    self.root.geometry(config["geometry"])
                if "state" in config and config["state"] in ["zoomed", "normal"]:
                    self.root.state(config["state"])
                if "currency_full" in config:
                    self.currency_full = config["currency_full"]
                    self.currency_abbr = config.get("currency_abbr", "DH")
                if "work_mode" in config:
                    self.work_mode = config["work_mode"]
                if "shop_name" in config:
                    self.shop_name = config["shop_name"]
                if "shop_specialty" in config:
                    self.shop_specialty = config["shop_specialty"]
                if "btn_theme" in config:
                    self.btn_theme = config["btn_theme"]
                if "app_pin" in config:
                    loaded_pin = str(config["app_pin"]).strip()
                    if loaded_pin and not self.is_sha256_hash(loaded_pin):
                        self.app_pin = self.hash_pin(loaded_pin)
                        self.save_config()
                    else:
                        self.app_pin = loaded_pin
                if "font_family" in config:
                    self.font_family = config["font_family"]
                if "font_weight" in config:
                    self.font_weight = config["font_weight"]
                if "tree_font_size" in config:
                    self.tree_font_size = config["tree_font_size"]
                if "tree_font_weight" in config:
                    self.tree_font_weight = config["tree_font_weight"]
                saved_customizations = config.get("font_customizations")
                categories = ("general", "accounting", "service_form", "service_table", "inventory_table", "buttons")

                def normalize_customizations(source, base=None):
                    base_data = base if isinstance(base, dict) else self.font_customizations
                    normalized = json.loads(json.dumps(base_data, ensure_ascii=False))
                    if not isinstance(source, dict):
                        return normalized
                    for category in categories:
                        item = source.get(category)
                        if not isinstance(item, dict):
                            continue
                        family = str(item.get("family", normalized.get(category, {}).get("family", self.font_family)))
                        try:
                            size = max(8, min(24, int(item.get("size", normalized.get(category, {}).get("size", 10)))))
                        except (TypeError, ValueError):
                            size = 10
                        weight = "غليظ (Bold)" if "غليظ" in str(item.get("weight", "")) else "عادي (Regular)"
                        color = str(item.get("color", normalized.get(category, {}).get("color", "")))
                        if color and not re.fullmatch(r"#[0-9A-Fa-f]{6}", color):
                            color = ""
                        normalized_item = {"family": family, "size": size, "weight": weight, "color": color}
                        if category == "accounting":
                            # لا نستورد ألوان الخلفيات القديمة؛ التخصيص الآن للكتابة فقط.
                            box_text_colors = dict(self.default_accounting_text_colors)
                            previous_text_colors = normalized.get("accounting", {}).get("box_text_colors", {})
                            if isinstance(previous_text_colors, dict):
                                box_text_colors.update({k: v.upper() for k, v in previous_text_colors.items() if isinstance(v, str) and re.fullmatch(r"#[0-9A-Fa-f]{6}", v)})
                            incoming_text_colors = item.get("box_text_colors", {})
                            if isinstance(incoming_text_colors, dict):
                                for box_name, box_color in incoming_text_colors.items():
                                    if isinstance(box_name, str) and isinstance(box_color, str) and re.fullmatch(r"#[0-9A-Fa-f]{6}", box_color):
                                        box_text_colors[box_name] = box_color.upper()
                            normalized_item["box_text_colors"] = box_text_colors
                        normalized[category] = normalized_item
                    return normalized

                # Older config files had only font_customizations; migrate those as global defaults.
                global_source = config.get("general_font_customizations", saved_customizations)
                self.general_font_customizations = normalize_customizations(global_source, self.font_customizations)
                loaded_theme_customizations = config.get("theme_font_customizations", {})
                self.theme_font_customizations = {}
                if isinstance(loaded_theme_customizations, dict):
                    for theme_name, theme_settings in loaded_theme_customizations.items():
                        if theme_name in self.available_themes and isinstance(theme_settings, dict):
                            self.theme_font_customizations[theme_name] = normalize_customizations(
                                theme_settings, self.general_font_customizations
                            )
                if self.btn_theme in self.available_themes and self.btn_theme in self.theme_font_customizations:
                    self.font_customizations = json.loads(json.dumps(self.theme_font_customizations[self.btn_theme], ensure_ascii=False))
                else:
                    self.font_customizations = json.loads(json.dumps(self.general_font_customizations, ensure_ascii=False))

                try:
                    self.overdue_days = max(1, min(365, int(config.get("overdue_days", self.overdue_days))))
                except (TypeError, ValueError):
                    self.overdue_days = 7
                if "sort_col" in config:
                    self.current_sort_col = config["sort_col"]
                    self.current_sort_state = config.get("sort_state", 0)
            return True
        except Exception:
            return False

    def apply_sort(self, tv, col, state, is_archive=False):
        col_names = {
            "client": "اسم الزبون",
            "profit": "الربح",
            "date": "التاريخ"
        }
        if not is_archive:
            col_names["status"] = "حالة الدفع"
            col_names["repair_state"] = "حالة الجهاز"
        
        for c, name in col_names.items():
            if c in tv["columns"]:
                tv.heading(c, text=f"{name} ↕")
            
        l = [(tv.set(k, col), k) for k in tv.get_children('')]
        mapping = self.arch_mapping if is_archive else self.rows_mapping
        
        if state == 0:
            l.sort(key=lambda t: mapping.get(t[1], 0))
        else:
            if col == "profit":
                reverse = (state == 1)
                l.sort(key=lambda t: float(t[0]), reverse=reverse)
            elif col == "status" and not is_archive:
                reverse = (state == 2)
                l.sort(key=lambda t: 0 if "غير" in t[0] else (1 if "جزئي" in t[0] else 2), reverse=reverse)
            elif col in ["client", "repair_state"]:
                reverse = (state == 2)
                l.sort(key=lambda t: t[0].lower(), reverse=reverse)
            elif col == "date":
                reverse = (state == 2)
                l.sort(key=lambda t: t[0], reverse=reverse)
                
            icon = "↓" if state == 1 else "↑"
            tv.heading(col, text=f"{col_names[col]} {icon}")

        for index, (val, k) in enumerate(l):
            tv.move(k, '', index)
            vals = list(tv.item(k, 'values'))
            
            id_col_idx = len(vals) - 1
            vals[id_col_idx] = index + 1
            
            base_tag = "evenrow" if index % 2 == 0 else "oddrow"
            current_tags = tv.item(k, "tags")
            
            if not is_archive:
                color_tag = "paid_row"
                for t_name in ["working_row", "failed_row", "unpaid_row", "partial_row", "paid_row"]:
                    if t_name in current_tags:
                        color_tag = t_name
                        break
                tv.item(k, values=vals, tags=(base_tag, color_tag))
            else:
                tv.item(k, values=vals, tags=(base_tag, "paid_row"))

    def treeview_sort_column(self, tv, col, is_archive=False):
        if not is_archive:
            if getattr(self, 'current_sort_col', None) != col:
                self.current_sort_col = col
                self.current_sort_state = 1
            else:
                self.current_sort_state = (self.current_sort_state + 1) % 3
                
            self.apply_sort(tv, col, self.current_sort_state, False)
            self.save_config()
        else:
            if getattr(self, 'arch_sort_col', None) != col:
                self.arch_sort_col = col
                self.arch_sort_state = 1
            else:
                self.arch_sort_state = (self.arch_sort_state + 1) % 3
            self.apply_sort(tv, col, self.arch_sort_state, True)

    def apply_debt_sort(self, tv, col, state, mapping):
        col_names = {
            "date": "التاريخ",
            "amount": "المبلغ",
            "reason": "السبب"
        }
        for c, name in col_names.items():
            if c in tv["columns"]:
                tv.heading(c, text=f"{name} ↕")

        l = [(tv.set(k, col), k) for k in tv.get_children('')]
        if state == 0:
            l.sort(key=lambda t: mapping.get(t[1], 0))
        else:
            if col == "amount":
                reverse = (state == 1)
                l.sort(key=lambda t: float(t[0]), reverse=reverse)
            elif col == "reason":
                reverse = (state == 2)
                l.sort(key=lambda t: t[0].lower(), reverse=reverse)
            elif col == "date":
                reverse = (state == 2)
                l.sort(key=lambda t: t[0], reverse=reverse)

            icon = "↓" if state == 1 else "↑"
            tv.heading(col, text=f"{col_names[col]} {icon}")

        for index, (val, k) in enumerate(l):
            tv.move(k, '', index)
            vals = list(tv.item(k, 'values'))
            vals[3] = index + 1
            base_tag = "evenrow" if index % 2 == 0 else "oddrow"
            tv.item(k, values=vals, tags=(base_tag,))

    def init_main_window(self):
        self.root.deiconify()
        self.setup_ui()
        self.update_window_titles()
        self.load_services()
        self.apply_ui_layout()

    def show_onboarding_window(self):
        onb = tk.Toplevel(self.root)
        onb.title("إعداد مساحة العمل - Nabil GSM")
        onb.geometry("480x520")
        onb.configure(bg=self.COLOR_BG_MAIN)
        onb.resizable(False, False)
        onb.grab_set()

        onb.update_idletasks()
        x = (onb.winfo_screenwidth() - 480) // 2
        y = (onb.winfo_screenheight() - 520) // 2
        onb.geometry(f"480x520+{x}+{y}")

        def on_close_onboarding():
            self.root.destroy()
        onb.protocol("WM_DELETE_WINDOW", on_close_onboarding)
        self.bind_window_popup_dismiss(onb)

        tk.Label(onb, text="👋 مرحباً بك في Nabil GSM", font=self.get_font(16), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_MAIN).pack(pady=(25, 5))
        tk.Label(onb, text="يرجى إعداد بيئة عملك للبدء في استخدام البرنامج", font=self.get_font(10), fg=self.COLOR_TEXT_MUTED, bg=self.COLOR_BG_MAIN).pack(pady=(0, 20))

        card = tk.Frame(onb, bg=self.COLOR_BG_CARD, highlightbackground=self.COLOR_BORDER, highlightthickness=1, padx=20, pady=20)
        card.pack(fill="x", padx=30)

        tk.Label(card, text="اسم المحل / اسم المشترك:", font=self.get_font(11), fg=self.COLOR_TEXT_MAIN, bg=self.COLOR_BG_CARD).pack(anchor="e", pady=(0, 5))
        shop_entry = tk.Entry(card, font=self.get_font(11), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="right")
        shop_entry.pack(fill="x", pady=(0, 15), ipady=3)
        shop_entry.insert(0, "Nabil GSM")
        self.enable_copy_paste(shop_entry)

        tk.Label(card, text="العملة المحلية لبلدك:", font=self.get_font(11), fg=self.COLOR_TEXT_MAIN, bg=self.COLOR_BG_CARD).pack(anchor="e", pady=(0, 5))
        currencies = [
            "المغرب (DH)", "الجزائر (DA)", "مصر (LE)", "السعودية (SR)", "الإمارات (AED)", 
            "تونس (DT)", "ليبيا (LD)", "موريتانيا (UM)", "السودان (SDG)", "جيبوتي (FDJ)", 
            "الصومال (SOS)", "جزر القمر (CF)", "قطر (QR)", "الكويت (KD)", "عمان (OR)", 
            "البحرين (BD)", "اليمن (YR)", "العراق (IQD)", "سوريا (SYP)", "لبنان (LBP)", 
            "الأردن (JD)", "فلسطين (ILS)"
        ]
        curr_cb = self.create_bordered_combobox(card, values=currencies, font=self.get_font(11), state="readonly", justify="right")
        curr_cb.frame.pack(fill="x", pady=(0, 15))
        curr_cb.set("المغرب (DH)")

        tk.Label(card, text="نظام العمل داخل المحل:", font=self.get_font(11), fg=self.COLOR_TEXT_MAIN, bg=self.COLOR_BG_CARD).pack(anchor="e", pady=(0, 5))
        modes = ["صاحب المحل فقط (فردي)", "فني + شريك (شراكة)"]
        mode_cb = self.create_bordered_combobox(card, values=modes, font=self.get_font(11), state="readonly", justify="right")
        mode_cb.frame.pack(fill="x", pady=(0, 15))
        mode_cb.set("صاحب المحل فقط (فردي)")

        tk.Label(card, text="تخصص المحل (تقدر تبدلو من الإعدادات):", font=self.get_font(11), fg=self.COLOR_TEXT_MAIN, bg=self.COLOR_BG_CARD).pack(anchor="e", pady=(0, 5))
        specs = ["سوفتوير فقط", "هاردوير فقط", "ميكس (سوفتوير وهاردوير)"]
        spec_cb = self.create_bordered_combobox(card, values=specs, font=self.get_font(11), state="readonly", justify="right")
        spec_cb.frame.pack(fill="x")
        spec_cb.set("سوفتوير فقط")

        def save_and_start():
            shop_name_val = shop_entry.get().strip()
            if not shop_name_val:
                messagebox.showwarning("تنبيه", "يرجى كتابة اسم المحل أو المشترك!", parent=onb)
                return
                
            self.shop_name = shop_name_val
            self.currency_full = curr_cb.get()
            self.work_mode = mode_cb.get()
            self.shop_specialty = spec_cb.get()
            self.update_repair_states_by_specialty()
            match = re.search(r'\((.*?)\)', self.currency_full)
            self.currency_abbr = match.group(1) if match else self.currency_full

            self.save_config()
            
            onb.protocol("WM_DELETE_WINDOW", lambda: None)
            onb.destroy()
            self.init_main_window()

        start_btn = self.create_modern_btn(onb, "🚀 حفظ وبدء العمل", "#059669", "#10B981", "#03231B", "#064E3B", "#059669", "#6EE7B7", "#00F2FE", font=self.get_font(12), padx=30, pady=6, command=save_and_start)
        start_btn.pack(pady=25)

    def create_bordered_combobox(self, parent, **kwargs):
        border_c = self.get_input_border_color()
        wrap = tk.Frame(parent, bg=self.COLOR_INPUT_BG, highlightbackground=border_c, highlightthickness=1, padx=2, pady=1)
        cb = ttk.Combobox(wrap, **kwargs)
        cb.pack(fill="x", expand=True)
        self.bind_input_glow(cb, wrap)
        cb.frame = wrap
        return cb

    def center_window(self, win, width, height):
        win.update_idletasks()
        root_x = self.root.winfo_rootx()
        root_y = self.root.winfo_rooty()
        root_w = self.root.winfo_width()
        root_h = self.root.winfo_height()
        x = root_x + (root_w - width) // 2
        y = root_y + (root_h - height) // 2
        win.geometry(f"{width}x{height}+{x}+{y}")

    def on_close(self):
        self.save_config()
        try:
            if os.path.exists(DB_FILE):
                today_tag = datetime.now().strftime("%Y-%m-%d")
                auto_file = os.path.join(AUTO_BACKUP_DIR, f"auto_backup_{today_tag}.db")
                # SQLite backup API produces a consistent snapshot even if WAL is enabled.
                with sqlite3.connect(auto_file) as backup_conn:
                    self.conn.backup(backup_conn)
                backups = sorted([os.path.join(AUTO_BACKUP_DIR, f) for f in os.listdir(AUTO_BACKUP_DIR) if f.endswith(".db")])
                while len(backups) > 10:
                    os.remove(backups.pop(0))
        except Exception:
            pass
        self.root.destroy()

    def create_table(self):
        self.cursor.execute("""
            CREATE TABLE IF NOT EXISTS services (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                date TEXT NOT NULL,
                client_name TEXT NOT NULL,
                device_name TEXT NOT NULL,
                service_name TEXT NOT NULL,
                server_cost REAL DEFAULT 0,
                customer_price REAL DEFAULT 0,
                payment_status TEXT NOT NULL,
                notes TEXT,
                is_archived INTEGER DEFAULT 0
            )
        """)
        self.cursor.execute("""
            CREATE TABLE IF NOT EXISTS debts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                date TEXT NOT NULL,
                amount REAL NOT NULL,
                reason TEXT NOT NULL,
                is_hidden INTEGER DEFAULT 0
            )
        """)
        self.cursor.execute("""
            CREATE TABLE IF NOT EXISTS partner_debts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                date TEXT NOT NULL,
                amount REAL NOT NULL,
                reason TEXT NOT NULL,
                is_hidden INTEGER DEFAULT 0
            )
        """)
        self.cursor.execute("""
            CREATE TABLE IF NOT EXISTS app_security (
                sec_key TEXT PRIMARY KEY,
                sec_val TEXT NOT NULL
            )
        """)
        self.conn.commit()
        
        migrations = [
            ("services", "is_archived", "INTEGER DEFAULT 0"),
            ("debts", "is_hidden", "INTEGER DEFAULT 0"),
            ("partner_debts", "is_hidden", "INTEGER DEFAULT 0"),
            ("services", "hardware_cost", "REAL DEFAULT 0"),
            ("services", "repair_status", "TEXT DEFAULT 'جاهز للتسليم ✅'"),
            ("services", "paid_amount", "REAL DEFAULT 0"),
            ("services", "device_pin", "TEXT DEFAULT ''"),
            ("services", "intake_notes", "TEXT DEFAULT ''"),
            ("services", "device_imei", "TEXT DEFAULT ''")
        ]
        for tbl, col, col_def in migrations:
            try:
                self.cursor.execute(f"SELECT {col} FROM {tbl} LIMIT 1")
            except Exception:
                self.cursor.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {col_def}")
                self.conn.commit()

        self.cursor.execute("UPDATE services SET is_archived = 0 WHERE is_archived IS NULL")
        self.cursor.execute("UPDATE services SET server_cost = 0 WHERE server_cost IS NULL")
        self.cursor.execute("UPDATE services SET hardware_cost = 0 WHERE hardware_cost IS NULL")
        self.cursor.execute("UPDATE services SET repair_status = 'جاهز للتسليم ✅' WHERE repair_status IS NULL OR repair_status = ''")
        self.cursor.execute("UPDATE services SET paid_amount = customer_price WHERE payment_status = 'مدفوع' AND (paid_amount IS NULL OR paid_amount = 0)")
        self.cursor.execute("UPDATE services SET paid_amount = 0 WHERE payment_status = 'غير مدفوع' AND paid_amount IS NULL")
        self.cursor.execute("UPDATE services SET device_pin = '' WHERE device_pin IS NULL")
        self.cursor.execute("UPDATE services SET intake_notes = '' WHERE intake_notes IS NULL")
        self.cursor.execute("UPDATE services SET device_imei = '' WHERE device_imei IS NULL")
        self.cursor.execute("UPDATE debts SET is_hidden = 0 WHERE is_hidden IS NULL")
        self.cursor.execute("UPDATE partner_debts SET is_hidden = 0 WHERE is_hidden IS NULL")
        self.conn.commit()

    def load_services(self):
        if self.shop_specialty == "هاردوير فقط":
            base_services = self.hardware_services
            default_val = "Screen Replacement (LCD/OLED)"
        elif self.shop_specialty == "ميكس (سوفتوير وهاردوير)":
            base_services = self.software_services + self.hardware_services
            default_val = "FRP Unlock"
        else:
            base_services = self.software_services
            default_val = "FRP Unlock"

        try:
            self.cursor.execute("SELECT DISTINCT service_name FROM services WHERE service_name IS NOT NULL AND service_name != ''")
            db_services = [row[0] for row in self.cursor.fetchall()]
            combined_services = list(dict.fromkeys(base_services + db_services))
            self.service_cb["values"] = combined_services
        except Exception:
            self.service_cb["values"] = base_services

        if not self.service_cb.get() or self.service_cb.get() not in self.service_cb["values"]:
            self.service_cb.set(default_val)

    def setup_ui(self):
        header = tk.Frame(self.root, bg=self.COLOR_BG_MAIN)
        header.pack(fill="x", padx=self.PADDING_X, pady=(10, 4))

        menu_btn_frame = self.create_modern_btn(header, "⚙️ الإعدادات ▾", "#334155", "#475569", "#0F172A", "#1E293B", "#334155", "#94A3B8", "#00F2FE", padx=10, pady=3)
        menu_btn_frame.pack(side="left")
        menu_btn = menu_btn_frame.btn

        self.dropdown_frame = tk.Frame(self.root, bg=self.COLOR_INPUT_BG, highlightbackground=self.get_input_border_color(), highlightthickness=1, padx=1, pady=1)
        self.dropdown_visible = False

        def toggle_dropdown(event=None):
            self.close_active_popup()
            if self.dropdown_visible:
                self.dropdown_frame.place_forget()
                self.dropdown_visible = False
            else:
                self.root.update_idletasks()
                x_pos = menu_btn.winfo_rootx() - self.root.winfo_rootx()
                y_pos = menu_btn.winfo_rooty() - self.root.winfo_rooty() + menu_btn.winfo_height() + 2
                self.dropdown_frame.place(x=x_pos, y=y_pos, width=230)
                self.dropdown_frame.lift()
                self.dropdown_visible = True

        menu_btn.config(command=toggle_dropdown)

        hover_bg, hover_fg = self.get_theme_hover_colors()

        def add_menu_item(text, cmd):
            btn = tk.Button(
                self.dropdown_frame,
                text=text,
                bg=self.COLOR_INPUT_BG,
                fg=self.COLOR_TEXT_MAIN,
                activebackground=hover_bg,
                activeforeground=hover_fg,
                font=self.get_font(10),
                relief="flat",
                bd=0,
                cursor="hand2",
                anchor="w",
                padx=15,
                pady=6
            )
            def on_enter(e, hbg=hover_bg, hfg=hover_fg):
                e.widget.config(bg=hbg, fg=hfg)
            def on_leave(e):
                e.widget.config(bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN)
            btn.bind("<Enter>", on_enter)
            btn.bind("<Leave>", on_leave)
            def on_click():
                self.dropdown_frame.place_forget()
                self.dropdown_visible = False
                cmd()
            btn.config(command=on_click)
            btn.pack(fill="x")

        def add_separator():
            tk.Frame(self.dropdown_frame, bg=self.get_input_border_color(), height=1).pack(fill="x", padx=5, pady=2)

        add_menu_item("⚙  إعدادات المحل والرمز السري", self.open_shop_settings_window)
        add_menu_item("🎨  تخصيص المظهر", self.open_appearance_window)
        add_separator()
        add_menu_item("📊  إحصائيات وتقارير المحل", self.open_statistics_window)
        add_menu_item("💾  النسخ الاحتياطي والاسترجاع", self.backup_database)
        add_menu_item("📑  تصدير Excel", self.export_csv)
        add_separator()
        add_menu_item("🔑  معلومات التفعيل", self.open_activation_info)
        add_menu_item("📖  دليل الاستخدام", self.open_user_guide)
        add_menu_item("ℹ️  حول البرنامج", self.open_about_window)

        def hide_dropdown(event):
            self.close_active_popup(event)
            if self.dropdown_visible:
                x, y = self.root.winfo_pointerxy()
                widget = self.root.winfo_containing(x, y)
                if widget != menu_btn and widget != self.dropdown_frame and widget not in self.dropdown_frame.winfo_children():
                    self.dropdown_frame.place_forget()
                    self.dropdown_visible = False

        self.root.bind("<Button-1>", hide_dropdown, add="+")
        self.root.bind("<Escape>", lambda e: self.close_active_popup(), add="+")

        # أزرار الديون التفاعلية + الأرشيف (بدون زر الإحصائيات في الهيدر)
        self.debt_btn_frame = self.create_modern_btn(header, "🟢 ديوني: لا توجد ديون", "#059669", "#10B981", "#03231B", "#064E3B", "#059669", "#6EE7B7", "#00F2FE", padx=10, pady=3, command=self.open_debts_window)
        self.debt_btn_frame.pack(side="left", padx=(10, 0))
        
        self.partner_debt_btn_frame = self.create_modern_btn(header, "🟢 ديون الشريك: لا توجد ديون", "#059669", "#10B981", "#03231B", "#064E3B", "#059669", "#6EE7B7", "#00F2FE", padx=10, pady=3, command=self.open_partner_debts_window)
        if self.work_mode != "صاحب المحل فقط (فردي)":
            self.partner_debt_btn_frame.pack(side="left", padx=(10, 0))
        
        arch_top_btn = self.create_modern_btn(header, "📁 أرشيف العمليات", "#0284C7", "#0369A1", "#082F49", "#0C4A6E", "#0284C7", "#7DD3FC", "#00F2FE", padx=10, pady=3, command=self.open_archive_window)
        arch_top_btn.pack(side="left", padx=(10, 0))

        

        # تنبيه ذكي يظهر عند وجود ديون سابقة لزبون متكرر
        self.client_alert_lbl = tk.Label(header, text="", font=self.get_font(9, "bold"), fg="#F87171", bg=self.COLOR_BG_MAIN)
        self.client_alert_lbl.pack(side="left", padx=10)

        system_phrase = self.get_system_title_phrase()
        self.header_title_lbl = tk.Label(header, text=f"⚡ {self.shop_name} - {system_phrase}", font=self.get_font(15), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_MAIN)
        self.header_title_lbl.pack(side="right")

        self.kpi_container = tk.Frame(self.root, bg=self.COLOR_BG_MAIN)
        self.kpi_container.pack(fill="x", padx=self.PADDING_X, pady=4)

        self.frame_total, self.card_total_income = self.create_kpi_card(self.kpi_container, "المدخول العام", "#FB923C")
        self.frame_net, self.card_net_profit = self.create_kpi_card(self.kpi_container, "صافي الأرباح المحصلة", "#22D3EE")
        self.frame_half, self.card_half_profit = self.create_kpi_card(self.kpi_container, "نصف الربح", "#34D399")
        
        self.frame_server, self.card_server_cost = self.create_kpi_card(self.kpi_container, "مصاريف السيرفر", "#FBBF24")
        self.frame_hardware, self.card_hardware_cost = self.create_kpi_card(self.kpi_container, "ثمن القطع", "#A78BFA")
        self.frame_unpaid, self.card_unpaid = self.create_kpi_card(self.kpi_container, "الديون والباقي", "#F87171")

        box_border = self.get_input_border_color()
        form_frame = tk.Frame(self.root, bg=self.COLOR_BG_CARD, highlightbackground=box_border, highlightthickness=1, padx=12, pady=8)
        form_frame.pack(fill="x", padx=self.PADDING_X, pady=4)
        for i in range(4):
            form_frame.columnconfigure(i, weight=1, uniform="eq")

        IPADY_VAL, PADY_VAL = 2, 3

        # العمود 3 (أقصى اليمين): اسم الزبون + نوع الهاتف + كود القفل + IMEI
        col3 = tk.Frame(form_frame, bg=self.COLOR_BG_CARD)
        col3.grid(row=0, column=3, padx=6, pady=0, sticky="n")
        f_client = self.create_input_group(col3, "اسم الزبون")
        f_client.pack(fill="x", pady=PADY_VAL)
        self.client_entry = tk.Entry(f_client, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="right")
        self.client_entry.pack(side="left", fill="x", expand=True, padx=4, ipady=IPADY_VAL)
        self.bind_input_glow(self.client_entry, f_client)
        self.enable_copy_paste(self.client_entry)
        self.client_entry.bind("<FocusOut>", self.auto_fill_client_info)
        self.client_entry.bind("<Return>", self.auto_fill_client_info)

        f_device = self.create_input_group(col3, "نوع الهاتف")
        f_device.pack(fill="x", pady=PADY_VAL)
        self.device_entry = tk.Entry(f_device, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="right")
        self.device_entry.pack(side="left", fill="x", expand=True, padx=4, ipady=IPADY_VAL)
        self.bind_input_glow(self.device_entry, f_device)
        self.enable_copy_paste(self.device_entry)
        self.device_entry.bind("<FocusOut>", self.auto_fill_service_pricing)

        pin_imei_row = tk.Frame(col3, bg=self.COLOR_BG_CARD)
        pin_imei_row.pack(fill="x", pady=PADY_VAL)
        pin_imei_row.columnconfigure(0, weight=5)
        pin_imei_row.columnconfigure(1, weight=4)

        f_pin = self.create_input_group(pin_imei_row, "القفل", compact=True)
        f_pin.grid(row=0, column=1, sticky="ew", padx=(3, 0))
        self.device_pin_entry = tk.Entry(f_pin, width=7, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="right")
        self.device_pin_entry.pack(side="left", fill="x", expand=True, padx=2, ipady=IPADY_VAL)
        self.bind_input_glow(self.device_pin_entry, f_pin)
        self.enable_copy_paste(self.device_pin_entry)

        f_imei = self.create_input_group(pin_imei_row, "IMEI", compact=True)
        f_imei.grid(row=0, column=0, sticky="ew", padx=(0, 3))
        self.device_imei_entry = tk.Entry(f_imei, width=10, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="right")
        self.device_imei_entry.pack(side="left", fill="x", expand=True, padx=2, ipady=IPADY_VAL)
        self.bind_input_glow(self.device_imei_entry, f_imei)
        self.enable_copy_paste(self.device_imei_entry)

        # العمود 2: الثمن + الخدمة + ملاحظة الاستلام
        col2 = tk.Frame(form_frame, bg=self.COLOR_BG_CARD)
        col2.grid(row=0, column=2, padx=6, pady=0, sticky="n")
        f_price = self.create_input_group(col2, "الثمن الإجمالي")
        f_price.pack(fill="x", pady=PADY_VAL)
        self.price_entry = tk.Entry(f_price, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="right")
        self.price_entry.pack(side="left", fill="x", expand=True, padx=4, ipady=IPADY_VAL)
        self.bind_input_glow(self.price_entry, f_price)
        self.enable_copy_paste(self.price_entry)

        f_serv = self.create_input_group(col2, "الخدمة")
        f_serv.pack(fill="x", pady=PADY_VAL)
        self.service_cb = ttk.Combobox(f_serv, font=self.get_font(10), justify="right")
        self.service_cb.pack(side="left", fill="x", expand=True, padx=4, ipady=IPADY_VAL)
        self.bind_input_glow(self.service_cb, f_serv)
        self.enable_copy_paste(self.service_cb)
        self.service_cb.bind("<<ComboboxSelected>>", self.auto_fill_service_pricing)
        self.service_cb.bind("<FocusOut>", self.auto_fill_service_pricing)

        f_intake = self.create_input_group(col2, "حالة الاستلام")
        f_intake.pack(fill="x", pady=PADY_VAL)
        self.intake_notes_entry = tk.Entry(f_intake, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="right")
        self.intake_notes_entry.pack(side="left", fill="x", expand=True, padx=4, ipady=IPADY_VAL)
        self.bind_input_glow(self.intake_notes_entry, f_intake)
        self.enable_copy_paste(self.intake_notes_entry)

        # العمود 1: التكلفة + رقم الهاتف + التسبيق (العربون)
        col1 = tk.Frame(form_frame, bg=self.COLOR_BG_CARD)
        col1.grid(row=0, column=1, padx=6, pady=0, sticky="n")
        
        # العمود 0 (أقصى اليسار): حالة الدفع + حالة الجهاز + الباقي
        col0 = tk.Frame(form_frame, bg=self.COLOR_BG_CARD)
        col0.grid(row=0, column=0, padx=6, pady=0, sticky="n")
        f_status = self.create_input_group(col0, "حالة الدفع")
        f_status.pack(fill="x", pady=PADY_VAL)
        self.status_cb = ttk.Combobox(f_status, values=["مدفوع", "مدفوع جزئياً", "غير مدفوع"], font=self.get_font(10), state="readonly", justify="right")
        self.status_cb.pack(side="left", fill="x", expand=True, padx=4, ipady=IPADY_VAL)
        self.status_cb.set("مدفوع")
        self.bind_input_glow(self.status_cb, f_status)
        self.status_cb.bind("<<ComboboxSelected>>", self.on_instant_payment_change)

        if self.shop_specialty == "ميكس (سوفتوير وهاردوير)":
            mix_costs_row = tk.Frame(col1, bg=self.COLOR_BG_CARD)
            mix_costs_row.pack(fill="x", pady=PADY_VAL)
            mix_costs_row.columnconfigure(0, weight=1, uniform="mix_c")
            mix_costs_row.columnconfigure(1, weight=1, uniform="mix_c")

            f_server = self.create_input_group(mix_costs_row, "السيرفر", compact=True)
            f_server.grid(row=0, column=1, sticky="ew", padx=(3, 0))
            self.server_entry = tk.Entry(f_server, width=6, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="right")
            self.server_entry.pack(side="left", fill="x", expand=True, padx=2, ipady=IPADY_VAL)
            self.bind_input_glow(self.server_entry, f_server)
            self.enable_copy_paste(self.server_entry)

            f_hardware = self.create_input_group(mix_costs_row, "القطعة", compact=True)
            f_hardware.grid(row=0, column=0, sticky="ew", padx=(0, 3))
            self.hardware_entry = tk.Entry(f_hardware, width=6, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="right")
            self.hardware_entry.pack(side="left", fill="x", expand=True, padx=2, ipady=IPADY_VAL)
            self.bind_input_glow(self.hardware_entry, f_hardware)
            self.enable_copy_paste(self.hardware_entry)
        else:
            lbl_dynamic = "السيرفر" if self.shop_specialty == "سوفتوير فقط" else "ثمن القطعة"
            f_server = self.create_input_group(col1, lbl_dynamic)
            f_server.pack(fill="x", pady=PADY_VAL)
            self.server_entry = tk.Entry(f_server, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="right")
            self.server_entry.pack(side="left", fill="x", expand=True, padx=4, ipady=IPADY_VAL)
            self.bind_input_glow(self.server_entry, f_server)
            self.enable_copy_paste(self.server_entry)

        f_notes = self.create_input_group(col1, "رقم الهاتف")
        f_notes.pack(fill="x", pady=PADY_VAL)
        self.notes_entry = tk.Entry(f_notes, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="right")
        self.notes_entry.pack(side="left", fill="x", expand=True, padx=4, ipady=IPADY_VAL)
        self.bind_input_glow(self.notes_entry, f_notes)
        self.enable_copy_paste(self.notes_entry)

        f_avance = self.create_input_group(col1, "التسبيق (Avance)")
        f_avance.pack(fill="x", pady=PADY_VAL)
        self.paid_amount_entry = tk.Entry(f_avance, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="right")
        self.paid_amount_entry.pack(side="left", fill="x", expand=True, padx=4, ipady=IPADY_VAL)
        self.bind_input_glow(self.paid_amount_entry, f_avance)
        self.enable_copy_paste(self.paid_amount_entry)

        f_rep = self.create_input_group(col0, "حالة الجهاز")
        f_rep.pack(fill="x", pady=PADY_VAL)
        self.repair_status_cb = ttk.Combobox(f_rep, values=self.repair_states_list, font=self.get_font(9), state="readonly", justify="right")
        self.repair_status_cb.pack(side="left", fill="x", expand=True, padx=4, ipady=IPADY_VAL)
        self.repair_status_cb.set(self.repair_states_list[0])
        self.bind_input_glow(self.repair_status_cb, f_rep)
        self.repair_status_cb.bind("<<ComboboxSelected>>", self.on_instant_repair_change)

        f_rem_info = self.create_input_group(col0, "الباقي للأداء")
        f_rem_info.pack(fill="x", pady=PADY_VAL)
        self.rem_display_lbl = tk.Label(f_rem_info, text="0.00", font=self.get_font(10, "bold"), fg="#F87171", bg=self.COLOR_INPUT_BG, anchor="center")
        self.rem_display_lbl.pack(side="left", fill="x", expand=True, padx=4)

        def update_rem_preview(event=None):
            try:
                p = float(self.price_entry.get().strip() or 0)
                st = self.status_cb.get()
                if st == "مدفوع":
                    rem = 0.0
                elif st == "غير مدفوع":
                    rem = p
                else:
                    av = float(self.paid_amount_entry.get().strip() or 0)
                    rem = max(0.0, p - av)
                self.rem_display_lbl.config(text=f"{rem:.2f} {self.currency_abbr}")
            except Exception:
                self.rem_display_lbl.config(text="0.00")

        self.price_entry.bind("<KeyRelease>", update_rem_preview, add="+")
        self.paid_amount_entry.bind("<KeyRelease>", update_rem_preview, add="+")

        # حاوية أزرار الإجراءات
        actions_frame = tk.Frame(form_frame, bg=self.COLOR_BG_CARD)
        actions_frame.grid(row=1, column=0, columnspan=4, pady=(8, 0))

        btn_clear = self.create_modern_btn(actions_frame, "🧹 تفريغ الخانات", "#334155", "#475569", "#0F172A", "#1E293B", "#334155", "#94A3B8", "#FFFFFF", width=12, pady=4, command=self.clear_form)
        btn_archive = self.create_modern_btn(actions_frame, "📁 أرشفة العملية", "#0284C7", "#0369A1", "#082F49", "#0C4A6E", "#0284C7", "#7DD3FC", "#00F2FE", width=12, pady=4, command=self.archive_record)
        btn_delete = self.create_modern_btn(actions_frame, "🗑️ حذف العملية", "#E11D48", "#BE123C", "#2D0A14", "#4C0519", "#E11D48", "#FDA4AF", "#FF4D6D", width=12, pady=4, command=self.delete_record)
        btn_update = self.create_modern_btn(actions_frame, "✏️ تعديل العملية", "#D97706", "#B45309", "#2E1505", "#451A03", "#B45309", "#FDE68A", "#F59E0B", width=12, pady=4, command=self.update_record)
        btn_add = self.create_modern_btn(actions_frame, "⚡ إضافة عملية", "#2563EB", "#1D4ED8", "#0A1E3F", "#172554", "#2563EB", "#93C5FD", "#00F2FE", width=12, pady=4, command=self.add_record)
        btn_print = self.create_modern_btn(actions_frame, "🖨️ طباعة وصل", "#7C3AED", "#6D28D9", "#1E1338", "#2E1065", "#7C3AED", "#C4B5FD", "#00F2FE", width=12, pady=4, command=self.print_receipt_ticket)
        btn_whatsapp = self.create_modern_btn(actions_frame, "📱 رسالة واتساب", "#10B981", "#059669", "#03231B", "#064E3B", "#059669", "#6EE7B7", "#00F2FE", width=13, pady=4, command=self.send_whatsapp_message)

        btn_clear.pack(side="left", padx=3)
        btn_archive.pack(side="left", padx=3)
        btn_delete.pack(side="left", padx=3)
        btn_update.pack(side="left", padx=3)
        btn_add.pack(side="left", padx=3)
        btn_print.pack(side="left", padx=(10, 3))
        btn_whatsapp.pack(side="left", padx=3)

        # ==========================================================
        # 🔍 شريط البحث والفلترة وجرد الفترة الزمنية الموحد
        # ==========================================================
        filter_bar = tk.Frame(self.root, bg=self.COLOR_BG_CARD, highlightbackground=box_border, highlightthickness=1, padx=10, pady=5)
        filter_bar.pack(fill="x", padx=self.PADDING_X, pady=(2, 4))

        tk.Label(filter_bar, text="🔍 بحث:", font=self.get_font(9), fg=self.COLOR_TEXT_MUTED, bg=self.COLOR_BG_CARD).pack(side="right", padx=(2, 4))
        search_box_wrap = tk.Frame(filter_bar, bg=self.COLOR_INPUT_BG, highlightbackground=box_border, highlightthickness=1, padx=2, pady=1)
        search_box_wrap.pack(side="right", padx=4)
        self.main_search_entry = tk.Entry(search_box_wrap, font=self.get_font(9), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", width=20, justify="right")
        self.main_search_entry.pack(padx=2, ipady=1)
        self.bind_input_glow(self.main_search_entry, search_box_wrap)
        self.enable_copy_paste(self.main_search_entry)
        self.main_search_entry.bind("<KeyRelease>", lambda e: self.load_data())

        tk.Label(filter_bar, text="📅 جرد:", font=self.get_font(9), fg=self.COLOR_TEXT_MUTED, bg=self.COLOR_BG_CARD).pack(side="right", padx=(10, 4))
        period_wrap = tk.Frame(filter_bar, bg=self.COLOR_INPUT_BG, highlightbackground=box_border, highlightthickness=1, padx=2, pady=1)
        period_wrap.pack(side="right", padx=4)
        self.period_filter_cb = ttk.Combobox(
            period_wrap,
            values=["الكل", "اليوم فقط", "هذا الشهر", self.get_stale_filter_label()],
            font=self.get_font(9), state="readonly", width=17, justify="right"
        )
        self.period_filter_cb.set("الكل")
        self.period_filter_cb.pack()
        self.bind_input_glow(self.period_filter_cb, period_wrap)
        self.period_filter_cb.bind("<<ComboboxSelected>>", lambda e: self.load_data())

        tk.Label(filter_bar, text="💰 الدفع:", font=self.get_font(9), fg=self.COLOR_TEXT_MUTED, bg=self.COLOR_BG_CARD).pack(side="right", padx=(10, 4))
        pay_wrap = tk.Frame(filter_bar, bg=self.COLOR_INPUT_BG, highlightbackground=box_border, highlightthickness=1, padx=2, pady=1)
        pay_wrap.pack(side="right", padx=4)
        self.filter_pay_cb = ttk.Combobox(pay_wrap, values=["الكل", "مدفوع", "مدفوع جزئياً", "غير مدفوع"], font=self.get_font(9), state="readonly", width=11, justify="right")
        self.filter_pay_cb.set("الكل")
        self.filter_pay_cb.pack()
        self.bind_input_glow(self.filter_pay_cb, pay_wrap)
        self.filter_pay_cb.bind("<<ComboboxSelected>>", lambda e: self.load_data())

        tk.Label(filter_bar, text="📱 تصفية بالحالة:", font=self.get_font(9), fg=self.COLOR_TEXT_MUTED, bg=self.COLOR_BG_CARD).pack(side="right", padx=(10, 4))
        rep_wrap = tk.Frame(filter_bar, bg=self.COLOR_INPUT_BG, highlightbackground=box_border, highlightthickness=1, padx=2, pady=1)
        rep_wrap.pack(side="right", padx=4)
        self.filter_rep_cb = ttk.Combobox(rep_wrap, values=["الكل"] + self.repair_states_list, font=self.get_font(9), state="readonly", width=16, justify="right")
        self.filter_rep_cb.set("الكل")
        self.filter_rep_cb.pack()
        self.bind_input_glow(self.filter_rep_cb, rep_wrap)
        self.filter_rep_cb.bind("<<ComboboxSelected>>", lambda e: self.load_data())

        def reset_all_filters():
            self.stale_filter_active = False
            self.main_search_entry.delete(0, tk.END)
            self.period_filter_cb.set("الكل")
            self.filter_pay_cb.set("الكل")
            self.filter_rep_cb.set("الكل")
            self.load_data()

        btn_reset_flt = self.create_modern_btn(filter_bar, "🔄 عرض الكل", "#334155", "#475569", "#0F172A", "#1E293B", "#334155", "#94A3B8", "#00F2FE", font=self.get_font(9), padx=8, pady=1, command=reset_all_filters)
        btn_reset_flt.pack(side="left", padx=4)

        # زر الجرس موجود داخل filter_bar بجوار «عرض الكل» فقط، ولا يضاف إلى الهيدر العلوي.
        self.stale_bell_btn = self.create_modern_btn(
            filter_bar, "🔔 المتأخرات (0)",
            "#D97706", "#F59E0B", "#2E1505", "#451A03",
            "#D97706", "#FDE68A", "#FFFFFF",
            font=self.get_font(9), padx=8, pady=1, command=self.toggle_stale_devices_filter
        )
        self.stale_bell_btn.pack(side="left", padx=4)

        tbl_wrap_border = self.get_input_border_color()
        table_wrapper = tk.Frame(self.root, bg=self.COLOR_BG_CARD, highlightbackground=tbl_wrap_border, highlightthickness=1)
        table_wrapper.pack(fill="both", expand=True, padx=self.PADDING_X, pady=(2, 12))

        if self.shop_specialty == "ميكس (سوفتوير وهاردوير)":
            columns = ("notes", "date", "repair_state", "status", "profit", "price", "hardware_cost", "server_cost", "service", "device", "client", "id")
        else:
            columns = ("notes", "date", "repair_state", "status", "profit", "price", "server_cost", "service", "device", "client", "id")

        self.tree = ttk.Treeview(table_wrapper, columns=columns, show="headings", height=7, selectmode="extended", style="Service.Treeview")

        self.tree.heading("notes", text="رقم الهاتف")
        self.tree.heading("date", text="التاريخ ↕", command=lambda c="date": self.treeview_sort_column(self.tree, c, False))
        self.tree.heading("repair_state", text="حالة الجهاز ↕", command=lambda c="repair_state": self.treeview_sort_column(self.tree, c, False))
        self.tree.heading("status", text="حالة الدفع ↕", command=lambda c="status": self.treeview_sort_column(self.tree, c, False))
        self.tree.heading("service", text="الخدمة")
        self.tree.heading("device", text="نوع الهاتف")
        self.tree.heading("client", text="اسم الزبون ↕", command=lambda c="client": self.treeview_sort_column(self.tree, c, False))
        self.tree.heading("id", text="الرقم")
        self.tree.heading("profit", text="الربح ↕", command=lambda c="profit": self.treeview_sort_column(self.tree, c, False))
        self.tree.heading("price", text="الثمن")
        
        if self.shop_specialty == "ميكس (سوفتوير وهاردوير)":
            self.tree.heading("server_cost", text="السيرفر")
            self.tree.heading("hardware_cost", text="القطعة")
        elif self.shop_specialty == "هاردوير فقط":
            self.tree.heading("server_cost", text="القطعة")
        else:
            self.tree.heading("server_cost", text="السيرفر")
        
        self.tree.column("notes", anchor="center", width=90, stretch=tk.YES)
        self.tree.column("date", anchor="center", width=80, stretch=tk.YES)
        self.tree.column("repair_state", anchor="center", width=115, stretch=tk.YES)
        self.tree.column("status", anchor="center", width=95, stretch=tk.YES)
        self.tree.column("profit", anchor="center", width=65, stretch=tk.YES)
        self.tree.column("price", anchor="center", width=65, stretch=tk.YES)
        self.tree.column("server_cost", anchor="center", width=60, stretch=tk.YES)
        if self.shop_specialty == "ميكس (سوفتوير وهاردوير)":
            self.tree.column("hardware_cost", anchor="center", width=60, stretch=tk.YES)
        self.tree.column("service", anchor="center", width=130, stretch=tk.YES)
        self.tree.column("device", anchor="center", width=120, stretch=tk.YES)
        self.tree.column("client", anchor="center", width=85, stretch=tk.YES)
        self.tree.column("id", anchor="center", width=50, stretch=tk.NO)

        if self.btn_theme == "Cyber Neon":
            even_bg = "#050B17"
            odd_bg = "#091224"
        else:
            even_bg = self.COLOR_BG_CARD
            odd_bg = self.COLOR_BG_ROW_ALT

        self.tree.tag_configure("evenrow", background=even_bg)
        self.tree.tag_configure("oddrow", background=odd_bg)
        self.tree.tag_configure("paid_row", foreground="#16A34A" if self.btn_theme in self.light_themes_list else "#34D399")
        self.tree.tag_configure("unpaid_row", foreground="#DC2626" if self.btn_theme in self.light_themes_list else "#FB7185")
        self.tree.tag_configure("partial_row", foreground="#0284C7" if self.btn_theme in self.light_themes_list else "#38BDF8")
        self.tree.tag_configure("working_row", foreground="#D97706" if self.btn_theme in self.light_themes_list else "#FACC15")
        self.tree.tag_configure("failed_row", foreground="#64748B" if self.btn_theme in self.light_themes_list else "#94A3B8")

        scrollbar = ttk.Scrollbar(table_wrapper, orient="vertical", command=self.tree.yview, style="Vertical.TScrollbar")
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side="left", fill="both", expand=True, padx=0, pady=0)
        scrollbar.pack(side="right", fill="y", padx=0, pady=0)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        self.enable_tree_copy_menu(self.tree, is_debt=False, is_main_tree=True)

        def select_all_tree(event):
            if event.keycode == 65:
                self.tree.selection_set(self.tree.get_children())
                return "break"
        self.tree.bind("<Control-KeyPress>", select_all_tree, add="+")

    # ==========================================================
    # 🧠 ميزة 1: الإكمال التلقائي الذكي لبيانات الزبون وتنبيه الديون
    # ==========================================================
    def auto_fill_client_info(self, event=None):
        client_name = self.client_entry.get().strip()
        if not client_name:
            self.client_alert_lbl.config(text="")
            return

        self.cursor.execute(
            "SELECT notes FROM services WHERE LOWER(client_name) = LOWER(?) AND notes IS NOT NULL AND notes != '' AND notes != '-' ORDER BY id DESC LIMIT 1",
            (client_name,)
        )
        row = self.cursor.fetchone()
        if row and not self.notes_entry.get().strip():
            self.notes_entry.insert(0, row[0])

        self.cursor.execute(
            "SELECT SUM(customer_price - paid_amount) FROM services WHERE LOWER(client_name) = LOWER(?) AND payment_status != 'مدفوع' AND is_archived = 0",
            (client_name,)
        )
        debt_row = self.cursor.fetchone()
        old_debt = float(debt_row[0]) if debt_row and debt_row[0] else 0.0
        if old_debt > 0:
            self.client_alert_lbl.config(text=f"⚠️ تنبيه: الزبون ({client_name}) بذمته دين سابق قدره {old_debt:.2f} {self.currency_abbr}")
        else:
            self.client_alert_lbl.config(text="")

    # ==========================================================
    # 💡 التسعير التلقائي الذكي للخدمات (Auto-Price Memory)
    # ==========================================================
    def auto_fill_service_pricing(self, event=None):
        # لا تقم بتغيير السعر إذا كان المستخدم يعدل عملية محددة أو كتب السعر بنفسه
        if hasattr(self, "selected_id"):
            return
        if self.price_entry.get().strip():
            return

        serv_name = self.service_cb.get().strip()
        dev_name = self.device_entry.get().strip()
        if not serv_name:
            return

        row = None
        if dev_name:
            self.cursor.execute(
                "SELECT customer_price, server_cost, hardware_cost FROM services WHERE LOWER(service_name) = LOWER(?) AND LOWER(device_name) = LOWER(?) AND customer_price > 0 ORDER BY id DESC LIMIT 1",
                (serv_name, dev_name)
            )
            row = self.cursor.fetchone()

        if not row:
            self.cursor.execute(
                "SELECT customer_price, server_cost, hardware_cost FROM services WHERE LOWER(service_name) = LOWER(?) AND customer_price > 0 ORDER BY id DESC LIMIT 1",
                (serv_name,)
            )
            row = self.cursor.fetchone()

        if row:
            last_price, last_srv, last_hw = float(row[0] or 0), float(row[1] or 0), float(row[2] or 0)
            if last_price > 0:
                self.price_entry.insert(0, f"{last_price:.2f}")
                if self.status_cb.get() == "مدفوع":
                    self.paid_amount_entry.delete(0, tk.END)
                    self.paid_amount_entry.insert(0, f"{last_price:.2f}")
                    self.rem_display_lbl.config(text=f"0.00 {self.currency_abbr}")
                elif self.status_cb.get() == "غير مدفوع":
                    self.rem_display_lbl.config(text=f"{last_price:.2f} {self.currency_abbr}")

            if not self.server_entry.get().strip():
                if self.shop_specialty == "سوفتوير فقط" and last_srv > 0:
                    self.server_entry.insert(0, f"{last_srv:.2f}")
                elif self.shop_specialty == "هاردوير فقط" and last_hw > 0:
                    self.server_entry.insert(0, f"{last_hw:.2f}")
                elif self.shop_specialty == "ميكس (سوفتوير وهاردوير)":
                    if last_srv > 0:
                        self.server_entry.insert(0, f"{last_srv:.2f}")
                    if hasattr(self, "hardware_entry") and not self.hardware_entry.get().strip() and last_hw > 0:
                        self.hardware_entry.insert(0, f"{last_hw:.2f}")

    # ==========================================================
    # 🔔 جرس تنبيه الأجهزة المنسية والعمليات المتأخرة
    # ==========================================================
    def get_stale_filter_label(self):
        """إرجاع اسم فلتر التأخير وفق عدد الأيام المضبوط في إعدادات المحل."""
        try:
            days = max(1, min(365, int(getattr(self, "overdue_days", 7))))
        except (TypeError, ValueError):
            days = 7
        if days == 1:
            day_unit = "يوم"
        elif days == 2:
            day_unit = "يومين"
        elif 3 <= days <= 10:
            day_unit = "أيام"
        else:
            day_unit = "يوماً"
        return f"متأخرة (+{days} {day_unit})"

    def toggle_stale_devices_filter(self):
        stale_label = self.get_stale_filter_label()
        if self.period_filter_cb.get() == stale_label:
            self.period_filter_cb.set("الكل")
        else:
            self.period_filter_cb.set(stale_label)
        self.load_data()

    # ==========================================================
    # ⚡ تحديث فوري ومباشر عند تغيير حالة الجهاز أو حالة الدفع
    # ==========================================================
    def on_instant_repair_change(self, event=None):
        selected = self.tree.selection()
        if not selected:
            return
        new_rep = self.repair_status_cb.get().strip()
        rec_ids = [self.rows_mapping[item] for item in selected if item in self.rows_mapping]
        if not rec_ids:
            return
        placeholders = ",".join(["?"] * len(rec_ids))
        self.cursor.execute(f"UPDATE services SET repair_status = ? WHERE id IN ({placeholders})", [new_rep] + rec_ids)
        self.conn.commit()
        self.load_data()
        for item in self.tree.get_children():
            if self.rows_mapping.get(item) in rec_ids:
                self.tree.selection_add(item)

    def on_instant_payment_change(self, event=None):
        new_pay = self.status_cb.get().strip()
        try:
            price_val = float(self.price_entry.get().strip() or 0.0)
        except ValueError:
            price_val = 0.0

        if new_pay == "مدفوع":
            self.paid_amount_entry.delete(0, tk.END)
            self.paid_amount_entry.insert(0, f"{price_val:.2f}")
            self.rem_display_lbl.config(text=f"0.00 {self.currency_abbr}")
        elif new_pay == "غير مدفوع":
            self.paid_amount_entry.delete(0, tk.END)
            self.paid_amount_entry.insert(0, "0.00")
            self.rem_display_lbl.config(text=f"{price_val:.2f} {self.currency_abbr}")

        selected = self.tree.selection()
        if not selected:
            return
        rec_ids = [self.rows_mapping[item] for item in selected if item in self.rows_mapping]
        if not rec_ids:
            return
        placeholders = ",".join(["?"] * len(rec_ids))
        if new_pay == "مدفوع":
            self.cursor.execute(f"UPDATE services SET payment_status = 'مدفوع', paid_amount = customer_price WHERE id IN ({placeholders})", rec_ids)
        elif new_pay == "غير مدفوع":
            self.cursor.execute(f"UPDATE services SET payment_status = 'غير مدفوع', paid_amount = 0 WHERE id IN ({placeholders})", rec_ids)
        else:
            try:
                av_val = float(self.paid_amount_entry.get().strip() or 0.0)
            except ValueError:
                messagebox.showerror("خطأ", "مبلغ التسبيق غير صالح")
                return
            if not math.isfinite(av_val) or av_val <= 0:
                messagebox.showerror("خطأ", "يجب أن يكون التسبيق مبلغاً موجباً")
                return
            self.cursor.execute(f"SELECT MIN(customer_price) FROM services WHERE id IN ({placeholders})", rec_ids)
            min_price = float(self.cursor.fetchone()[0] or 0)
            if av_val >= min_price:
                messagebox.showerror("خطأ", "التسبيق يجب أن يكون أقل من ثمن كل عملية محددة")
                return
            self.cursor.execute(f"UPDATE services SET payment_status = 'مدفوع جزئياً', paid_amount = ? WHERE id IN ({placeholders})", [av_val] + rec_ids)
        self.conn.commit()
        self.load_data()
        for item in self.tree.get_children():
            if self.rows_mapping.get(item) in rec_ids:
                self.tree.selection_add(item)

    # ==========================================================
    # 🖨️ طباعة وصل الاستلام / الفاتورة + ملصق ظهر الهاتف (Sticker 40x30mm)
    # ==========================================================
    def print_receipt_ticket(self):
        if not hasattr(self, "selected_id"):
            messagebox.showwarning("تنبيه", "يرجى تحديد عملية من الجدول أولاً لطباعة وصل الاستلام أو الملصق!")
            return

        self.cursor.execute(
            "SELECT id, date, client_name, device_name, service_name, customer_price, payment_status, notes, repair_status, paid_amount, device_pin, intake_notes, device_imei FROM services WHERE id=?",
            (self.selected_id,)
        )
        row = self.cursor.fetchone()
        if not row:
            return

        rec_id, rec_date, client_name, device_name, service_name, price, pay_status, phone_notes, rep_status, paid_amt, dev_pin, intake_nt, dev_imei = row
        price = float(price or 0.0)
        paid_amt = float(paid_amt or 0.0)
        if pay_status == "مدفوع":
            paid_amt = price
        elif pay_status == "غير مدفوع":
            paid_amt = 0.0
        rem_amt = max(0.0, price - paid_amt)

        rep_status = rep_status if rep_status else self.repair_states_list[0]
        phone_notes = phone_notes if phone_notes and str(phone_notes) != "None" else "-"
        dev_pin = dev_pin if dev_pin else "غير محدد"
        intake_nt = intake_nt if intake_nt else "عادية"
        dev_imei = dev_imei if dev_imei else "غير مسجل"

        # تعقيم كافة المدخلات لمنع ثغرات HTML Injection / XSS
        safe_shop_name = html.escape(str(self.shop_name))
        safe_sys_phrase = html.escape(str(self.get_system_title_phrase()))
        safe_rec_date = html.escape(str(rec_date))
        safe_client_name = html.escape(str(client_name))
        safe_phone_notes = html.escape(str(phone_notes))
        safe_device_name = html.escape(str(device_name))
        safe_dev_pin = html.escape(str(dev_pin))
        safe_intake_nt = html.escape(str(intake_nt))
        safe_dev_imei = html.escape(str(dev_imei))
        safe_service_name = html.escape(str(service_name))
        safe_rep_status = html.escape(str(rep_status))
        safe_pay_status = html.escape(str(pay_status))
        safe_curr = html.escape(str(self.currency_abbr))
        barcode_code = f"GSM-{rec_id:04d}-{safe_dev_imei[-4:] if dev_imei != 'غير مسجل' and len(dev_imei) >= 4 else '0000'}"

        html_content = f"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<title>وصل صيانة وملصق - {safe_shop_name}</title>
<style>
    body {{
        font-family: 'Segoe UI', Tahoma, Arial, sans-serif;
        background-color: #f1f5f9;
        margin: 0;
        padding: 20px;
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 20px;
    }}
    .toolbar {{
        background: #0f172a;
        padding: 10px 18px;
        border-radius: 8px;
        display: flex;
        gap: 10px;
        box-shadow: 0 4px 10px rgba(0,0,0,0.15);
    }}
    .btn-action {{
        background: #0284c7;
        color: white;
        border: none;
        padding: 8px 16px;
        font-size: 13.5px;
        border-radius: 5px;
        cursor: pointer;
        font-weight: bold;
    }}
    .btn-sticker {{
        background: #7c3aed;
    }}
    .ticket {{
        background: #ffffff;
        width: 350px;
        padding: 20px;
        border: 2px dashed #0f172a;
        border-radius: 8px;
        box-shadow: 0 4px 12px rgba(0,0,0,0.08);
        color: #0f172a;
    }}
    .header {{
        text-align: center;
        border-bottom: 2px solid #0f172a;
        padding-bottom: 10px;
        margin-bottom: 12px;
    }}
    .shop-title {{
        font-size: 22px;
        font-weight: bold;
        margin: 0;
    }}
    .sub-title {{
        font-size: 12px;
        color: #475569;
        margin-top: 4px;
    }}
    .row {{
        display: flex;
        justify-content: space-between;
        padding: 5px 0;
        border-bottom: 1px dotted #cbd5e1;
        font-size: 13.5px;
    }}
    .label {{
        font-weight: bold;
        color: #334155;
    }}
    .val {{
        font-weight: 600;
        color: #0f172a;
    }}
    .total-box {{
        margin-top: 12px;
        padding: 10px;
        background: #f8fafc;
        border: 1px solid #0f172a;
        border-radius: 6px;
        text-align: center;
    }}
    .total-price {{
        font-size: 19px;
        font-weight: bold;
    }}
    .barcode-box {{
        margin-top: 12px;
        text-align: center;
        padding-top: 8px;
        border-top: 1px dashed #cbd5e1;
    }}
    .barcode-bars {{
        font-family: 'Courier New', monospace;
        font-size: 18px;
        letter-spacing: 3px;
        font-weight: bold;
        color: #0f172a;
    }}
    .barcode-txt {{
        font-family: Consolas, monospace;
        font-size: 11px;
        color: #475569;
    }}
    .footer {{
        text-align: center;
        margin-top: 10px;
        font-size: 11.5px;
        color: #475569;
    }}
    /* تصميم ملصق ظهر الهاتف Sticker Label 40x30mm */
    .sticker-card {{
        background: #ffffff;
        width: 220px;
        padding: 10px 12px;
        border: 2px solid #0f172a;
        border-radius: 6px;
        color: #0f172a;
        font-size: 12px;
        box-shadow: 0 4px 10px rgba(0,0,0,0.08);
    }}
    .sticker-head {{
        display: flex;
        justify-content: space-between;
        border-bottom: 1.5px solid #000;
        padding-bottom: 4px;
        margin-bottom: 5px;
        font-weight: bold;
        font-size: 13px;
    }}
    .sticker-line {{
        margin: 3px 0;
        font-weight: 600;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
    }}
    @media print {{
        body {{ background: none; padding: 0; margin: 0; }}
        .toolbar {{ display: none !important; }}
        body.print-receipt .sticker-card {{ display: none !important; }}
        body.print-receipt .ticket {{ box-shadow: none; border: 1px solid #000; width: 100%; max-width: 320px; }}
        body.print-sticker .ticket {{ display: none !important; }}
        body.print-sticker .sticker-card {{
            box-shadow: none;
            border: 1px solid #000;
            width: 48mm;
            padding: 2mm 3mm;
            font-size: 9.5pt;
        }}
    }}
</style>
<script>
    function printReceipt() {{
        document.body.className = 'print-receipt';
        window.print();
    }}
    function printSticker() {{
        document.body.className = 'print-sticker';
        window.print();
    }}
</script>
</head>
<body class="print-receipt" onload="printReceipt()">
    <div class="toolbar">
        <button class="btn-action" onclick="printReceipt()">🖨️ طباعة وصل الزبون (فاتورة)</button>
        <button class="btn-action btn-sticker" onclick="printSticker()">🏷️ طباعة ملصق ظهر الهاتف (Sticker)</button>
    </div>

    <div class="ticket">
        <div class="header">
            <h1 class="shop-title">⚡ {safe_shop_name}</h1>
            <div class="sub-title">{safe_sys_phrase}</div>
            <div class="sub-title">وصل استلام / فاتورة رقم: #{rec_id:04d}</div>
        </div>
        <div class="row"><span class="label">التاريخ:</span><span class="val">{safe_rec_date}</span></div>
        <div class="row"><span class="label">اسم الزبون:</span><span class="val">{safe_client_name}</span></div>
        <div class="row"><span class="label">رقم الهاتف:</span><span class="val">{safe_phone_notes}</span></div>
        <div class="row"><span class="label">نوع الجهاز:</span><span class="val">{safe_device_name}</span></div>
        <div class="row"><span class="label">رقم IMEI / S/N:</span><span class="val">{safe_dev_imei}</span></div>
        <div class="row"><span class="label">كود القفل / النمط:</span><span class="val">{safe_dev_pin}</span></div>
        <div class="row"><span class="label">حالة الاستلام:</span><span class="val">{safe_intake_nt}</span></div>
        <div class="row"><span class="label">الخدمة المطلوبة:</span><span class="val">{safe_service_name}</span></div>
        <div class="row"><span class="label">حالة الجهاز:</span><span class="val">{safe_rep_status}</span></div>
        <div class="row"><span class="label">حالة الدفع:</span><span class="val">{safe_pay_status}</span></div>
        <div class="row"><span class="label">المبلغ الإجمالي:</span><span class="val">{price:.2f} {safe_curr}</span></div>
        <div class="row"><span class="label">المبلغ المؤدى (التسبيق):</span><span class="val">{paid_amt:.2f} {safe_curr}</span></div>
        <div class="total-box">
            <div>الباقي للأداء عند الاستلام</div>
            <div class="total-price">{rem_amt:.2f} {safe_curr}</div>
        </div>
        <div class="barcode-box">
            <div class="barcode-bars">||| || |||| | ||| || |||| | |||</div>
            <div class="barcode-txt">{barcode_code}</div>
        </div>
        <div class="footer">
            شكراً لثقتكم بنا! يرجى الاحتفاظ بهذا الوصل عند استلام الجهاز.<br>المحل غير مسؤول عن الأجهزة التي يتأخر أصحابها عن استلامها أكثر من 30 يوماً.
        </div>
    </div>

    <div class="sticker-card">
        <div class="sticker-head">
            <span>#{rec_id:04d}</span>
            <span>{safe_rec_date}</span>
        </div>
        <div class="sticker-line">👤 {safe_client_name} ({safe_phone_notes})</div>
        <div class="sticker-line">📱 {safe_device_name}</div>
        <div class="sticker-line">🔑 القفل: {safe_dev_pin}</div>
        <div class="sticker-line">🛠 {safe_service_name}</div>
        <div class="sticker-line">💰 الباقي: {rem_amt:.2f} {safe_curr}</div>
    </div>
</body>
</html>"""

        try:
            with open(RECEIPT_FILE, "w", encoding="utf-8") as f:
                f.write(html_content)
            webbrowser.open(f"file:///{os.path.abspath(RECEIPT_FILE)}")
        except Exception as e:
            messagebox.showerror("خطأ", f"تعذر إنشاء ملف الطباعة: {e}")

    # ==========================================================
    # 📱 رسائل واتساب الذكية (تدعم الدفع الجزئي والتسبيق)
    # ==========================================================
    def send_whatsapp_message(self):
        if not hasattr(self, "selected_id"):
            messagebox.showwarning("تنبيه", "يرجى تحديد عملية من الجدول أولاً!")
            return

        client_name = self.client_entry.get().strip()
        device_name = self.device_entry.get().strip()
        service_name = self.service_cb.get().strip()
        price_str = self.price_entry.get().strip()
        pay_status = self.status_cb.get().strip()
        rep_status = self.repair_status_cb.get().strip()
        raw_phone = self.notes_entry.get().strip()

        try:
            price_f = float(price_str or 0)
            paid_f = float(self.paid_amount_entry.get().strip() or 0)
        except ValueError:
            price_f, paid_f = 0.0, 0.0

        rem_f = max(0.0, price_f - paid_f)

        phone_digits = re.sub(r'[^\d+]', '', raw_phone)
        if not phone_digits or len(phone_digits) < 8:
            messagebox.showwarning("تنبيه", "لا يوجد رقم هاتف صحيح لهذا الزبون!\nيرجى كتابة رقم هاتف الزبون في خانة 'رقم الهاتف'.")
            return

        country_codes = {
            "المغرب (DH)": "212", "الجزائر (DA)": "213", "مصر (LE)": "20",
            "السعودية (SR)": "966", "الإمارات (AED)": "971", "تونس (DT)": "216",
            "ليبيا (LD)": "218", "موريتانيا (UM)": "222", "السودان (SDG)": "249",
            "جيبوتي (FDJ)": "253", "الصومال (SOS)": "252", "جزر القمر (CF)": "269",
            "قطر (QR)": "974", "الكويت (KD)": "965", "عمان (OR)": "968",
            "البحرين (BD)": "973", "اليمن (YR)": "967", "العراق (IQD)": "964",
            "سوريا (SYP)": "963", "لبنان (LBP)": "961", "الأردن (JD)": "962",
            "فلسطين (ILS)": "970"
        }

        if phone_digits.startswith('0'):
            cc = country_codes.get(self.currency_full, "212")
            phone_formatted = cc + phone_digits[1:]
        elif phone_digits.startswith('+'):
            phone_formatted = phone_digits[1:]
        else:
            cc = country_codes.get(self.currency_full, "212")
            phone_formatted = cc + phone_digits

        if "تعذر" in rep_status or "مرفوض" in rep_status:
            message = (
                f"السلام عليكم أخي/أختي {client_name}،\n"
                f"بخصوص جهازك ({device_name})، نعتذر منك لأنه تعذر إتمام الخدمة ({service_name}).\n"
                f"تقدر تجي تستلم جهازك في أي وقت بدون أي مصاريف. مرحبا بك! ⚡ {self.shop_name}"
            )
        elif "قيد" in rep_status or "انتظار" in rep_status:
            message = (
                f"السلام عليكم أخي/أختي {client_name}،\n"
                f"كنعلموك أن جهازك ({device_name}) راه حالياً ({rep_status}) لعمل خدمة ({service_name}).\n"
                f"التكلفة المتفق عليها: {price_f:.2f} {self.currency_abbr} (التسبيق: {paid_f:.2f} | الباقي: {rem_f:.2f}).\n"
                f"غادي نعلموك غير يوجد إن شاء الله! ⚡ {self.shop_name}"
            )
        elif pay_status == "مدفوع جزئياً":
            message = (
                f"السلام عليكم أخي/أختي {client_name}،\n"
                f"كنعلموك بلي الجهاز ديالك ({device_name}) راه واجد ({rep_status}).\n"
                f"المبلغ الإجمالي: {price_f:.2f} {self.currency_abbr} | التسبيق: {paid_f:.2f} | المتبقي للأداء: {rem_f:.2f} {self.currency_abbr}.\n"
                f"مرحبا بك في أي وقت لاستلام جهازك! ⚡ {self.shop_name}"
            )
        elif pay_status == "غير مدفوع":
            message = (
                f"السلام عليكم أخي/أختي {client_name}،\n"
                f"كنعلموك بلي الجهاز ديالك ({device_name}) راه واجد ({rep_status}).\n"
                f"تذكير بالمبلغ المطلوب للأداء: {price_f:.2f} {self.currency_abbr}.\n"
                f"مرحبا بك في أي وقت لاستلام جهازك! ⚡ {self.shop_name}"
            )
        else:
            message = (
                f"السلام عليكم أخي/أختي {client_name}،\n"
                f"كنعلموك بلي الهاتف ديالك ({device_name}) راه واجد ({rep_status}) والحساب خالص ({price_f:.2f} {self.currency_abbr}).\n"
                f"مرحبا بك في أي وقت! ⚡ {self.shop_name}"
            )
        
        encoded_message = urllib.parse.quote(message)
        whatsapp_url = f"https://wa.me/{phone_formatted}?text={encoded_message}"
        webbrowser.open(whatsapp_url)

    # ==========================================================
    # 📊 ميزة 5: نافذة إحصائيات وتقارير المحل الذكية (من الإعدادات)
    # ==========================================================
    def open_statistics_window(self):
        if not self.verify_pin_dialog("أدخل الرمز السري لعرض تقارير وإحصائيات المحل:"):
            return

        stat_win = tk.Toplevel(self.root)
        stat_win.title("إحصائيات وتقارير المحل الذكية - NABIL GSM")
        stat_win.geometry("820x580")
        stat_win.configure(bg=self.COLOR_BG_MAIN)
        stat_win.grab_set()
        stat_win.resizable(False, False)
        self.center_window(stat_win, 820, 580)
        self.bind_window_popup_dismiss(stat_win)

        header = tk.Frame(stat_win, bg=self.COLOR_BG_MAIN)
        header.pack(fill="x", padx=25, pady=(15, 5))
        tk.Label(header, text="📊 لوحة الإحصائيات والتقارير التحليلية للمحل", font=self.get_font(15), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_MAIN).pack(side="right")

        this_month = datetime.now().strftime("%Y-%m")
        last_month_dt = datetime.now().replace(day=1) - timedelta(days=1)
        last_month = last_month_dt.strftime("%Y-%m")

        self.cursor.execute("SELECT COUNT(*), SUM(paid_amount - (server_cost + hardware_cost)) FROM services WHERE date LIKE ? AND payment_status != 'غير مدفوع'", (f"{this_month}%",))
        tm_count, tm_profit = self.cursor.fetchone()
        tm_count = int(tm_count or 0)
        tm_profit = float(tm_profit or 0.0)

        self.cursor.execute("SELECT COUNT(*), SUM(paid_amount - (server_cost + hardware_cost)) FROM services WHERE date LIKE ? AND payment_status != 'غير مدفوع'", (f"{last_month}%",))
        lm_count, lm_profit = self.cursor.fetchone()
        lm_count = int(lm_count or 0)
        lm_profit = float(lm_profit or 0.0)

        kpi_row = tk.Frame(stat_win, bg=self.COLOR_BG_MAIN)
        kpi_row.pack(fill="x", padx=25, pady=8)

        _, lbl_tm_p = self.create_kpi_card(kpi_row, f"صافي أرباح هذا الشهر ({this_month})", "#22D3EE")
        _, lbl_tm_c = self.create_kpi_card(kpi_row, "عدد الأجهزة المنجزة هذا الشهر", "#34D399")
        _, lbl_lm_p = self.create_kpi_card(kpi_row, f"أرباح الشهر الماضي ({last_month})", "#FB923C")
        _, lbl_lm_c = self.create_kpi_card(kpi_row, "أجهزة الشهر الماضي", "#A78BFA")

        lbl_tm_p.config(text=f"{tm_profit:.2f} {self.currency_abbr}")
        lbl_tm_c.config(text=f"{tm_count} جهاز")
        lbl_lm_p.config(text=f"{lm_profit:.2f} {self.currency_abbr}")
        lbl_lm_c.config(text=f"{lm_count} جهاز")

        mid_frame = tk.Frame(stat_win, bg=self.COLOR_BG_MAIN)
        mid_frame.pack(fill="both", expand=True, padx=25, pady=8)
        mid_frame.columnconfigure(0, weight=1)
        mid_frame.columnconfigure(1, weight=1)

        box_border = self.get_input_border_color()

        srv_card = tk.Frame(mid_frame, bg=self.COLOR_BG_CARD, highlightbackground=box_border, highlightthickness=1, padx=12, pady=12)
        srv_card.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        tk.Label(srv_card, text="🏆 أكثر الخدمات تحقيقاً للربح", font=self.get_font(12, "bold"), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_CARD).pack(anchor="e", pady=(0, 8))

        srv_tv = ttk.Treeview(srv_card, columns=("profit", "count", "service"), show="headings", height=7, style="Service.Treeview")
        srv_tv.heading("service", text="الخدمة")
        srv_tv.heading("count", text="العدد")
        srv_tv.heading("profit", text="صافي الربح")
        srv_tv.column("service", anchor="center", width=160)
        srv_tv.column("count", anchor="center", width=60)
        srv_tv.column("profit", anchor="center", width=100)
        srv_tv.pack(fill="both", expand=True)

        self.cursor.execute("""
            SELECT service_name, COUNT(*) as cnt, SUM(paid_amount - (server_cost + hardware_cost)) as prof
            FROM services
            WHERE payment_status != 'غير مدفوع'
            GROUP BY service_name
            ORDER BY prof DESC LIMIT 7
        """)
        for idx, (s_name, cnt, prof) in enumerate(self.cursor.fetchall()):
            srv_tv.insert("", "end", values=(f"{float(prof or 0):.2f} {self.currency_abbr}", cnt, s_name))

        cli_card = tk.Frame(mid_frame, bg=self.COLOR_BG_CARD, highlightbackground=box_border, highlightthickness=1, padx=12, pady=12)
        cli_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        tk.Label(cli_card, text="👑 أفضل الزبائن تعاملاً مع المحل", font=self.get_font(12, "bold"), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_CARD).pack(anchor="e", pady=(0, 8))

        cli_tv = ttk.Treeview(cli_card, columns=("total", "count", "client"), show="headings", height=7, style="Service.Treeview")
        cli_tv.heading("client", text="اسم الزبون")
        cli_tv.heading("count", text="الأجهزة")
        cli_tv.heading("total", text="إجمالي المعاملات")
        cli_tv.column("client", anchor="center", width=150)
        cli_tv.column("count", anchor="center", width=60)
        cli_tv.column("total", anchor="center", width=110)
        cli_tv.pack(fill="both", expand=True)

        self.cursor.execute("""
            SELECT client_name, COUNT(*) as cnt, SUM(customer_price) as tot
            FROM services
            GROUP BY LOWER(client_name)
            ORDER BY tot DESC LIMIT 7
        """)
        for idx, (c_name, cnt, tot) in enumerate(self.cursor.fetchall()):
            cli_tv.insert("", "end", values=(f"{float(tot or 0):.2f} {self.currency_abbr}", cnt, c_name))

        btn_close = self.create_modern_btn(stat_win, "إغلاق التقارير", "#334155", "#475569", "#0F172A", "#1E293B", "#334155", "#94A3B8", "#00F2FE", padx=30, pady=4, command=stat_win.destroy)
        btn_close.pack(pady=(5, 15))

    # ==========================================================
    # 💾 ميزة 4: النسخ الاحتياطي + استرجاع بضغطة زر
    # ==========================================================
    def backup_database(self):
        if not self.verify_pin_dialog("أدخل الرمز السري لإدارة النسخ الاحتياطي والاسترجاع:"):
            return
        backup_win = tk.Toplevel(self.root)
        backup_win.title("النسخ الاحتياطي والاسترجاع - NABIL GSM")
        backup_win.geometry("660x580")
        backup_win.configure(bg=self.COLOR_BG_MAIN)
        backup_win.grab_set()
        backup_win.resizable(False, False)
        self.center_window(backup_win, 660, 580)
        self.bind_window_popup_dismiss(backup_win)

        header = tk.Frame(backup_win, bg=self.COLOR_BG_MAIN)
        header.pack(fill="x", padx=25, pady=(20, 10))
        tk.Label(header, text="🛡 إدارة النسخ الاحتياطي واستعادة البيانات", font=self.get_font(15), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_MAIN, justify="right", anchor="e").pack(anchor="e", fill="x")
        tk.Label(header, text="يقوم البرنامج أيضاً بحفظ نسخة احتياطية تلقائية يومياً عند إغلاق البرنامج داخل مجلد Data/AutoBackups", font=self.get_font(9), fg=self.COLOR_TEXT_MUTED, bg=self.COLOR_BG_MAIN, justify="right", anchor="e").pack(anchor="e", fill="x")

        box_border = self.get_input_border_color()
        body = tk.Frame(backup_win, bg=self.COLOR_BG_CARD, highlightbackground=box_border, highlightthickness=1)
        body.pack(fill="both", expand=True, padx=25, pady=10)

        alert_bg = "#FEF2F2" if self.btn_theme in self.light_themes_list else "#2A161A"
        alert_box = tk.Frame(body, bg=alert_bg, highlightbackground="#EF4444", highlightthickness=1, padx=12, pady=8)
        alert_box.pack(fill="x", padx=15, pady=(15, 10))
        tk.Label(alert_box, text="⚠️ تنبيه أمني شديد الأهمية:", font=self.get_font(11), fg="#EF4444", bg=alert_bg, justify="right", anchor="e").pack(anchor="e", fill="x")
        tk.Label(alert_box, text="قاعدة البيانات المحلية تحتوي على أرباحك، ديونك، وسجل زبنائك الكامل. احرص على حفظ نسخة خارجية على فلاش USB أو Google Drive.", font=self.get_font(9), fg="#B91C1C" if self.btn_theme in self.light_themes_list else "#FCA5A5", bg=alert_bg, justify="right", anchor="e", wraplength=570).pack(anchor="e", fill="x", pady=(3, 0))

        steps_frame = tk.Frame(body, bg=self.COLOR_BG_CARD)
        steps_frame.pack(fill="both", expand=True, padx=15, pady=5)

        guide_steps = (
            "📌 الخيارات المتوفرة لديك الآن:\n"
            "1. '💾 حفظ نسخة احتياطية الآن': لحفظ ملف قاعدة البيانات في أي مكان تختاره على حاسوبك أو فلاش USB.\n"
            "2. '📥 استعادة نسخة احتياطية': لاختيار ملف قاعدة بيانات سابق (.db) واسترجاع كافة حساباتك بضغطة زر واحدة دون الحاجة لنقل الملفات يدوياً.\n"
            "3. النسخ التلقائي الذكي: يحتفظ البرنامج بآخر 10 نسخ يومية تلقائياً داخل مجلد (Data/AutoBackups)."
        )
        tk.Label(steps_frame, text=guide_steps, font=self.get_font(9), fg=self.COLOR_TEXT_MAIN, bg=self.COLOR_BG_CARD, justify="right", anchor="e", wraplength=570).pack(anchor="e", fill="both")

        db_path_box = tk.Frame(body, bg=self.COLOR_INPUT_BG, highlightbackground=box_border, highlightthickness=1, padx=10, pady=6)
        db_path_box.pack(fill="x", padx=15, pady=(0, 15))
        tk.Label(db_path_box, text=f"📂 مسار قاعدة البيانات الحالية:\n{os.path.abspath(DB_FILE)}", font=("Consolas", 8), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_INPUT_BG, justify="right", anchor="e").pack(fill="x")

        footer = tk.Frame(backup_win, bg=self.COLOR_BG_MAIN)
        footer.pack(fill="x", padx=25, pady=(5, 20))

        def do_backup():
            target_path = filedialog.asksaveasfilename(
                parent=backup_win,
                title="تحديد مكان حفظ النسخة الاحتياطية",
                initialfile="gsm_services.db",
                defaultextension=".db",
                filetypes=[("Database Files", "*.db"), ("All Files", "*.*")]
            )
            if target_path:
                try:
                    if os.path.abspath(target_path) == os.path.abspath(DB_FILE):
                        raise ValueError("لا يمكن حفظ النسخة فوق قاعدة البيانات المفتوحة")
                    with sqlite3.connect(target_path) as backup_conn:
                        self.conn.backup(backup_conn)
                    messagebox.showinfo("تم بنجاح", "تم إنشاء النسخة الاحتياطية بنجاح!", parent=backup_win)
                except Exception as e:
                    messagebox.showerror("خطأ", f"تعذر حفظ النسخة الاحتياطية: {e}", parent=backup_win)

        def do_restore():
            src_path = filedialog.askopenfilename(
                parent=backup_win,
                title="اختر ملف النسخة الاحتياطية للاسترجاع",
                filetypes=[("Database Files", "*.db"), ("All Files", "*.*")]
            )
            if src_path:
                try:
                    with open(src_path, "rb") as f:
                        header = f.read(16)
                    if not header.startswith(b"SQLite format 3\x00"):
                        messagebox.showerror("خطأ", "الملف المختار ليس قاعدة بيانات SQLite صالحة!", parent=backup_win)
                        return
                    test_conn = sqlite3.connect(src_path)
                    test_cur = test_conn.cursor()
                    test_cur.execute("PRAGMA integrity_check")
                    integrity = test_cur.fetchone()
                    test_cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='services'")
                    has_services_tbl = test_cur.fetchone()
                    test_conn.close()
                    if not integrity or integrity[0] != "ok" or not has_services_tbl:
                        messagebox.showerror("خطأ", "ملف قاعدة البيانات المختار تالف أو لا ينتمي لهذا البرنامج!", parent=backup_win)
                        return
                except Exception as e:
                    messagebox.showerror("خطأ", f"تعذر فحص ملف النسخة الاحتياطية: {e}", parent=backup_win)
                    return

                if messagebox.askyesno("تأكيد الاسترجاع", "هل أنت متأكد من استبدال قاعدة البيانات الحالية بالنسخة المختارة؟\nسيتم إعادة تشغيل البرنامج فوراً بعد الاسترجاع.", parent=backup_win):
                    try:
                        if os.path.abspath(src_path) == os.path.abspath(DB_FILE):
                            raise ValueError("لا يمكن الاسترجاع من قاعدة البيانات الحالية نفسها")
                        self.conn.close()
                        shutil.copy2(src_path, DB_FILE)
                        messagebox.showinfo("نجاح", "تم استرجاع النسخة الاحتياطية بنجاح! سيتم الآن إعادة تشغيل البرنامج.", parent=backup_win)
                        backup_win.destroy()
                        self.root.destroy()
                        main_start()
                    except Exception as e:
                        try:
                            self.conn = sqlite3.connect(DB_FILE)
                            self.cursor = self.conn.cursor()
                        except Exception:
                            pass
                        messagebox.showerror("خطأ", f"تعذر استرجاع النسخة الاحتياطية: {e}", parent=backup_win)

        btn_cancel = self.create_modern_btn(footer, "إغلاق", "#334155", "#475569", "#0F172A", "#1E293B", "#334155", "#94A3B8", "#00F2FE", width=10, pady=4, command=backup_win.destroy)
        btn_cancel.pack(side="left", padx=5)

        btn_restore = self.create_modern_btn(footer, "📥 استعادة نسخة احتياطية", "#0284C7", "#0369A1", "#082F49", "#0C4A6E", "#0284C7", "#7DD3FC", "#00F2FE", width=22, pady=4, command=do_restore)
        btn_restore.pack(side="right", padx=5)

        btn_save = self.create_modern_btn(footer, "💾 حفظ نسخة احتياطية الآن", "#059669", "#10B981", "#03231B", "#064E3B", "#059669", "#6EE7B7", "#00F2FE", width=22, pady=4, command=do_backup)
        btn_save.pack(side="right", padx=5)

    def open_user_guide(self):
        guide_win = tk.Toplevel(self.root)
        guide_win.title("دليل الاستخدام الشامل - NABIL GSM Services Log")
        guide_win.geometry("700x620")
        guide_win.configure(bg=self.COLOR_BG_MAIN)
        guide_win.grab_set()
        guide_win.resizable(False, False)
        self.center_window(guide_win, 700, 620)
        self.bind_window_popup_dismiss(guide_win)

        header = tk.Frame(guide_win, bg=self.COLOR_BG_MAIN)
        header.pack(fill="x", padx=25, pady=(15, 5))
        tk.Label(header, text="📖 دليل المستخدم وخصائص النظام الاحترافية", font=self.get_font(15), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_MAIN, justify="right", anchor="e").pack(anchor="e", fill="x")

        box_border = self.get_input_border_color()
        container = tk.Frame(guide_win, bg=self.COLOR_BG_CARD, highlightbackground=box_border, highlightthickness=1)
        container.pack(fill="both", expand=True, padx=25, pady=10)

        canvas = tk.Canvas(container, bg=self.COLOR_BG_CARD, borderwidth=0, highlightthickness=0)
        scrollbar = ttk.Scrollbar(container, orient="vertical", command=canvas.yview)
        scrollable_frame = tk.Frame(canvas, bg=self.COLOR_BG_CARD, padx=15, pady=15)

        scrollable_frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas_window = canvas.create_window((canvas.winfo_width(), 0), window=scrollable_frame, anchor="ne")
        
        def on_canvas_configure(event):
            canvas.itemconfig(canvas_window, width=event.width)
            canvas.coords(canvas_window, event.width, 0)
            
        canvas.bind("<Configure>", on_canvas_configure)
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        sections = [
            ("1. الإكمال التلقائي الذكي وتنبيه الديون (Auto-Fill)", 
             "• بمجرد كتابة اسم زبون سبق التعامل معه والضغط على Enter أو الانتقال للخانة التالية، يملأ البرنامج رقم هاتفه تلقائياً وينبهك في الأعلى إذا كان بذمته دين سابق."),
            ("2. نظام الدفع الجزئي (التسبيق / العربون - Avance)", 
             "• يمكنك اختيار 'مدفوع جزئياً' وكتابة مبلغ التسبيق، ليقوم البرنامج بحساب الصافي والباقي بدقة في الصندوق والوصل والواتساب."),
            ("3. كود القفل (PIN) وحالة الاستلام", 
             "• سجل كود قفل الهاتف وملاحظة حالة الجهاز عند الاستلام لتظهر في وصل الطباعة وتحمي المحل."),
            ("4. إحصائيات المحل وقفل الرمز السري (PIN Lock)", 
             "• تابع أكثر الخدمات ربحاً وأفضل الزبائن من قائمة الإعدادات -> إحصائيات وتقارير المحل، واحمِ البرنامج بكود سري من إعدادات المحل.")
        ]

        for title, desc in sections:
            sec_box = tk.Frame(scrollable_frame, bg=self.COLOR_BG_ROW_ALT, highlightbackground=self.COLOR_BORDER, highlightthickness=1, padx=12, pady=10)
            sec_box.pack(fill="x", pady=6)
            tk.Label(sec_box, text=title, font=self.get_font(11), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_ROW_ALT, justify="right", anchor="e").pack(anchor="e", fill="x")
            tk.Label(sec_box, text=desc, font=self.get_font(9), fg=self.COLOR_TEXT_MAIN, bg=self.COLOR_BG_ROW_ALT, justify="right", anchor="e", wraplength=580).pack(anchor="e", fill="x", pady=(4, 0))

        btn_close_guide = self.create_modern_btn(guide_win, "فهمت، إغلاق الدليل", "#059669", "#10B981", "#03231B", "#064E3B", "#059669", "#6EE7B7", "#00F2FE", padx=30, pady=4, command=guide_win.destroy)
        btn_close_guide.pack(pady=(0, 15))

    def open_activation_info(self):
        act_win = tk.Toplevel(self.root)
        act_win.title("معلومات الترخيص والتفعيل - NABIL GSM")
        act_win.geometry("520x460")
        act_win.configure(bg=self.COLOR_BG_MAIN)
        act_win.grab_set()
        act_win.resizable(False, False)
        self.center_window(act_win, 520, 460)
        self.bind_window_popup_dismiss(act_win)

        header = tk.Frame(act_win, bg=self.COLOR_BG_MAIN)
        header.pack(fill="x", padx=25, pady=(20, 10))
        tk.Label(header, text="🔑 رخصة النظام ومعلومات الاشتراك", font=self.get_font(15), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_MAIN, justify="right", anchor="e").pack(anchor="e", fill="x")

        box_border = self.get_input_border_color()
        card = tk.Frame(act_win, bg=self.COLOR_BG_CARD, highlightbackground=box_border, highlightthickness=1, padx=20, pady=15)
        card.pack(fill="both", expand=True, padx=25, pady=10)

        current_hwid = get_hwid()
        reg_date = self.cloud_license_data.get("reg_date", "غير متاح") if isinstance(self.cloud_license_data, dict) else "غير محدد"
        exp_date = self.cloud_license_data.get("exp_date", "LIFETIME") if isinstance(self.cloud_license_data, dict) else "غير محدد"
        last_seen = self.cloud_license_data.get("last_seen", "غير متاح على Spark") if isinstance(self.cloud_license_data, dict) else "اليوم"
        today_date = get_internet_date() or datetime.now().strftime("%Y-%m-%d")
        rem_str = calculate_remaining_time(exp_date, today_date)

        tk.Label(card, text="معرّف الجهاز الفريد (HWID):", font=self.get_font(10), fg=self.COLOR_TEXT_MAIN, bg=self.COLOR_BG_CARD, justify="right", anchor="e").pack(anchor="e", fill="x", pady=(0, 4))
        hw_box = tk.Frame(card, bg=self.COLOR_BG_CARD)
        hw_box.pack(fill="x", pady=(0, 15))
        
        hw_entry = tk.Entry(hw_box, font=("Consolas", 11), justify="center", bg=self.COLOR_INPUT_BG, fg=self.COLOR_NEON_CYAN, relief="flat")
        hw_entry.insert(0, current_hwid)
        hw_entry.config(state="readonly")
        hw_entry.pack(side="right", fill="x", expand=True, ipady=3)

        def copy_hwid():
            act_win.clipboard_clear()
            act_win.clipboard_append(current_hwid)
            messagebox.showinfo("تم النسخ", "تم نسخ كود الـ HWID بنجاح!", parent=act_win)

        btn_copy = self.create_modern_btn(hw_box, "📋 نسخ الكود", "#2563EB", "#1D4ED8", "#0A1E3F", "#172554", "#2563EB", "#93C5FD", "#00F2FE", padx=10, pady=2, command=copy_hwid)
        btn_copy.pack(side="left", padx=(0, 8))

        def make_row(parent, label_txt, val_txt, val_color="white"):
            f = tk.Frame(parent, bg=self.COLOR_BG_ROW_ALT, highlightbackground=self.COLOR_BORDER, highlightthickness=1, padx=10, pady=8)
            f.pack(fill="x", pady=3)
            tk.Label(f, text=label_txt, font=self.get_font(9), fg=self.COLOR_TEXT_MUTED, bg=self.COLOR_BG_ROW_ALT, justify="right", anchor="e").pack(side="right")
            tk.Label(f, text=val_txt, font=self.get_font(10), fg=val_color, bg=self.COLOR_BG_ROW_ALT, justify="left", anchor="w").pack(side="left")

        make_row(card, "تاريخ أول تفعيل للنسخة:", reg_date, self.COLOR_TEXT_MAIN)
        make_row(card, "تاريخ نهاية الترخيص:", exp_date, self.COLOR_TEXT_MAIN)
        make_row(card, "الوقت المتبقي في الاشتراك:", rem_str, "#059669" if rem_str != "EXPIRED" else "#DC2626")
        make_row(card, "آخر تزامن مع سيرفر Firebase:", last_seen, self.COLOR_TEXT_MAIN)
        make_row(card, "حالة الترخيص:", "نشط ومفعل أونلاين 🟢", "#10B981")

        btn_close_act = self.create_modern_btn(act_win, "إغلاق", "#334155", "#475569", "#0F172A", "#1E293B", "#334155", "#94A3B8", "#00F2FE", padx=30, pady=4, command=act_win.destroy)
        btn_close_act.pack(pady=(5, 15))

    def open_about_window(self):
        about_win = tk.Toplevel(self.root)
        about_win.title("حول البرنامج - NABIL GSM Services LOG v2")
        about_win.geometry("540x480")
        about_win.configure(bg=self.COLOR_BG_MAIN)
        about_win.grab_set()
        about_win.resizable(False, False)
        self.center_window(about_win, 540, 480)
        self.bind_window_popup_dismiss(about_win)

        tk.Label(about_win, text="⚡ NABIL GSM Services LOG v2", font=self.get_font(18), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_MAIN, justify="center").pack(pady=(25, 4))
        tk.Label(about_win, text="النظام الشامل لإدارة خدمات وأرباح مراكز صيانة الهواتف والأجهزة", font=self.get_font(10), fg=self.COLOR_TEXT_MUTED, bg=self.COLOR_BG_MAIN, justify="center").pack(pady=(0, 15))

        box_border = self.get_input_border_color()
        card = tk.Frame(about_win, bg=self.COLOR_BG_CARD, highlightbackground=box_border, highlightthickness=1, padx=20, pady=15)
        card.pack(fill="x", padx=30, pady=5)

        tk.Label(card, text="تم برمجة وتطوير هذا البرنامج بواسطة: NABIL GSM", font=self.get_font(12), fg="#0284C7" if self.btn_theme in self.light_themes_list else self.COLOR_NEON_CYAN, bg=self.COLOR_BG_CARD, justify="center").pack(pady=(5, 10))
        tk.Label(card, text="جميع الحقوق محفوظة © 2026 NABIL GSM", font=self.get_font(9), fg=self.COLOR_TEXT_MUTED, bg=self.COLOR_BG_CARD, justify="center").pack()

        social_box = tk.Frame(about_win, bg=self.COLOR_BG_MAIN)
        social_box.pack(pady=20)

        btn_fb = self.create_modern_btn(social_box, "📘 فيسبوك", "#1877F2", "#2563EB", "#0A1E3F", "#172554", "#2563EB", "#93C5FD", "#00F2FE", padx=12, pady=5, command=lambda: webbrowser.open("https://www.facebook.com/ElectroNabil7"))
        btn_fb.pack(side="left", padx=6)

        btn_wa = self.create_modern_btn(social_box, "💬 واتساب", "#059669", "#10B981", "#03231B", "#064E3B", "#059669", "#6EE7B7", "#00F2FE", padx=12, pady=5, command=lambda: webbrowser.open("https://wa.me/+212671294567"))
        btn_wa.pack(side="left", padx=6)

        btn_tg = self.create_modern_btn(social_box, "✈️ تيليجرام", "#0284C7", "#0369A1", "#082F49", "#0C4A6E", "#0284C7", "#7DD3FC", "#00F2FE", padx=12, pady=5, command=lambda: webbrowser.open("https://t.me/NabilGS"))
        btn_tg.pack(side="left", padx=6)

        btn_close_about = self.create_modern_btn(about_win, "إغلاق", "#334155", "#475569", "#0F172A", "#1E293B", "#334155", "#94A3B8", "#00F2FE", padx=25, pady=3, command=about_win.destroy)
        btn_close_about.pack()

    def open_archive_window(self):
        if not self.verify_pin_dialog("أدخل الرمز السري لفتح أرشيف العمليات:"):
            return

        arch_win = tk.Toplevel(self.root)
        arch_win.title("أرشيف العمليات والخدمات السابقة")
        arch_win.geometry("1060x650")
        arch_win.minsize(980, 580)
        arch_win.configure(bg=self.COLOR_BG_MAIN)
        arch_win.grab_set()
        self.center_window(arch_win, 1060, 650)
        self.bind_window_popup_dismiss(arch_win)

        header = tk.Frame(arch_win, bg=self.COLOR_BG_MAIN)
        header.pack(fill="x", padx=self.PADDING_X, pady=(15, 5))
        tk.Label(header, text="📁 أرشيف العمليات السابقة (المكتملة والمدفوعة)", font=self.get_font(16), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_MAIN).pack(side="right")

        kpi_container = tk.Frame(arch_win, bg=self.COLOR_BG_MAIN)
        kpi_container.pack(fill="x", padx=self.PADDING_X, pady=5)

        self.arch_frame_total, self.arch_card_total = self.create_kpi_card(kpi_container, "المدخول العام", "#FB923C")
        self.arch_frame_profit, self.arch_card_profit = self.create_kpi_card(kpi_container, "صافي الأرباح", "#22D3EE")
        self.arch_frame_half, self.arch_card_half_profit = self.create_kpi_card(kpi_container, "نصف الربح", "#34D399")
        
        self.arch_frame_server, self.arch_card_server = self.create_kpi_card(kpi_container, "مصاريف السيرفر", "#FBBF24")
        self.arch_frame_hardware, self.arch_card_hardware = self.create_kpi_card(kpi_container, "ثمن القطع", "#A78BFA")

        for f in [self.arch_frame_total, self.arch_frame_profit, self.arch_frame_half, self.arch_frame_server, self.arch_frame_hardware]:
            f.pack_forget()

        self.arch_frame_total.pack(side="right", fill="both", expand=True, padx=4)
        self.arch_frame_profit.pack(side="right", fill="both", expand=True, padx=4)
        if self.work_mode != "صاحب المحل فقط (فردي)":
            self.arch_frame_half.pack(side="right", fill="both", expand=True, padx=4)

        if self.shop_specialty == "سوفتوير فقط":
            self.arch_frame_server.pack(side="right", fill="both", expand=True, padx=4)
        elif self.shop_specialty == "هاردوير فقط":
            self.arch_frame_hardware.pack(side="right", fill="both", expand=True, padx=4)
        elif self.shop_specialty == "ميكس (سوفتوير وهاردوير)":
            self.arch_frame_server.pack(side="right", fill="both", expand=True, padx=4)
            self.arch_frame_hardware.pack(side="right", fill="both", expand=True, padx=4)

        search_frame = tk.Frame(arch_win, bg=self.COLOR_BG_CARD, highlightbackground=self.COLOR_BORDER, highlightthickness=1, padx=10, pady=8)
        search_frame.pack(fill="x", padx=self.PADDING_X, pady=5)
        tk.Label(search_frame, text="بحث باسم الزبون:", font=self.get_font(10), fg=self.COLOR_TEXT_MUTED, bg=self.COLOR_BG_CARD).pack(side="right", padx=5)
        search_entry = tk.Entry(search_frame, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", width=25, justify="right")
        search_entry.pack(side="right", padx=5, ipady=2)
        self.enable_copy_paste(search_entry)

        def filter_archive(event=None):
            load_archived_data(search_entry.get().strip())
        search_entry.bind("<Return>", filter_archive)
        btn_search_arch = self.create_modern_btn(search_frame, "🔍 بحث", "#2563EB", "#1D4ED8", "#0A1E3F", "#172554", "#2563EB", "#93C5FD", "#00F2FE", padx=10, pady=2, command=filter_archive)
        btn_search_arch.pack(side="right", padx=10)

        btn_box = tk.Frame(arch_win, bg=self.COLOR_BG_MAIN)
        btn_box.pack(side="bottom", fill="x", padx=self.PADDING_X, pady=(5, 15))

        tbl_wrap_border = self.get_input_border_color()
        table_wrapper = tk.Frame(arch_win, bg=self.COLOR_BG_CARD, highlightbackground=tbl_wrap_border, highlightthickness=1)
        table_wrapper.pack(side="top", fill="both", expand=True, padx=self.PADDING_X, pady=(5, 10))

        # إزالة عمود حالة الجهاز من الأرشيف لأن الأرشيف مخصص فقط للعمليات المكتملة والمدفوعة
        if self.shop_specialty == "ميكس (سوفتوير وهاردوير)":
            columns = ("notes", "date", "profit", "price", "hardware_cost", "server_cost", "service", "device", "client", "id")
        else:
            columns = ("notes", "date", "profit", "price", "server_cost", "service", "device", "client", "id")

        arch_tree = ttk.Treeview(table_wrapper, columns=columns, show="headings", height=10, selectmode="extended", style="Inventory.Treeview")

        arch_tree.heading("notes", text="رقم الهاتف")
        arch_tree.heading("date", text="التاريخ ↕", command=lambda c="date": self.treeview_sort_column(arch_tree, c, True))
        arch_tree.heading("profit", text="الربح ↕", command=lambda c="profit": self.treeview_sort_column(arch_tree, c, True))
        arch_tree.heading("price", text="الثمن")
        
        if self.shop_specialty == "ميكس (سوفتوير وهاردوير)":
            arch_tree.heading("server_cost", text="السيرفر")
            arch_tree.heading("hardware_cost", text="القطعة")
        elif self.shop_specialty == "هاردوير فقط":
            arch_tree.heading("server_cost", text="القطعة")
        else:
            arch_tree.heading("server_cost", text="السيرفر")
        
        arch_tree.heading("service", text="الخدمة")
        arch_tree.heading("device", text="نوع الهاتف")
        arch_tree.heading("client", text="اسم الزبون ↕", command=lambda c="client": self.treeview_sort_column(arch_tree, c, True))
        arch_tree.heading("id", text="الرقم")

        arch_tree.column("notes", anchor="center", width=95, stretch=tk.YES)
        arch_tree.column("date", anchor="center", width=85, stretch=tk.YES)
        arch_tree.column("profit", anchor="center", width=80, stretch=tk.YES)
        arch_tree.column("price", anchor="center", width=70, stretch=tk.YES)
        arch_tree.column("server_cost", anchor="center", width=70, stretch=tk.YES)
        if self.shop_specialty == "ميكس (سوفتوير وهاردوير)":
            arch_tree.column("hardware_cost", anchor="center", width=70, stretch=tk.YES)
        arch_tree.column("service", anchor="center", width=150, stretch=tk.YES)
        arch_tree.column("device", anchor="center", width=130, stretch=tk.YES)
        arch_tree.column("client", anchor="center", width=100, stretch=tk.YES)
        arch_tree.column("id", anchor="center", width=50, stretch=tk.NO)

        if self.btn_theme == "Cyber Neon":
            even_bg = "#050B17"
            odd_bg = "#091224"
        else:
            even_bg = self.COLOR_BG_CARD
            odd_bg = self.COLOR_BG_ROW_ALT

        arch_tree.tag_configure("evenrow", background=even_bg)
        arch_tree.tag_configure("oddrow", background=odd_bg)
        arch_tree.tag_configure("paid_row", foreground="#16A34A" if self.btn_theme in self.light_themes_list else "#34D399")

        arch_tree["displaycolumns"] = columns

        scr = ttk.Scrollbar(table_wrapper, orient="vertical", command=arch_tree.yview, style="Vertical.TScrollbar")
        arch_tree.configure(yscrollcommand=scr.set)
        arch_tree.pack(side="left", fill="both", expand=True)
        scr.pack(side="right", fill="y")
        self.enable_tree_copy_menu(arch_tree, is_debt=False)

        def select_all_arch(event):
            if event.keycode == 65:
                arch_tree.selection_set(arch_tree.get_children())
                return "break"
        arch_tree.bind("<Control-KeyPress>", select_all_arch, add="+")

        def load_archived_data(search_query=""):
            for item in arch_tree.get_children():
                arch_tree.delete(item)
            self.arch_mapping.clear()
            if search_query:
                self.cursor.execute(
                    "SELECT id, date, client_name, device_name, service_name, server_cost, customer_price, payment_status, notes, hardware_cost FROM services WHERE is_archived = 1 AND client_name LIKE ? ORDER BY id DESC",
                    (f"%{search_query}%",)
                )
            else:
                self.cursor.execute(
                    "SELECT id, date, client_name, device_name, service_name, server_cost, customer_price, payment_status, notes, hardware_cost FROM services WHERE is_archived = 1 ORDER BY id DESC"
                )
            rows = self.cursor.fetchall()
            
            total_income = net_profit = total_server = total_hardware = 0.0
            for idx, row in enumerate(rows):
                rec_id, dt, client, dev, serv, srv_cost, price, status, notes, hw_cost = row
                srv_cost = float(srv_cost or 0.0)
                price = float(price or 0.0)
                hw_cost = float(hw_cost or 0.0)
                
                profit = price - (srv_cost + hw_cost)
                
                total_server += srv_cost
                total_hardware += hw_cost
                total_income += price
                net_profit += profit
                
                display_number = idx + 1
                base_tag = "evenrow" if idx % 2 == 0 else "oddrow"
                notes_val = notes if notes and str(notes) != "None" else "-"
                
                if self.shop_specialty == "ميكس (سوفتوير وهاردوير)":
                    row_vals = (notes_val, dt, f"{profit:.2f}", f"{price:.2f}", f"{hw_cost:.2f}", f"{srv_cost:.2f}", serv, dev, client, display_number)
                else:
                    disp_c = srv_cost if self.shop_specialty == "سوفتوير فقط" else hw_cost
                    row_vals = (notes_val, dt, f"{profit:.2f}", f"{price:.2f}", f"{disp_c:.2f}", serv, dev, client, display_number)
                
                item_id = arch_tree.insert("", "end", values=row_vals, tags=(base_tag, "paid_row"))
                self.arch_mapping[item_id] = rec_id

            self.arch_card_total.config(text=f"{total_income:.2f} {self.currency_abbr}")
            self.arch_card_profit.config(text=f"{net_profit:.2f} {self.currency_abbr}")
            self.arch_card_half_profit.config(text=f"{(net_profit / 2):.2f} {self.currency_abbr}")
            self.arch_card_server.config(text=f"{total_server:.2f} {self.currency_abbr}")
            self.arch_card_hardware.config(text=f"{total_hardware:.2f} {self.currency_abbr}")
            
            if hasattr(self, 'arch_sort_col') and getattr(self, 'arch_sort_state', 0) > 0:
                self.apply_sort(arch_tree, self.arch_sort_col, self.arch_sort_state, True)

        def restore_record():
            selected = arch_tree.selection()
            if not selected:
                messagebox.showwarning("تنبيه", "يرجى تحديد عملية أو أكثر من الأرشيف لاسترجاعها!", parent=arch_win)
                return
            rec_ids = [self.arch_mapping.get(item) for item in selected if item in self.arch_mapping]
            if not rec_ids:
                return
            msg_confirm = "هل تريد إرجاع هذه العملية إلى القائمة الرئيسية؟" if len(rec_ids) == 1 else f"هل تريد إرجاع ({len(rec_ids)}) عمليات محددة إلى القائمة الرئيسية؟"
            if messagebox.askyesno("تأكيد", msg_confirm, parent=arch_win):
                placeholders = ",".join(["?"] * len(rec_ids))
                self.cursor.execute(f"UPDATE services SET is_archived = 0 WHERE id IN ({placeholders})", rec_ids)
                self.conn.commit()
                load_archived_data()
                self.load_data()
                messagebox.showinfo("نجاح", "تم استرجاع العمليات المحددة بنجاح!", parent=arch_win)

        def delete_archived_record():
            selected = arch_tree.selection()
            if not selected:
                messagebox.showwarning("تنبيه", "يرجى تحديد عملية أو أكثر لحذفها نهائياً!", parent=arch_win)
                return
            rec_ids = [self.arch_mapping.get(item) for item in selected if item in self.arch_mapping]
            if not rec_ids:
                return
            msg_confirm = "هل أنت متأكد من الحذف النهائي لهذه العملية من الأرشيف؟" if len(rec_ids) == 1 else f"هل أنت متأكد من الحذف النهائي لـ ({len(rec_ids)}) عمليات من الأرشيف؟"
            if messagebox.askyesno("تحذير", msg_confirm, parent=arch_win):
                placeholders = ",".join(["?"] * len(rec_ids))
                self.cursor.execute(f"DELETE FROM services WHERE id IN ({placeholders})", rec_ids)
                self.conn.commit()
                load_archived_data()
                messagebox.showinfo("نجاح", "تم الحذف النهائي بنجاح!", parent=arch_win)

        btn_del_arch = self.create_modern_btn(btn_box, "🗑 حذف نهائي", "#E11D48", "#BE123C", "#2D0A14", "#4C0519", "#E11D48", "#FDA4AF", "#FF4D6D", width=15, pady=4, command=delete_archived_record)
        btn_del_arch.pack(side="left", padx=5)

        btn_restore_arch = self.create_modern_btn(btn_box, "📥 استرجاع للنشطة", "#059669", "#10B981", "#03231B", "#064E3B", "#059669", "#6EE7B7", "#00F2FE", width=15, pady=4, command=restore_record)
        btn_restore_arch.pack(side="left", padx=5)
        load_archived_data()

    def apply_ui_layout(self):
        for f in [self.frame_total, self.frame_net, self.frame_half, self.frame_server, self.frame_hardware, self.frame_unpaid]:
            f.pack_forget()

        self.frame_total.pack(side="right", fill="both", expand=True, padx=4)
        self.frame_net.pack(side="right", fill="both", expand=True, padx=4)
        
        if self.work_mode != "صاحب المحل فقط (فردي)":
            self.frame_half.pack(side="right", fill="both", expand=True, padx=4)
            self.partner_debt_btn_frame.pack(side="left", padx=5, after=self.debt_btn_frame)
        else:
            self.partner_debt_btn_frame.pack_forget()

        if self.shop_specialty == "سوفتوير فقط":
            self.frame_server.pack(side="right", fill="both", expand=True, padx=4)
        elif self.shop_specialty == "هاردوير فقط":
            self.frame_hardware.pack(side="right", fill="both", expand=True, padx=4)
        elif self.shop_specialty == "ميكس (سوفتوير وهاردوير)":
            self.frame_server.pack(side="right", fill="both", expand=True, padx=4)
            self.frame_hardware.pack(side="right", fill="both", expand=True, padx=4)

        self.frame_unpaid.pack(side="right", fill="both", expand=True, padx=4)

        self.update_window_titles()
        self.load_services()
        self.load_data()

    # ==========================================================
    # ⚙ إعدادات المحل + ميزة 6: إعداد الرمز السري (PIN Lock)
    # ==========================================================
    def open_shop_settings_window(self):
        if not self.verify_pin_dialog("أدخل الرمز السري الحالي لتعديل إعدادات المحل:"):
            return

        shop_win = tk.Toplevel(self.root)
        shop_win.title("إعدادات المحل والرمز السري")
        shop_win.geometry("480x560")
        shop_win.configure(bg=self.COLOR_BG_MAIN)
        shop_win.grab_set()
        shop_win.resizable(False, False)
        self.center_window(shop_win, 480, 560)
        self.bind_window_popup_dismiss(shop_win)
        
        tk.Label(shop_win, text="⚙ إعدادات المحل والحماية", font=self.get_font(14), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_MAIN, justify="right", anchor="e").pack(pady=(15, 5), fill="x", padx=25)
        
        form = tk.Frame(shop_win, bg=self.COLOR_BG_CARD, highlightbackground=self.COLOR_BORDER, highlightthickness=1, padx=15, pady=15)
        form.pack(fill="x", padx=20, pady=10)
        
        tk.Label(form, text="اسم المحل / اسم المشترك:", font=self.get_font(10), fg=self.COLOR_TEXT_MAIN, bg=self.COLOR_BG_CARD, justify="right", anchor="e").pack(side="top", fill="x", pady=(0, 2))
        shop_entry = tk.Entry(form, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="right")
        shop_entry.pack(side="top", fill="x", pady=(0, 10), ipady=3)
        shop_entry.insert(0, self.shop_name)
        self.enable_copy_paste(shop_entry)

        tk.Label(form, text="العملة المحلية:", font=self.get_font(10), fg=self.COLOR_TEXT_MAIN, bg=self.COLOR_BG_CARD, justify="right", anchor="e").pack(side="top", fill="x", pady=(0, 2))
        currencies = [
            "المغرب (DH)", "الجزائر (DA)", "مصر (LE)", "السعودية (SR)", "الإمارات (AED)", 
            "تونس (DT)", "ليبيا (LD)", "موريتانيا (UM)", "السودان (SDG)", "جيبوتي (FDJ)", 
            "الصومال (SOS)", "جزر القمر (CF)", "قطر (QR)", "الكويت (KD)", "عمان (OR)", 
            "البحرين (BD)", "اليمن (YR)", "العراق (IQD)", "سوريا (SYP)", "لبنان (LBP)", 
            "الأردن (JD)", "فلسطين (ILS)"
        ]
        curr_cb = self.create_bordered_combobox(form, values=currencies, font=self.get_font(10), state="readonly", justify="right")
        curr_cb.frame.pack(side="top", fill="x", pady=(0, 10))
        curr_cb.set(self.currency_full if self.currency_full in currencies else "المغرب (DH)")
        
        tk.Label(form, text="نظام العمل داخل المحل:", font=self.get_font(10), fg=self.COLOR_TEXT_MAIN, bg=self.COLOR_BG_CARD, justify="right", anchor="e").pack(side="top", fill="x", pady=(0, 2))
        modes = ["صاحب المحل فقط (فردي)", "فني + شريك (شراكة)"]
        mode_cb = self.create_bordered_combobox(form, values=modes, font=self.get_font(10), state="readonly", justify="right")
        mode_cb.frame.pack(side="top", fill="x", pady=(0, 10))
        mode_cb.set(self.work_mode)

        tk.Label(form, text="تخصص المحل:", font=self.get_font(10), fg=self.COLOR_TEXT_MAIN, bg=self.COLOR_BG_CARD, justify="right", anchor="e").pack(side="top", fill="x", pady=(0, 2))
        specs = ["سوفتوير فقط", "هاردوير فقط", "ميكس (سوفتوير وهاردوير)"]
        spec_cb = self.create_bordered_combobox(form, values=specs, font=self.get_font(10), state="readonly", justify="right")
        spec_cb.frame.pack(side="top", fill="x", pady=(0, 10))
        spec_cb.set(getattr(self, 'shop_specialty', "سوفتوير فقط"))

        tk.Label(form, text="🔔 عدد أيام التأخير قبل إظهار التنبيه (من 1 إلى 365):", font=self.get_font(10), fg=self.COLOR_TEXT_MAIN, bg=self.COLOR_BG_CARD, justify="right", anchor="e").pack(side="top", fill="x", pady=(0, 2))
        overdue_days_spin = tk.Spinbox(
            form, from_=1, to=365, increment=1,
            font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN,
            insertbackground=self.COLOR_TEXT_MAIN, buttonbackground=self.COLOR_BG_CARD,
            relief="flat", justify="center", width=8
        )
        overdue_days_spin.pack(side="top", fill="x", pady=(0, 10), ipady=3)
        overdue_days_spin.delete(0, tk.END)
        overdue_days_spin.insert(0, str(getattr(self, "overdue_days", 7)))

        tk.Label(form, text="🔒 الرمز السري لقفل البرنامج والديون (اتركه فارغاً لإلغاء القفل):", font=self.get_font(9), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_CARD, justify="right", anchor="e").pack(side="top", fill="x", pady=(0, 2))
        pin_entry = tk.Entry(form, font=self.get_font(10), show="●", bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="center")
        pin_entry.pack(side="top", fill="x", ipady=3)
        if self.app_pin:
            pin_entry.insert(0, "********")

        def save_shop_settings():
            shop_name_val = shop_entry.get().strip()
            if not shop_name_val:
                messagebox.showwarning("تنبيه", "يرجى كتابة اسم المحل!", parent=shop_win)
                return

            try:
                overdue_days_val = int(overdue_days_spin.get().strip())
                if not 1 <= overdue_days_val <= 365:
                    raise ValueError
            except (TypeError, ValueError):
                messagebox.showwarning("قيمة غير صحيحة", "يرجى تحديد عدد أيام بين 1 و365.", parent=shop_win)
                overdue_days_spin.focus_set()
                return

            old_specialty = self.shop_specialty
            self.shop_name = shop_name_val
            self.overdue_days = overdue_days_val
            self.work_mode = mode_cb.get()
            self.currency_full = curr_cb.get()
            self.shop_specialty = spec_cb.get()
            raw_pin_input = pin_entry.get().strip()
            if raw_pin_input == "":
                self.app_pin = ""
                self.save_security_pin_to_db("")
            elif raw_pin_input != "********":
                self.app_pin = self.hash_pin(raw_pin_input)
                self.save_security_pin_to_db(self.app_pin)
            self.update_repair_states_by_specialty()
            
            match = re.search(r'\((.*?)\)', self.currency_full)
            self.currency_abbr = match.group(1) if match else self.currency_full

            self.save_config()

            # تحديث خيارات الفلترة فوراً عند تعديل عدد أيام التأخير.
            if hasattr(self, "period_filter_cb"):
                current_period = self.period_filter_cb.get()
                self.period_filter_cb.configure(
                    values=["الكل", "اليوم فقط", "هذا الشهر", self.get_stale_filter_label()]
                )
                if current_period.startswith("متأخرة ("):
                    self.period_filter_cb.set(self.get_stale_filter_label())

            self.apply_ui_layout()
            
            if old_specialty != self.shop_specialty:
                messagebox.showinfo("تحديث", "تم تغيير تخصص المحل، سيتم إعادة تشغيل البرنامج لتطبيق بنية الجداول الجديدة.", parent=shop_win)
                shop_win.destroy()
                self.root.destroy()
                main_start()
                return

            messagebox.showinfo("نجاح", "تم حفظ إعدادات المحل والرمز السري بنجاح!", parent=shop_win)
            shop_win.destroy()

        bottom_bar = tk.Frame(shop_win, bg=self.COLOR_BG_MAIN)
        bottom_bar.pack(side="bottom", fill="x", padx=20, pady=(0, 15))
        btn_save = self.create_modern_btn(bottom_bar, "💾 حفظ إعدادات المحل", "#059669", "#10B981", "#03231B", "#064E3B", "#059669", "#6EE7B7", "#00F2FE", padx=30, pady=5, command=save_shop_settings)
        btn_save.pack(fill="x")

    # ==========================================================
    # 🎨 تخصيص المظهر
    # ==========================================================
    def open_appearance_window(self):
        # Snapshot the current state once so Cancel restores all unsaved changes.
        if not hasattr(self, "_appearance_original_theme"):
            self._appearance_original_theme = self.btn_theme
            self._appearance_original_customizations = json.loads(json.dumps(self.font_customizations, ensure_ascii=False))
            self._appearance_original_general = json.loads(json.dumps(self.general_font_customizations, ensure_ascii=False))
            self._appearance_original_theme_customizations = json.loads(json.dumps(self.theme_font_customizations, ensure_ascii=False))
        target = getattr(self, "_appearance_target", self.btn_theme)
        if target not in self.available_themes and target != "عام":
            target = self.btn_theme
        if target == "عام":
            self.font_customizations = json.loads(json.dumps(self.general_font_customizations, ensure_ascii=False))
        else:
            source = self.theme_font_customizations.get(target, self.general_font_customizations)
            self.font_customizations = json.loads(json.dumps(source, ensure_ascii=False))

        app_win = tk.Toplevel(self.root)
        app_win.title("تخصيص المظهر والخطوط والألوان")
        app_win.geometry("980x760")
        app_win.minsize(850, 660)
        app_win.configure(bg=self.COLOR_BG_MAIN)
        app_win.grab_set()
        app_win.resizable(True, True)
        self.center_window(app_win, 980, 760)
        self.bind_window_popup_dismiss(app_win)

        self.style.configure("Appearance.TNotebook", background=self.COLOR_BG_MAIN, borderwidth=0, tabmargins=(2, 4, 2, 0))
        self.style.configure(
            "Appearance.TCombobox", fieldbackground=self.COLOR_INPUT_BG,
            background=self.COLOR_BG_CARD, foreground=self.COLOR_TEXT_MAIN,
            arrowcolor=self.COLOR_NEON_CYAN, bordercolor=self.COLOR_BORDER,
            lightcolor=self.COLOR_BORDER, darkcolor=self.COLOR_BORDER,
            borderwidth=1, relief="flat", font=self.get_font(10)
        )
        self.style.map(
            "Appearance.TCombobox",
            fieldbackground=[("readonly", self.COLOR_INPUT_BG), ("focus", self.COLOR_INPUT_BG)],
            foreground=[("readonly", self.COLOR_TEXT_MAIN), ("focus", self.COLOR_TEXT_MAIN)],
            bordercolor=[("readonly", self.COLOR_BORDER), ("focus", self.COLOR_NEON_CYAN)],
            lightcolor=[("readonly", self.COLOR_BORDER), ("focus", self.COLOR_NEON_CYAN)],
            darkcolor=[("readonly", self.COLOR_BORDER), ("focus", self.COLOR_NEON_CYAN)]
        )
        self.style.configure(
            "Appearance.TNotebook.Tab", background=self.COLOR_BG_ROW_ALT,
            foreground=self.COLOR_TEXT_MAIN, padding=(12, 7),
            font=self.get_font(10), borderwidth=1
        )
        self.style.map(
            "Appearance.TNotebook.Tab",
            background=[("selected", self.COLOR_BG_CARD), ("active", self.COLOR_BG_ROW_ALT)],
            foreground=[("selected", self.COLOR_NEON_CYAN), ("active", self.COLOR_TEXT_MAIN)],
        )

        tk.Label(
            app_win, text="🎨 تخصيص شامل للمظهر والخطوط والألوان",
            font=self.get_font(14), fg=self.COLOR_NEON_CYAN,
            bg=self.COLOR_BG_MAIN, justify="right", anchor="e"
        ).pack(pady=(12, 4), fill="x", padx=20)

        theme_row = tk.Frame(
            app_win, bg=self.COLOR_BG_CARD, highlightbackground=self.COLOR_BORDER,
            highlightcolor=self.COLOR_BORDER, highlightthickness=1, padx=12, pady=9
        )
        theme_row.pack(fill="x", padx=20, pady=(4, 8))
        tk.Label(
            theme_row, text="نمط التخصيص:", font=self.get_font(10),
            fg=self.COLOR_TEXT_MAIN, bg=self.COLOR_BG_CARD
        ).pack(side="right", padx=(0, 10))
        theme_options = ["عام"] + list(self.available_themes)
        theme_cb = ttk.Combobox(theme_row, values=theme_options, state="readonly", justify="right", width=25, style="Appearance.TCombobox")
        theme_cb.pack(side="right")
        theme_cb.set(target)

        note_text = (
            "اختر «عام» لتطبيق إعدادات الخطوط والألوان على جميع الثيمات، أو اختر ثيماً لتخصيصه وحده. "
            "حواف هذه النافذة بسماكة 1 بكسل وبلون الثيم الحالي."
        )
        tk.Label(
            app_win, text=note_text, font=self.get_font(9), fg=self.COLOR_TEXT_MUTED,
            bg=self.COLOR_BG_MAIN, anchor="e", justify="right", wraplength=920
        ).pack(fill="x", padx=22, pady=(0, 5))

        # Pack the action bar before the expanding notebook to reserve visible space for Save/Cancel.
        bottom_bar = tk.Frame(app_win, bg=self.COLOR_BG_MAIN)
        bottom_bar.pack(side="bottom", fill="x", padx=20, pady=(5, 14))

        notebook = ttk.Notebook(app_win, style="Appearance.TNotebook")
        notebook.pack(fill="both", expand=True, padx=20, pady=(0, 8))

        font_families = [
            "Segoe UI", "Tahoma", "Arial", "Dubai", "Calibri", "Cairo", "Tajawal",
            "Almarai", "Noto Sans Arabic", "Noto Naskh Arabic", "IBM Plex Sans Arabic",
            "Amiri", "Lateef", "Scheherazade New", "Traditional Arabic", "Simplified Arabic",
            "Arabic Typesetting", "Microsoft Uighur", "Sakkal Majalla", "Andalus", "Aptos", "Verdana"
        ]
        weights = ["عادي (Regular)", "غليظ (Bold)"]
        categories = [
            ("general", "إعدادات عامة"),
            ("accounting", "صناديق الحساب"),
            ("service_form", "إدخال الخدمة"),
            ("service_table", "جدول الخدمات"),
            ("inventory_table", "جداول الجرد والأرشيف"),
            ("buttons", "الأزرار"),
        ]
        box_titles = [
            "المدخول العام", "صافي الأرباح المحصلة", "نصف الربح",
            "مصاريف السيرفر", "ثمن القطع", "الديون والباقي"
        ]
        # Bright neon text colors; the accounting cards' background colors remain unchanged.
        neon_palette = [
            ("نيون سماوي", "#00F2FE"),
            ("نيون أخضر", "#34D399"),
            ("نيون بنفسجي", "#C084FC"),
            ("نيون ذهبي", "#FBBF24"),
            ("نيون أرجواني", "#FF4DCE"),
            ("نيون وردي", "#FB7185"),
            ("نيون أزرق", "#60A5FA"),
            ("نيون تركوازي", "#2DD4BF"),
            ("نيون أحمر", "#F87171"),
            ("أبيض واضح", "#F8FAFC"),
        ]
        palette_by_name = dict(neon_palette)
        palette_name_by_color = {color: name for name, color in neon_palette}
        controls = {}

        def effective_default_color(category):
            if category == "buttons":
                return self.COLOR_TEXT_MAIN if self.btn_theme == "Light Mode" else "#FFFFFF"
            return self.COLOR_TEXT_MAIN

        def modern_action_button(parent, text, command, kind="blue"):
            if kind == "green":
                args = ("#059669", "#10B981", "#03231B", "#064E3B", "#059669", "#6EE7B7", "#00F2FE")
            elif kind == "neutral":
                args = ("#334155", "#475569", "#0F172A", "#1E293B", "#334155", "#CBD5E1", "#FFFFFF")
            else:
                args = ("#2563EB", "#1D4ED8", "#0A1E3F", "#172554", "#2563EB", "#93C5FD", "#00F2FE")
            return self.create_modern_btn(parent, text, *args, padx=10, pady=3, command=command)

        for category, tab_title in categories:
            page = tk.Frame(
                notebook, bg=self.COLOR_BG_CARD, padx=18, pady=12,
                highlightbackground=self.COLOR_BORDER, highlightcolor=self.COLOR_BORDER,
                highlightthickness=1, bd=0
            )
            notebook.add(page, text=tab_title)
            page.columnconfigure(1, weight=1)
            cfg = self.font_customizations.get(category, {})
            family_var = tk.StringVar(value=cfg.get("family") or self.font_family)
            size_var = tk.StringVar(value=str(cfg.get("size", 10)))
            weight_var = tk.StringVar(value=cfg.get("weight", "عادي (Regular)"))
            color_var = tk.StringVar(value=cfg.get("color", ""))
            controls[category] = {"family": family_var, "size": size_var, "weight": weight_var, "color": color_var}

            def add_label(text, row, target_page=page):
                tk.Label(
                    target_page, text=text, font=self.get_font(10), fg=self.COLOR_TEXT_MAIN,
                    bg=self.COLOR_BG_CARD, anchor="e"
                ).grid(row=row, column=0, sticky="e", padx=(0, 12), pady=6)

            add_label("نوع الخط:", 0)
            family_cb = ttk.Combobox(page, textvariable=family_var, values=font_families, state="readonly", justify="right", style="Appearance.TCombobox")
            family_cb.grid(row=0, column=1, sticky="ew", pady=5)

            add_label("حجم الخط (8–24):", 1)
            size_spin = tk.Spinbox(
                page, from_=8, to=24, textvariable=size_var, width=8, justify="center",
                font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN,
                buttonbackground=self.COLOR_BG_ROW_ALT, insertbackground=self.COLOR_TEXT_MAIN,
                relief="flat", highlightthickness=1, highlightbackground=self.COLOR_BORDER,
                highlightcolor=self.COLOR_NEON_CYAN, bd=0
            )
            size_spin.grid(row=1, column=1, sticky="w", pady=5)

            add_label("سماكة الخط:", 2)
            weight_cb = ttk.Combobox(page, textvariable=weight_var, values=weights, state="readonly", justify="right", width=22, style="Appearance.TCombobox")
            weight_cb.grid(row=2, column=1, sticky="ew", pady=5)

            add_label("لون النص:", 3)
            color_row = tk.Frame(
                page, bg=self.COLOR_BG_CARD, highlightbackground=self.COLOR_BORDER,
                highlightcolor=self.COLOR_BORDER, highlightthickness=1, padx=4, pady=3
            )
            color_row.grid(row=3, column=1, sticky="ew", pady=5)
            swatch = tk.Label(
                color_row, text="   ", bg=color_var.get() or effective_default_color(category),
                relief="flat", bd=0, width=5, highlightthickness=1,
                highlightbackground=self.COLOR_BORDER
            )
            swatch.pack(side="right", padx=(0, 6))

            def choose_color(cat=category, var=color_var, preview=swatch):
                initial = var.get() or effective_default_color(cat)
                chosen = colorchooser.askcolor(color=initial, parent=app_win, title="اختر لون النص")
                if chosen and chosen[1]:
                    var.set(chosen[1].upper())
                    preview.config(bg=chosen[1].upper())

            def use_theme_color(cat=category, var=color_var, preview=swatch):
                var.set("")
                preview.config(bg=effective_default_color(cat))

            pick_btn = modern_action_button(color_row, "اختيار لون…", choose_color, "blue")
            pick_btn.pack(side="right", padx=3)
            theme_color_btn = modern_action_button(color_row, "لون الثيم", use_theme_color, "neutral")
            theme_color_btn.pack(side="right", padx=3)

            preview_label = tk.Label(
                page, text="معاينة: العربية 123 ABC",
                font=(family_var.get() or self.font_family, 12, "bold" if "غليظ" in weight_var.get() else "normal"),
                fg=color_var.get() or effective_default_color(category), bg=self.COLOR_BG_CARD,
                anchor="e", highlightthickness=1, highlightbackground=self.COLOR_BORDER,
                padx=10, pady=8
            )
            preview_label.grid(row=4, column=0, columnspan=2, sticky="ew", pady=(10, 4))

            def refresh_preview(*_args, family=family_var, size=size_var, weight=weight_var, color=color_var, preview=preview_label, cat=category):
                try:
                    preview_size = max(8, min(24, int(size.get())))
                except (TypeError, ValueError):
                    preview_size = 12
                preview.config(
                    font=(family.get() or self.font_family, preview_size, "bold" if "غليظ" in weight.get() else "normal"),
                    fg=color.get() or effective_default_color(cat)
                )

            controls[category]["refresh"] = refresh_preview
            family_cb.bind("<<ComboboxSelected>>", refresh_preview, add="+")
            weight_cb.bind("<<ComboboxSelected>>", refresh_preview, add="+")
            size_spin.bind("<KeyRelease>", refresh_preview, add="+")
            size_var.trace_add("write", refresh_preview)
            color_var.trace_add("write", refresh_preview)

            if category == "general":
                tk.Label(
                    page,
                    text="إذا اخترت «عام» من قائمة الثيمات، فالإعدادات التي تحفظها هنا ستُطبّق على جميع الثيمات. اختر ثيماً محدداً لتخصيصه وحده.",
                    font=self.get_font(9), fg=self.COLOR_TEXT_MUTED, bg=self.COLOR_BG_CARD,
                    anchor="e", justify="right", wraplength=780
                ).grid(row=5, column=0, columnspan=2, sticky="ew", pady=(10, 0))

            if category == "accounting":
                tk.Label(
                    page, text="لون الكتابة لكل صندوق حساب (الخلفيات تبقى كما هي):",
                    font=self.get_font(10), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_CARD, anchor="e"
                ).grid(row=5, column=0, columnspan=2, sticky="ew", pady=(10, 5))
                accounting_cfg = cfg.get("box_text_colors", {}) if isinstance(cfg.get("box_text_colors", {}), dict) else {}
                box_text_color_vars = {}
                for idx, box_title in enumerate(box_titles, start=6):
                    default_text_color = accounting_cfg.get(box_title, self.default_accounting_text_colors.get(box_title, "#00F2FE"))
                    box_var = tk.StringVar(value=default_text_color)
                    box_text_color_vars[box_title] = box_var
                    row = tk.Frame(
                        page, bg=self.COLOR_BG_CARD, highlightbackground=self.COLOR_BORDER,
                        highlightcolor=self.COLOR_BORDER, highlightthickness=1, padx=6, pady=3
                    )
                    row.grid(row=idx, column=0, columnspan=2, sticky="ew", pady=3)
                    row.columnconfigure(2, weight=1)
                    tk.Label(row, text=box_title, font=self.get_font(9), fg=self.COLOR_TEXT_MAIN, bg=self.COLOR_BG_CARD, anchor="e").grid(row=0, column=0, sticky="e", padx=(0, 8))
                    box_swatch = tk.Label(row, text="Aa", font=self.get_font(10, "bold"), fg=default_text_color, bg=self.COLOR_BG_CARD, width=5, relief="flat", highlightthickness=1, highlightbackground=self.COLOR_BORDER)
                    box_swatch.grid(row=0, column=1, padx=5)
                    preset_var = tk.StringVar(value=palette_name_by_color.get(default_text_color.upper(), "لون مخصص"))
                    preset_values = [name for name, _color in neon_palette] + ["لون مخصص"]
                    preset_cb = ttk.Combobox(row, values=preset_values, state="readonly", textvariable=preset_var, justify="right", width=16, style="Appearance.TCombobox")
                    preset_cb.grid(row=0, column=2, sticky="e", padx=4)

                    def apply_preset(_event=None, pv=preset_var, bv=box_var, sw=box_swatch):
                        color = palette_by_name.get(pv.get())
                        if color:
                            bv.set(color)
                            sw.config(fg=color)

                    preset_cb.bind("<<ComboboxSelected>>", apply_preset, add="+")

                    def choose_box_text_color(bv=box_var, pv=preset_var, sw=box_swatch):
                        chosen = colorchooser.askcolor(color=bv.get(), parent=app_win, title="اختر لون كتابة صندوق الحساب")
                        if chosen and chosen[1]:
                            chosen_hex = chosen[1].upper()
                            bv.set(chosen_hex)
                            pv.set(palette_name_by_color.get(chosen_hex, "لون مخصص"))
                            sw.config(fg=chosen_hex)

                    custom_btn = modern_action_button(row, "لون الكتابة…", choose_box_text_color, "blue")
                    custom_btn.grid(row=0, column=3, padx=(4, 0), sticky="e")
                controls[category]["box_text_colors"] = box_text_color_vars

        def collect_current_controls():
            updated = {}
            for category, _tab_title in categories:
                item = controls[category]
                try:
                    size = max(8, min(24, int(item["size"].get())))
                except (TypeError, ValueError):
                    size = 10
                color = item["color"].get().strip().upper()
                if color and not re.fullmatch(r"#[0-9A-F]{6}", color):
                    color = ""
                updated_item = {
                    "family": item["family"].get().strip() or self.font_family,
                    "size": size,
                    "weight": "غليظ (Bold)" if "غليظ" in item["weight"].get() else "عادي (Regular)",
                    "color": color,
                }
                if category == "accounting":
                    box_text_colors = dict(self.default_accounting_text_colors)
                    for box_title, var in item.get("box_text_colors", {}).items():
                        box_color = var.get().strip().upper()
                        if re.fullmatch(r"#[0-9A-F]{6}", box_color):
                            box_text_colors[box_title] = box_color
                    updated_item["box_text_colors"] = box_text_colors
                updated[category] = updated_item
            return updated

        current_target = target

        def preview_selected_theme(_event=None):
            nonlocal current_target
            selected_target = theme_cb.get()
            if selected_target == current_target:
                return
            draft = collect_current_controls()
            if current_target == "عام":
                self.general_font_customizations = json.loads(json.dumps(draft, ensure_ascii=False))
            else:
                self.theme_font_customizations[current_target] = json.loads(json.dumps(draft, ensure_ascii=False))
            current_target = selected_target
            self._appearance_target = selected_target
            if selected_target == "عام":
                self.font_customizations = json.loads(json.dumps(self.general_font_customizations, ensure_ascii=False))
            else:
                self.btn_theme = selected_target
                self.font_customizations = json.loads(json.dumps(self.theme_font_customizations.get(selected_target, self.general_font_customizations), ensure_ascii=False))
            self.apply_theme_colors()
            self.setup_styles()
            app_win.destroy()
            self.open_appearance_window()

        theme_cb.bind("<<ComboboxSelected>>", preview_selected_theme, add="+")

        def cancel_appearance():
            self.btn_theme = getattr(self, "_appearance_original_theme", self.btn_theme)
            self.font_customizations = getattr(self, "_appearance_original_customizations", self.font_customizations)
            self.general_font_customizations = getattr(self, "_appearance_original_general", self.general_font_customizations)
            self.theme_font_customizations = getattr(self, "_appearance_original_theme_customizations", self.theme_font_customizations)
            self.apply_theme_colors()
            self.setup_styles()
            for attr in (
                "_appearance_original_theme", "_appearance_original_customizations",
                "_appearance_original_general", "_appearance_original_theme_customizations", "_appearance_target"
            ):
                if hasattr(self, attr):
                    delattr(self, attr)
            app_win.destroy()

        app_win.protocol("WM_DELETE_WINDOW", cancel_appearance)

        def save_appearance():
            selected_target = theme_cb.get()
            updated = collect_current_controls()
            if selected_target == "عام":
                self.general_font_customizations = json.loads(json.dumps(updated, ensure_ascii=False))
                # A global save intentionally applies the same settings to every theme.
                self.theme_font_customizations = {
                    theme_name: json.loads(json.dumps(updated, ensure_ascii=False))
                    for theme_name in self.available_themes
                }
                self.font_customizations = json.loads(json.dumps(updated, ensure_ascii=False))
            else:
                self.theme_font_customizations[selected_target] = json.loads(json.dumps(updated, ensure_ascii=False))
                self.font_customizations = json.loads(json.dumps(updated, ensure_ascii=False))
                self.btn_theme = selected_target
            self.font_family = updated["service_form"]["family"]
            self.font_weight = updated["service_form"]["weight"]
            self.tree_font_size = f"عادي ({updated['service_table']['size']})"
            self.tree_font_weight = updated["service_table"]["weight"]
            self.save_config()
            for attr in (
                "_appearance_original_theme", "_appearance_original_customizations",
                "_appearance_original_general", "_appearance_original_theme_customizations", "_appearance_target"
            ):
                if hasattr(self, attr):
                    delattr(self, attr)
            app_win.destroy()
            messagebox.showinfo(
                "تحديث المظهر",
                "تم حفظ التخصيص. سيُعاد تشغيل البرنامج لتطبيق الخطوط والألوان على جميع النوافذ.",
                parent=self.root
            )
            self.root.destroy()
            main_start()

        btn_save = modern_action_button(bottom_bar, "💾 حفظ وتطبيق المظهر", save_appearance, "green")
        btn_save.pack(side="right", padx=(0, 6))
        btn_cancel = modern_action_button(bottom_bar, "إلغاء", cancel_appearance, "neutral")
        btn_cancel.pack(side="right", padx=6)

    def bind_input_glow(self, widget, container_frame):
        """Register an input and apply the independent service/form typography."""
        form_font = self.get_category_font("service_form", 10)
        form_color = self.get_category_color("service_form", self.COLOR_TEXT_MAIN)
        try:
            if isinstance(widget, ttk.Combobox):
                widget.configure(style="Input.TCombobox", font=form_font)
            else:
                widget.configure(font=form_font, fg=form_color, insertbackground=form_color)
        except (tk.TclError, TypeError):
            pass
        if not hasattr(self, "_input_glow_bindings"):
            self._input_glow_bindings = []
        self._input_glow_bindings.append((widget, container_frame))

        # Bind once at the application level so later widget-specific bindings
        # cannot replace the focus behavior, and clicks on blank space are handled.
        if not getattr(self, "_input_glow_events_bound", False):
            self.root.bind_all("<FocusIn>", self._handle_input_glow_focus_in, add="+")
            self.root.bind_all("<FocusOut>", self._handle_input_glow_focus_out, add="+")
            self.root.bind_all("<Button-1>", self._handle_input_glow_click, add="+")
            self._input_glow_events_bound = True

    def _input_glow_match(self, event_widget):
        """Return the registered input/container matching a widget or its child."""
        if event_widget is None:
            return None
        for widget, container_frame in reversed(getattr(self, "_input_glow_bindings", [])):
            try:
                if not widget.winfo_exists() or not container_frame.winfo_exists():
                    continue
                current = event_widget
                while current is not None:
                    if current == widget:
                        return widget, container_frame
                    current = getattr(current, "master", None)
            except (tk.TclError, AttributeError):
                continue
        return None

    def _set_input_glow(self, container_frame, active):
        try:
            color = self.COLOR_NEON_CYAN if active else self.get_input_border_color()
            # Tk draws highlight borders in whole screen pixels; 1 px is the
            # thinner, crisp alternative to the previous 2 px outline.
            container_frame.config(
                highlightbackground=color,
                highlightcolor=color,
                highlightthickness=1,
            )
        except tk.TclError:
            pass

    def _clear_input_glows(self, except_frame=None):
        for _widget, container_frame in getattr(self, "_input_glow_bindings", []):
            if container_frame != except_frame:
                self._set_input_glow(container_frame, False)

    def _handle_input_glow_focus_in(self, event):
        match = self._input_glow_match(getattr(event, "widget", None))
        if match:
            self._clear_input_glows(except_frame=match[1])
            self._set_input_glow(match[1], True)

    def _handle_input_glow_focus_out(self, event):
        match = self._input_glow_match(getattr(event, "widget", None))
        if match:
            self._set_input_glow(match[1], False)

    def _handle_input_glow_click(self, event):
        clicked = self._input_glow_match(getattr(event, "widget", None))
        if clicked:
            self._clear_input_glows(except_frame=clicked[1])
            self._set_input_glow(clicked[1], True)
            return

        # A combobox popup is a separate Tk window; keep its field highlighted
        # while the user selects an item from that popup.
        try:
            clicked_path = str(event.widget)
            if ".popdown" in clicked_path:
                focused = self._input_glow_match(self.root.focus_get())
                if focused:
                    self._clear_input_glows(except_frame=focused[1])
                    self._set_input_glow(focused[1], True)
                    return
        except (tk.TclError, AttributeError):
            pass

        # Clicking a button, label, panel, or empty area removes any stale glow,
        # even if Tk leaves keyboard focus on the previous Entry/Combobox.
        self._clear_input_glows()

    def create_input_group(self, parent, label_text, compact=False):
        inp_border = self.get_input_border_color()
        px = 3 if compact else 6
        group = tk.Frame(parent, bg=self.COLOR_INPUT_BG, highlightbackground=inp_border, highlightthickness=1, padx=px, pady=3)
        label_color = self.get_category_color("service_form", self.COLOR_TEXT_MUTED)
        lbl = tk.Label(group, text=label_text, font=self.get_category_font("service_form", 10), fg=label_color, bg=self.COLOR_INPUT_BG, anchor="e")
        lbl.pack(side="right", padx=(1, 2) if compact else (2, 4))
        return group

    def create_kpi_card(self, parent, title, text_color):
        default_card_bg = self.COLOR_BG_CARD

        if self.btn_theme in self.light_themes_list:
            border_color = self.COLOR_BORDER
            light_kpi_colors = {
                "#FB923C": "#EA580C",
                "#22D3EE": "#0284C7",
                "#34D399": "#059669",
                "#FBBF24": "#D97706",
                "#A78BFA": "#7C3AED",
                "#F87171": "#DC2626",
            }
            disp_color = light_kpi_colors.get(text_color, text_color)
        elif self.btn_theme == "Dark Mode":
            border_color = self.COLOR_BORDER
            disp_color = text_color
        else:
            border_color = self.COLOR_BG_ROW_ALT
            disp_color = text_color

        # Keep the original theme card background and border; only the text color is customizable.
        card_bg = default_card_bg
        card = tk.Frame(parent, bg=card_bg, highlightbackground=border_color, highlightthickness=1, padx=10, pady=5)
        card.pack(side="right", fill="both", expand=True, padx=4)

        top_line = tk.Frame(card, bg=disp_color, height=2)
        top_line.pack(fill="x", pady=(2, 5))

        accounting_color = self.get_accounting_text_color(title, self.get_category_color("accounting", disp_color))
        tk.Label(card, text=title, font=self.get_category_font("accounting", 10), fg=accounting_color, bg=card_bg).pack()
        lbl_val = tk.Label(card, text="0.00", font=self.get_category_font("accounting", 10, 3), fg=accounting_color, bg=card_bg)
        lbl_val.pack(pady=(2, 4))
        return card, lbl_val

    def load_data(self):
        for item in self.tree.get_children():
            self.tree.delete(item)

        self.cursor.execute(
            "SELECT id, date, client_name, device_name, service_name, server_cost, customer_price, payment_status, notes, hardware_cost, repair_status, paid_amount, device_imei FROM services WHERE is_archived = 0 ORDER BY id ASC"
        )
        rows = self.cursor.fetchall()

        total_income, total_server, total_hardware, collected_profit, unpaid_total = 0.0, 0.0, 0.0, 0.0, 0.0
        self.rows_mapping.clear()

        period_val = self.period_filter_cb.get() if hasattr(self, "period_filter_cb") else "الكل"
        search_q = self.main_search_entry.get().strip().lower() if hasattr(self, "main_search_entry") else ""
        pay_flt = self.filter_pay_cb.get() if hasattr(self, "filter_pay_cb") else "الكل"
        rep_flt = self.filter_rep_cb.get() if hasattr(self, "filter_rep_cb") else "الكل"

        today_dt = datetime.now().date()
        today_str = today_dt.strftime("%Y-%m-%d")
        month_prefix = today_dt.strftime("%Y-%m")

        stale_count = 0
        for r_check in rows:
            r_dt_str = str(r_check[1] or "")
            r_pay_st = str(r_check[7] or "مدفوع")
            r_rep_st = str(r_check[10] or self.repair_states_list[0])
            try:
                rec_d = datetime.strptime(r_dt_str[:10], "%Y-%m-%d").date()
                days_diff = (today_dt - rec_d).days
            except Exception:
                days_diff = 0
            if days_diff >= self.overdue_days and ("تم التسليم" not in r_rep_st and "تعذر" not in r_rep_st and "مرفوض" not in r_rep_st or r_pay_st != "مدفوع"):
                stale_count += 1

        # تحديث عداد الجرس من إجمالي العمليات المتأخرة، بغض النظر عن الفلاتر الحالية.
        self.stale_count = stale_count
        if hasattr(self, "stale_bell_btn") and self.stale_bell_btn:
            self.stale_bell_btn.btn.config(text=f"🔔 المتأخرات ({stale_count})")

        visible_idx = 0
        for row in rows:
            rec_id, dt, client, dev, serv, srv_cost, price, status, notes, hw_cost, rep_st, paid_amt, dev_imei = row
            dt = str(dt or "")
            client = str(client or "")
            dev = str(dev or "")
            serv = str(serv or "")
            srv_cost = float(srv_cost or 0.0)
            price = float(price or 0.0)
            status = str(status or "مدفوع")
            notes = str(notes or "")
            hw_cost = float(hw_cost or 0.0)
            rep_st = str(rep_st) if rep_st else self.repair_states_list[0]
            paid_amt = float(paid_amt or 0.0)
            dev_imei = str(dev_imei or "")

            if status == "مدفوع":
                paid_amt = price
            elif status == "غير مدفوع":
                paid_amt = 0.0

            if period_val == "اليوم فقط" and dt != today_str:
                continue
            elif period_val == "هذا الشهر" and not dt.startswith(month_prefix):
                continue
            elif period_val == self.get_stale_filter_label():
                try:
                    rec_d = datetime.strptime(dt[:10], "%Y-%m-%d").date()
                    days_diff = (today_dt - rec_d).days
                except Exception:
                    days_diff = 0
                is_stale = days_diff >= self.overdue_days and ("تم التسليم" not in rep_st and "تعذر" not in rep_st and "مرفوض" not in rep_st or status != "مدفوع")
                if not is_stale:
                    continue

            if pay_flt != "الكل" and status != pay_flt:
                continue
            if rep_flt != "الكل" and rep_st != rep_flt:
                continue
            if search_q:
                combined_text = f"{client} {dev} {serv} {notes} {dev_imei}".lower()
                if search_q not in combined_text:
                    continue

            total_cost = srv_cost + hw_cost
            profit = price - total_cost
            total_server += srv_cost
            total_hardware += hw_cost
            total_income += price

            if status == "مدفوع":
                collected_profit += profit
            elif status == "مدفوع جزئياً":
                collected_profit += (paid_amt - total_cost)
                unpaid_total += max(0.0, price - paid_amt)
            else:
                unpaid_total += price

            display_number = visible_idx + 1
            base_tag = "evenrow" if visible_idx % 2 == 0 else "oddrow"

            if "تعذر" in rep_st or "مرفوض" in rep_st:
                color_tag = "failed_row"
            elif "قيد" in rep_st or "انتظار" in rep_st:
                color_tag = "working_row"
            elif status == "مدفوع":
                color_tag = "paid_row"
            elif status == "مدفوع جزئياً":
                color_tag = "partial_row"
            else:
                color_tag = "unpaid_row"

            notes_val = notes if notes and notes != "None" else "-"
            status_disp = f"جزئي ({paid_amt:.0f})" if status == "مدفوع جزئياً" else status

            if self.shop_specialty == "ميكس (سوفتوير وهاردوير)":
                row_vals = (notes_val, dt, rep_st, status_disp, f"{profit:.2f}", f"{price:.2f}", f"{hw_cost:.2f}", f"{srv_cost:.2f}", serv, dev, client, display_number)
            else:
                disp_cost = srv_cost if self.shop_specialty == "سوفتوير فقط" else hw_cost
                row_vals = (notes_val, dt, rep_st, status_disp, f"{profit:.2f}", f"{price:.2f}", f"{disp_cost:.2f}", serv, dev, client, display_number)

            item_id = self.tree.insert("", "end", values=row_vals, tags=(base_tag, color_tag))
            self.rows_mapping[item_id] = rec_id
            visible_idx += 1

        self.cursor.execute("SELECT SUM(amount) FROM debts WHERE is_hidden = 0")
        total_debts_res = self.cursor.fetchone()[0]
        total_debts = float(total_debts_res) if total_debts_res else 0.0
        self.update_debt_button_style(self.debt_btn_frame, total_debts > 0, role="my")

        self.cursor.execute("SELECT SUM(amount) FROM partner_debts WHERE is_hidden = 0")
        total_partner_debts_res = self.cursor.fetchone()[0]
        total_partner_debts = float(total_partner_debts_res) if total_partner_debts_res else 0.0
        self.update_debt_button_style(self.partner_debt_btn_frame, total_partner_debts > 0, role="partner")

        half_profit = collected_profit / 2

        self.card_total_income.config(text=f"{total_income:.2f} {self.currency_abbr}")
        self.card_net_profit.config(text=f"{collected_profit:.2f} {self.currency_abbr}")
        self.card_half_profit.config(text=f"{half_profit:.2f} {self.currency_abbr}")
        self.card_server_cost.config(text=f"{total_server:.2f} {self.currency_abbr}")
        self.card_hardware_cost.config(text=f"{total_hardware:.2f} {self.currency_abbr}")
        self.card_unpaid.config(text=f"{unpaid_total:.2f} {self.currency_abbr}")
        
        if hasattr(self, 'current_sort_col') and getattr(self, 'current_sort_state', 0) > 0:
            self.apply_sort(self.tree, self.current_sort_col, self.current_sort_state, False)

    def validate_inputs(self):
        client, dev, serv = self.client_entry.get().strip(), self.device_entry.get().strip(), self.service_cb.get().strip()
        price_str = self.price_entry.get().strip()
        date_val = getattr(self, "active_record_date", datetime.now().strftime("%Y-%m-%d"))
        
        if not date_val:
            date_val = datetime.now().strftime("%Y-%m-%d")
        if not client or not dev or not serv or not price_str:
            messagebox.showwarning("تنبيه", "يرجى ملء الخانات الأساسية (اسم الزبون، الهاتف، الخدمة، الثمن)!")
            return None
        
        srv_cost, hw_cost = 0.0, 0.0
        try:
            if self.shop_specialty == "سوفتوير فقط":
                server_str = self.server_entry.get().strip()
                srv_cost = float(server_str) if server_str else 0.0
            elif self.shop_specialty == "هاردوير فقط":
                hw_str = self.server_entry.get().strip()
                hw_cost = float(hw_str) if hw_str else 0.0
            elif self.shop_specialty == "ميكس (سوفتوير وهاردوير)":
                server_str = self.server_entry.get().strip()
                hw_str = self.hardware_entry.get().strip()
                srv_cost = float(server_str) if server_str else 0.0
                hw_cost = float(hw_str) if hw_str else 0.0
            
            price = float(price_str)
            pay_st = self.status_cb.get().strip() or "مدفوع"
            if pay_st == "مدفوع":
                paid_amt = price
            elif pay_st == "غير مدفوع":
                paid_amt = 0.0
            else:
                av_str = self.paid_amount_entry.get().strip()
                paid_amt = float(av_str) if av_str else 0.0
                if not math.isfinite(paid_amt) or paid_amt < 0:
                    raise ValueError("invalid deposit")
                if paid_amt >= price:
                    pay_st = "مدفوع"
                    paid_amt = price
                elif paid_amt <= 0:
                    pay_st = "غير مدفوع"
                    paid_amt = 0.0
            values = (price, srv_cost, hw_cost, paid_amt)
            if not all(math.isfinite(value) for value in values):
                raise ValueError("non-finite monetary amount")
            if price < 0 or srv_cost < 0 or hw_cost < 0 or paid_amt < 0:
                raise ValueError("negative monetary amount")
        except (ValueError, OverflowError):
            messagebox.showerror("خطأ", "يرجى إدخال مبالغ صحيحة وغير سالبة (بدون NaN أو Infinity)!")
            return None

        return {
            "date": date_val, "client": client, "dev": dev, "serv": serv, 
            "cost": srv_cost, "hw_cost": hw_cost, "price": price, 
            "status": pay_st, "paid_amount": paid_amt,
            "repair_status": self.repair_status_cb.get().strip() or self.repair_states_list[0],
            "notes": self.notes_entry.get().strip(),
            "device_pin": self.device_pin_entry.get().strip(),
            "intake_notes": self.intake_notes_entry.get().strip(),
            "device_imei": self.device_imei_entry.get().strip()
        }

    def add_record(self):
        self.active_record_date = datetime.now().strftime("%Y-%m-%d")
        data = self.validate_inputs()
        if not data:
            return
        self.cursor.execute(
            """INSERT INTO services 
            (date, client_name, device_name, service_name, server_cost, hardware_cost, customer_price, payment_status, repair_status, notes, paid_amount, device_pin, intake_notes, device_imei, is_archived) 
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)""", 
            (data["date"], data["client"], data["dev"], data["serv"], data["cost"], data["hw_cost"], data["price"], data["status"], data["repair_status"], data["notes"], data["paid_amount"], data["device_pin"], data["intake_notes"], data["device_imei"])
        )
        self.conn.commit()
        self.load_services()
        self.load_data()
        self.clear_form()

    def on_select(self, event):
        selected = self.tree.selection()
        if not selected:
            return
        item_id = selected[0]
        if item_id not in self.rows_mapping:
            return
        self.selected_id = self.rows_mapping[item_id]

        self.cursor.execute(
            "SELECT server_cost, hardware_cost, date, client_name, device_name, service_name, customer_price, payment_status, notes, repair_status, paid_amount, device_pin, intake_notes, device_imei FROM services WHERE id=?",
            (self.selected_id,)
        )
        res = self.cursor.fetchone()

        if res:
            srv_c, hw_c, rec_dt, cl_name, d_name, s_name, c_price, p_status, p_notes, rep_st, paid_amt, dev_pin, intake_nt, dev_imei = res
            srv_c = float(srv_c or 0.0)
            hw_c = float(hw_c or 0.0)
            c_price = float(c_price or 0.0)
            paid_amt = float(paid_amt or 0.0)
            if p_status == "مدفوع":
                paid_amt = c_price
            elif p_status == "غير مدفوع":
                paid_amt = 0.0
            rem_val = max(0.0, c_price - paid_amt)

            self.active_record_date = rec_dt
            
            self.client_entry.delete(0, tk.END)
            self.client_entry.insert(0, cl_name)
            self.device_entry.delete(0, tk.END)
            self.device_entry.insert(0, d_name)
            self.service_cb.set(s_name)
            self.price_entry.delete(0, tk.END)
            self.price_entry.insert(0, f"{c_price:.2f}")
            self.status_cb.set(p_status)
            self.paid_amount_entry.delete(0, tk.END)
            self.paid_amount_entry.insert(0, f"{paid_amt:.2f}")
            self.rem_display_lbl.config(text=f"{rem_val:.2f} {self.currency_abbr}")
            self.repair_status_cb.set(rep_st if rep_st else self.repair_states_list[0])
            self.notes_entry.delete(0, tk.END)
            self.notes_entry.insert(0, p_notes if p_notes and str(p_notes) != "None" else "")
            self.device_pin_entry.delete(0, tk.END)
            self.device_pin_entry.insert(0, dev_pin if dev_pin else "")
            self.device_imei_entry.delete(0, tk.END)
            self.device_imei_entry.insert(0, dev_imei if dev_imei else "")
            self.intake_notes_entry.delete(0, tk.END)
            self.intake_notes_entry.insert(0, intake_nt if intake_nt else "")

            self.server_entry.delete(0, tk.END)
            if hasattr(self, 'hardware_entry'):
                self.hardware_entry.delete(0, tk.END)
            
            if self.shop_specialty == "سوفتوير فقط":
                self.server_entry.insert(0, f"{srv_c:.2f}")
            elif self.shop_specialty == "هاردوير فقط":
                self.server_entry.insert(0, f"{hw_c:.2f}")
            elif self.shop_specialty == "ميكس (سوفتوير وهاردوير)":
                self.server_entry.insert(0, f"{srv_c:.2f}")
                self.hardware_entry.insert(0, f"{hw_c:.2f}")

    def update_record(self):
        if not hasattr(self, "selected_id"):
            messagebox.showwarning("تنبيه", "حدد عملية من الجدول لتعديلها!")
            return
        data = self.validate_inputs()
        if not data:
            return
        self.cursor.execute(
            """UPDATE services SET 
            date=?, client_name=?, device_name=?, service_name=?, server_cost=?, hardware_cost=?, customer_price=?, payment_status=?, repair_status=?, notes=?, paid_amount=?, device_pin=?, intake_notes=?, device_imei=? 
            WHERE id=?""", 
            (data["date"], data["client"], data["dev"], data["serv"], data["cost"], data["hw_cost"], data["price"], data["status"], data["repair_status"], data["notes"], data["paid_amount"], data["device_pin"], data["intake_notes"], data["device_imei"], self.selected_id)
        )
        self.conn.commit()
        self.load_services()
        self.load_data()
        self.clear_form()

    def delete_record(self):
        selected_items = self.tree.selection()
        if not selected_items:
            messagebox.showwarning("تنبيه", "حدد عملية أو أكثر من الجدول لحذفها!")
            return

        rec_ids = [self.rows_mapping[item] for item in selected_items if item in self.rows_mapping]
        if not rec_ids:
            return

        confirm_msg = "هل أنت متأكد من حذف هذه العملية؟" if len(rec_ids) == 1 else f"هل أنت متأكد من حذف ({len(rec_ids)}) عمليات محددة دفعة واحدة؟"
        if messagebox.askyesno("تأكيد الحذف", confirm_msg):
            placeholders = ",".join(["?"] * len(rec_ids))
            self.cursor.execute(f"DELETE FROM services WHERE id IN ({placeholders})", rec_ids)
            self.conn.commit()
            self.load_data()
            self.clear_form()

    def archive_record(self):
        selected_items = self.tree.selection()
        if not selected_items:
            messagebox.showwarning("تنبيه", "حدد عملية واحدة أو أكثر من الجدول لأرشفتها!")
            return

        rec_ids = [self.rows_mapping[item] for item in selected_items if item in self.rows_mapping]
        if not rec_ids:
            return

        placeholders = ",".join(["?"] * len(rec_ids))
        # التحقق المزدوج: لا تتم الأرشفة إلا للأجهزة المدفوعة بالكامل والجاهزة للتسليم أو المستلمة
        self.cursor.execute(
            f"SELECT COUNT(*) FROM services WHERE id IN ({placeholders}) AND (payment_status != 'مدفوع' OR repair_status NOT IN ('جاهز للتسليم ✅', 'تم التسليم للزبون 🤝'))",
            rec_ids
        )
        not_ready_or_unpaid = self.cursor.fetchone()[0]

        if not_ready_or_unpaid > 0:
            messagebox.showwarning(
                "تنبيه هام",
                "عذراً، لا يمكن أرشفة إلا الأجهزة التي تكون حالتها (جاهز للتسليم ✅ أو تم التسليم للزبون 🤝) وحالة دفعها (مدفوع) بالكامل!\nيرجى التأكد من اكتمال الجهاز واستلام كامل المبلغ قبل الأرشفة."
            )
            return

        confirm_msg = "هل تريد نقل هذه العملية إلى الأرشيف؟" if len(rec_ids) == 1 else f"هل تريد نقل ({len(rec_ids)}) عمليات محددة إلى الأرشيف دفعة واحدة؟"
        if messagebox.askyesno("تأكيد الأرشيف", confirm_msg):
            self.cursor.execute(f"UPDATE services SET is_archived = 1 WHERE id IN ({placeholders})", rec_ids)
            self.conn.commit()
            self.load_data()
            self.clear_form()
            messagebox.showinfo("نجاح", "تمت الأرشفة بنجاح!")

    def clear_form(self):
        if hasattr(self, "tree"):
            self.tree.selection_remove(self.tree.selection())
        self.client_entry.delete(0, tk.END)
        self.device_entry.delete(0, tk.END)
        self.load_services()
        self.server_entry.delete(0, tk.END)
        if hasattr(self, 'hardware_entry'):
            self.hardware_entry.delete(0, tk.END)
        self.price_entry.delete(0, tk.END)
        self.paid_amount_entry.delete(0, tk.END)
        self.notes_entry.delete(0, tk.END)
        self.device_pin_entry.delete(0, tk.END)
        self.device_imei_entry.delete(0, tk.END)
        self.intake_notes_entry.delete(0, tk.END)
        self.status_cb.set("مدفوع")
        self.rem_display_lbl.config(text=f"0.00 {self.currency_abbr}")
        self.client_alert_lbl.config(text="")
        self.repair_status_cb.set(self.repair_states_list[0])
        self.active_record_date = datetime.now().strftime("%Y-%m-%d")
        if hasattr(self, "selected_id"):
            del self.selected_id

    def sanitize_csv_value(self, val):
        if val is None:
            return ""
        if isinstance(val, (int, float)):
            return val
        s = str(val)
        if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
            return f"'{s}"
        return s

    def export_csv(self):
        if not self.verify_pin_dialog("أدخل الرمز السري لتصدير البيانات إلى Excel:"):
            return
        file_path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV Files", "*.csv")])
        if not file_path:
            return
        self.cursor.execute(
            "SELECT id, date, client_name, device_name, service_name, server_cost, customer_price, payment_status, notes, hardware_cost, repair_status, paid_amount, device_pin, intake_notes, device_imei FROM services WHERE is_archived = 0 ORDER BY id ASC"
        )
        with open(file_path, mode="w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow(["الرقم", "التاريخ", "العميل", "نوع الهاتف", "IMEI / Serial", "كود القفل", "حالة الاستلام", "الخدمة", "تكلفة السيرفر", "تكلفة القطعة", "ثمن الزبون", "المبلغ المدفوع", "حالة الدفع", "حالة الجهاز", "رقم الهاتف"])
            for idx, row in enumerate(self.cursor.fetchall()):
                rec_id, dt, client, dev, serv, srv_cost, cust_price, status, notes, hw_cost, rep_st, paid_amt, dev_pin, intake_nt, dev_imei = row
                rep_st = rep_st if rep_st else self.repair_states_list[0]
                safe_row = [
                    idx + 1,
                    self.sanitize_csv_value(dt),
                    self.sanitize_csv_value(client),
                    self.sanitize_csv_value(dev),
                    self.sanitize_csv_value(dev_imei),
                    self.sanitize_csv_value(dev_pin),
                    self.sanitize_csv_value(intake_nt),
                    self.sanitize_csv_value(serv),
                    srv_cost,
                    hw_cost,
                    cust_price,
                    paid_amt,
                    self.sanitize_csv_value(status),
                    self.sanitize_csv_value(rep_st),
                    self.sanitize_csv_value(notes)
                ]
                writer.writerow(safe_row)
        messagebox.showinfo("نجاح", "تم تصدير البيانات بنجاح!")

    # ==========================================================
    # 📁 نافذة أرشيف الديون الموحدة
    # ==========================================================
    def open_custom_debts_archive(self, parent_win, table_name, archive_title, reload_active_callback):
        if table_name not in ("debts", "partner_debts"):
            raise ValueError("Invalid table name")
        arch_d_win = tk.Toplevel(parent_win)
        arch_d_win.title(archive_title)
        arch_d_win.geometry("760x560")
        arch_d_win.minsize(680, 480)
        arch_d_win.configure(bg=self.COLOR_BG_MAIN)
        arch_d_win.grab_set()
        self.center_window(arch_d_win, 760, 560)
        self.bind_window_popup_dismiss(arch_d_win)

        header = tk.Frame(arch_d_win, bg=self.COLOR_BG_MAIN)
        header.pack(fill="x", padx=self.PADDING_X, pady=(15, 5))
        tk.Label(header, text=f"📁 {archive_title}", font=self.get_font(16), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_MAIN).pack(side="right")

        kpi_container = tk.Frame(arch_d_win, bg=self.COLOR_BG_MAIN)
        kpi_container.pack(fill="x", padx=self.PADDING_X, pady=5)
        _, arch_debt_total_lbl = self.create_kpi_card(kpi_container, "إجمالي الديون المؤرشفة", "#A78BFA")

        search_frame = tk.Frame(arch_d_win, bg=self.COLOR_BG_CARD, highlightbackground=self.COLOR_BORDER, highlightthickness=1, padx=10, pady=8)
        search_frame.pack(fill="x", padx=self.PADDING_X, pady=5)
        tk.Label(search_frame, text="بحث بالسبب:", font=self.get_font(10), fg=self.COLOR_TEXT_MUTED, bg=self.COLOR_BG_CARD).pack(side="right", padx=5)
        search_entry = tk.Entry(search_frame, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", width=28, justify="right")
        search_entry.pack(side="right", padx=5, ipady=2)
        self.enable_copy_paste(search_entry)

        btn_box = tk.Frame(arch_d_win, bg=self.COLOR_BG_MAIN)
        btn_box.pack(side="bottom", fill="x", padx=self.PADDING_X, pady=(5, 15))

        tbl_wrap_border = self.get_input_border_color()
        table_wrapper = tk.Frame(arch_d_win, bg=self.COLOR_BG_CARD, highlightbackground=tbl_wrap_border, highlightthickness=1)
        table_wrapper.pack(side="top", fill="both", expand=True, padx=self.PADDING_X, pady=(5, 10))

        columns = ("date", "amount", "reason", "id")
        arch_debt_tree = ttk.Treeview(table_wrapper, columns=columns, show="headings", height=9, selectmode="extended", style="Inventory.Treeview")

        arch_debt_mapping = {}
        sort_tracker = {"col": None, "state": 0}

        def sort_arch_debts(col):
            if sort_tracker["col"] != col:
                sort_tracker["col"] = col
                sort_tracker["state"] = 1
            else:
                sort_tracker["state"] = (sort_tracker["state"] + 1) % 3
            self.apply_debt_sort(arch_debt_tree, col, sort_tracker["state"], arch_debt_mapping)

        arch_debt_tree.heading("date", text="التاريخ ↕", command=lambda c="date": sort_arch_debts(c))
        arch_debt_tree.column("date", width=140, anchor="center")
        arch_debt_tree.heading("amount", text="المبلغ ↕", command=lambda c="amount": sort_arch_debts(c))
        arch_debt_tree.column("amount", width=140, anchor="center")
        arch_debt_tree.heading("reason", text="السبب ↕", command=lambda c="reason": sort_arch_debts(c))
        arch_debt_tree.column("reason", width=360, anchor="center")
        arch_debt_tree.heading("id", text="الرقم")
        arch_debt_tree.column("id", width=60, anchor="center")

        even_bg = "#050B17" if self.btn_theme == "Cyber Neon" else self.COLOR_BG_CARD
        odd_bg = "#091224" if self.btn_theme == "Cyber Neon" else self.COLOR_BG_ROW_ALT

        arch_debt_tree.tag_configure("evenrow", background=even_bg, foreground="#16A34A" if self.btn_theme in self.light_themes_list else "#34D399")
        arch_debt_tree.tag_configure("oddrow", background=odd_bg, foreground="#16A34A" if self.btn_theme in self.light_themes_list else "#34D399")

        scr = ttk.Scrollbar(table_wrapper, orient="vertical", command=arch_debt_tree.yview, style="Vertical.TScrollbar")
        arch_debt_tree.configure(yscrollcommand=scr.set)
        arch_debt_tree.pack(side="left", fill="both", expand=True)
        scr.pack(side="right", fill="y")
        self.enable_tree_copy_menu(arch_debt_tree, is_debt=True)

        def load_archived_debts(search_query=""):
            for item in arch_debt_tree.get_children():
                arch_debt_tree.delete(item)
            arch_debt_mapping.clear()
            if search_query:
                self.cursor.execute(f"SELECT id, date, amount, reason, is_hidden FROM {table_name} WHERE is_hidden = 1 AND reason LIKE ? ORDER BY id DESC", (f"%{search_query}%",))
            else:
                self.cursor.execute(f"SELECT id, date, amount, reason, is_hidden FROM {table_name} WHERE is_hidden = 1 ORDER BY id DESC")
            rows = self.cursor.fetchall()
            total_arch = 0.0
            for idx, row in enumerate(rows):
                db_id, dt, amt, reason, _ = row
                amt = float(amt or 0.0)
                total_arch += amt
                base_tag = "evenrow" if idx % 2 == 0 else "oddrow"
                item_id = arch_debt_tree.insert("", "end", values=(dt, f"{amt:.2f}", reason, idx + 1), tags=(base_tag,))
                arch_debt_mapping[item_id] = db_id

            arch_debt_total_lbl.config(text=f"{total_arch:.2f} {self.currency_abbr}")

        def filter_arch_debts(event=None):
            load_archived_debts(search_entry.get().strip())
        search_entry.bind("<Return>", filter_arch_debts)
        btn_search_arch = self.create_modern_btn(search_frame, "🔍 بحث", "#2563EB", "#1D4ED8", "#0A1E3F", "#172554", "#2563EB", "#93C5FD", "#00F2FE", padx=10, pady=2, command=filter_arch_debts)
        btn_search_arch.pack(side="right", padx=10)

        def restore_archived_debts():
            selected = arch_debt_tree.selection()
            if not selected:
                return
            d_ids = [arch_debt_mapping.get(item) for item in selected if item in arch_debt_mapping]
            if d_ids and messagebox.askyesno("تأكيد الاسترجاع", "هل تريد إرجاع الديون المحددة إلى القائمة النشطة؟", parent=arch_d_win):
                placeholders = ",".join(["?"] * len(d_ids))
                self.cursor.execute(f"UPDATE {table_name} SET is_hidden = 0 WHERE id IN ({placeholders})", d_ids)
                self.conn.commit()
                load_archived_debts(search_entry.get().strip())
                reload_active_callback()
                self.load_data()

        def delete_archived_debts_permanently():
            selected = arch_debt_tree.selection()
            if not selected:
                return
            d_ids = [arch_debt_mapping.get(item) for item in selected if item in arch_debt_mapping]
            if d_ids and messagebox.askyesno("تحذير", "هل أنت متأكد من الحذف النهائي من الأرشيف؟", parent=arch_d_win):
                placeholders = ",".join(["?"] * len(d_ids))
                self.cursor.execute(f"DELETE FROM {table_name} WHERE id IN ({placeholders})", d_ids)
                self.conn.commit()
                load_archived_debts(search_entry.get().strip())

        btn_del_arch = self.create_modern_btn(btn_box, "🗑 حذف نهائي", "#E11D48", "#BE123C", "#2D0A14", "#4C0519", "#E11D48", "#FDA4AF", "#FF4D6D", width=15, pady=4, command=delete_archived_debts_permanently)
        btn_del_arch.pack(side="left", padx=5)

        btn_restore_arch = self.create_modern_btn(btn_box, "📥 استرجاع للنشطة", "#059669", "#10B981", "#03231B", "#064E3B", "#059669", "#6EE7B7", "#00F2FE", width=15, pady=4, command=restore_archived_debts)
        btn_restore_arch.pack(side="left", padx=5)

        load_archived_debts()

    # ==========================================================
    # 🔴 نافذة سجل ديوني ومصاريفي الخاصة
    # ==========================================================
    def open_debts_window(self):
        if not self.verify_pin_dialog("أدخل الرمز السري لفتح سجل ديونك ومصاريفك:"):
            return

        debt_win = tk.Toplevel(self.root)
        debt_win.title("سجل ديوني ومصاريفي الخاصة")
        debt_win.geometry("760x540")
        debt_win.configure(bg=self.COLOR_BG_MAIN)
        debt_win.grab_set()
        self.center_window(debt_win, 760, 540)
        self.bind_window_popup_dismiss(debt_win)

        header = tk.Frame(debt_win, bg=self.COLOR_BG_MAIN)
        header.pack(fill="x", padx=self.PADDING_X, pady=(15, 5))

        btn_open_debt_archive = self.create_modern_btn(
            header, "📁 أرشيف الديون", "#0284C7", "#0369A1", "#082F49", "#0C4A6E", "#0284C7", "#7DD3FC", "#00F2FE",
            padx=12, pady=3, command=lambda: self.open_custom_debts_archive(debt_win, "debts", "أرشيف ديوني ومصاريفي السابقة", load_debts)
        )
        btn_open_debt_archive.pack(side="left")

        tk.Label(header, text="⚡ سجل ديوني الخاصة", font=self.get_font(16), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_MAIN).pack(side="right")

        kpi_container = tk.Frame(debt_win, bg=self.COLOR_BG_MAIN)
        kpi_container.pack(fill="x", padx=self.PADDING_X, pady=5)
        
        _, self.debt_total_lbl = self.create_kpi_card(kpi_container, "مجموع مصاريفي وديوني النشطة", "#F87171")
        _, self.debt_remaining_lbl = self.create_kpi_card(kpi_container, "الباقي من الربح (بعد المصاريف)", "#34D399")

        box_border = self.get_input_border_color()
        form_frame = tk.Frame(debt_win, bg=self.COLOR_BG_CARD, highlightbackground=box_border, highlightthickness=1, padx=12, pady=10)
        form_frame.pack(fill="x", padx=self.PADDING_X, pady=5)
        form_frame.columnconfigure(0, weight=1)
        form_frame.columnconfigure(1, weight=3)
        IPADY_VAL, PADY_VAL = 2, 4

        col0 = tk.Frame(form_frame, bg=self.COLOR_BG_CARD)
        col0.grid(row=0, column=0, padx=5, pady=0, sticky="nwe")
        f_amount = self.create_input_group(col0, "المبلغ")
        f_amount.pack(fill="x", pady=PADY_VAL)
        amount_entry = tk.Entry(f_amount, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="right")
        amount_entry.pack(side="left", fill="x", expand=True, padx=4, ipady=IPADY_VAL)
        self.bind_input_glow(amount_entry, f_amount)
        self.enable_copy_paste(amount_entry)

        col1 = tk.Frame(form_frame, bg=self.COLOR_BG_CARD)
        col1.grid(row=0, column=1, padx=5, pady=0, sticky="nwe")
        f_reason = self.create_input_group(col1, "السبب")
        f_reason.pack(fill="x", pady=PADY_VAL)
        reason_entry = tk.Entry(f_reason, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="right")
        reason_entry.pack(side="left", fill="x", expand=True, padx=4, ipady=IPADY_VAL)
        self.bind_input_glow(reason_entry, f_reason)
        self.enable_copy_paste(reason_entry)

        actions_frame = tk.Frame(form_frame, bg=self.COLOR_BG_CARD)
        actions_frame.grid(row=1, column=0, columnspan=2, pady=(10, 0))

        delete_return_btn = self.create_modern_btn(actions_frame, "🗑️ حذف / إرجاع الدين", "#E11D48", "#BE123C", "#2D0A14", "#4C0519", "#E11D48", "#FDA4AF", "#FF4D6D", width=18, pady=3, command=None)
        archive_debt_btn = self.create_modern_btn(actions_frame, "📁 أرشفة الدين", "#0284C7", "#0369A1", "#082F49", "#0C4A6E", "#0284C7", "#7DD3FC", "#00F2FE", width=15, pady=3, command=None)
        add_btn = self.create_modern_btn(actions_frame, "⚡ إضافة للسجل", "#2563EB", "#1D4ED8", "#0A1E3F", "#172554", "#2563EB", "#93C5FD", "#00F2FE", width=15, pady=3, command=None)
        
        delete_return_btn.pack(side="left", padx=5)
        archive_debt_btn.pack(side="left", padx=5)
        add_btn.pack(side="left", padx=5)

        table_wrapper = tk.Frame(debt_win, bg=self.COLOR_BG_CARD, highlightbackground=box_border, highlightthickness=1)
        table_wrapper.pack(fill="both", expand=True, padx=self.PADDING_X, pady=(5, 15))

        columns = ("date", "amount", "reason", "id")
        debt_tree = ttk.Treeview(table_wrapper, columns=columns, show="headings", height=8, selectmode="extended", style="Inventory.Treeview")

        self.debts_mapping = {}
        debt_tree.heading("date", text="التاريخ")
        debt_tree.column("date", width=150, anchor="center")
        debt_tree.heading("amount", text="المبلغ")
        debt_tree.column("amount", width=150, anchor="center")
        debt_tree.heading("reason", text="السبب")
        debt_tree.column("reason", width=350, anchor="center")
        debt_tree.heading("id", text="الرقم")
        debt_tree.column("id", width=50, anchor="center")
        
        even_bg = "#050B17" if self.btn_theme == "Cyber Neon" else self.COLOR_BG_CARD
        odd_bg = "#091224" if self.btn_theme == "Cyber Neon" else self.COLOR_BG_ROW_ALT
        f_color = "#00F2FE" if self.btn_theme == "Cyber Neon" else ("#0284C7" if self.btn_theme in self.light_themes_list else self.COLOR_NEON_CYAN)

        debt_tree.tag_configure("evenrow", background=even_bg, foreground=f_color)
        debt_tree.tag_configure("oddrow", background=odd_bg, foreground=f_color)

        scr = ttk.Scrollbar(table_wrapper, orient="vertical", command=debt_tree.yview, style="Vertical.TScrollbar")
        debt_tree.configure(yscrollcommand=scr.set)
        debt_tree.pack(side="left", fill="both", expand=True)
        scr.pack(side="right", fill="y")
        self.enable_tree_copy_menu(debt_tree, is_debt=True)

        def load_debts():
            for item in debt_tree.get_children():
                debt_tree.delete(item)
            self.cursor.execute("SELECT id, date, amount, reason, is_hidden FROM debts WHERE is_hidden = 0 ORDER BY id ASC")
            self.debts_mapping.clear()
            for idx, row in enumerate(self.cursor.fetchall()):
                db_id, dt, amt, reason, _ = row
                amt = float(amt or 0.0)
                base_tag = "evenrow" if idx % 2 == 0 else "oddrow"
                item_id = debt_tree.insert("", "end", values=(dt, f"{amt:.2f}", reason, idx + 1), tags=(base_tag,))
                self.debts_mapping[item_id] = db_id
                
            self.cursor.execute("SELECT SUM(amount) FROM debts WHERE is_hidden = 0")
            total_debts_res = self.cursor.fetchone()[0]
            total_debts_amount = float(total_debts_res) if total_debts_res else 0.0

            self.cursor.execute("SELECT SUM(paid_amount - (server_cost + hardware_cost)) FROM services WHERE payment_status != 'غير مدفوع' AND is_archived=0")
            profit_res = self.cursor.fetchone()[0]
            paid_profit = float(profit_res) if profit_res else 0.0

            remaining = (paid_profit - total_debts_amount) if self.work_mode == "صاحب المحل فقط (فردي)" else ((paid_profit / 2) - total_debts_amount)

            self.debt_total_lbl.config(text=f"{total_debts_amount:.2f} {self.currency_abbr}")
            self.debt_remaining_lbl.config(text=f"{remaining:.2f} {self.currency_abbr}")

        def save_debt():
            amt_str, reason = amount_entry.get().strip(), reason_entry.get().strip()
            if not amt_str or not reason:
                return
            try:
                amt = float(amt_str)
            except ValueError:
                return
            dt = datetime.now().strftime("%Y-%m-%d")
            self.cursor.execute("INSERT INTO debts (date, amount, reason, is_hidden) VALUES (?, ?, ?, 0)", (dt, amt, reason))
            self.conn.commit()
            amount_entry.delete(0, tk.END)
            reason_entry.delete(0, tk.END)
            load_debts()
            self.load_data()

        def archive_selected_debt():
            selected = debt_tree.selection()
            debt_ids = [self.debts_mapping.get(item) for item in selected if item in self.debts_mapping]
            if debt_ids and messagebox.askyesno("تأكيد الأرشفة", "هل تريد نقل المحدد إلى أرشيف الديون؟", parent=debt_win):
                placeholders = ",".join(["?"] * len(debt_ids))
                self.cursor.execute(f"UPDATE debts SET is_hidden = 1 WHERE id IN ({placeholders})", debt_ids)
                self.conn.commit()
                load_debts()
                self.load_data()

        def delete_return_debt():
            selected = debt_tree.selection()
            debt_ids = [self.debts_mapping.get(item) for item in selected if item in self.debts_mapping]
            if debt_ids and messagebox.askyesno("تأكيد العملية", "هل أنت متأكد من حذف السجل المحدد؟", parent=debt_win):
                placeholders = ",".join(["?"] * len(debt_ids))
                self.cursor.execute(f"DELETE FROM debts WHERE id IN ({placeholders})", debt_ids)
                self.conn.commit()
                load_debts()
                self.load_data()

        add_btn.btn.config(command=save_debt)
        archive_debt_btn.btn.config(command=archive_selected_debt)
        delete_return_btn.btn.config(command=delete_return_debt)
        load_debts()

    # ==========================================================
    # 🤝 نافذة سجل ديون ومصاريف الشريك
    # ==========================================================
    def open_partner_debts_window(self):
        if not self.verify_pin_dialog("أدخل الرمز السري لفتح سجل ديون الشريك:"):
            return

        partner_win = tk.Toplevel(self.root)
        partner_win.title("سجل ديون ومصاريف الشريك")
        partner_win.geometry("760x540")
        partner_win.configure(bg=self.COLOR_BG_MAIN)
        partner_win.grab_set()
        self.center_window(partner_win, 760, 540)
        self.bind_window_popup_dismiss(partner_win)

        header = tk.Frame(partner_win, bg=self.COLOR_BG_MAIN)
        header.pack(fill="x", padx=self.PADDING_X, pady=(15, 5))

        btn_open_p_debt_archive = self.create_modern_btn(
            header, "📁 أرشيف الديون", "#0284C7", "#0369A1", "#082F49", "#0C4A6E", "#0284C7", "#7DD3FC", "#00F2FE",
            padx=12, pady=3, command=lambda: self.open_custom_debts_archive(partner_win, "partner_debts", "أرشيف ديون ومصاريف الشريك السابقة", load_partner_debts)
        )
        btn_open_p_debt_archive.pack(side="left")

        tk.Label(header, text="⚡ سجل ديون ومصاريف الشريك", font=self.get_font(16), fg=self.COLOR_NEON_CYAN, bg=self.COLOR_BG_MAIN).pack(side="right")

        kpi_container = tk.Frame(partner_win, bg=self.COLOR_BG_MAIN)
        kpi_container.pack(fill="x", padx=self.PADDING_X, pady=5)
        
        _, self.partner_debt_total_lbl = self.create_kpi_card(kpi_container, "مجموع مصاريف وديون الشريك النشطة", "#F87171")
        _, self.partner_debt_remaining_lbl = self.create_kpi_card(kpi_container, "الباقي من نصف ربح الشريك", "#34D399")

        box_border = self.get_input_border_color()
        form_frame = tk.Frame(partner_win, bg=self.COLOR_BG_CARD, highlightbackground=box_border, highlightthickness=1, padx=12, pady=10)
        form_frame.pack(fill="x", padx=self.PADDING_X, pady=5)
        form_frame.columnconfigure(0, weight=1)
        form_frame.columnconfigure(1, weight=3)
        IPADY_VAL, PADY_VAL = 2, 4

        col0 = tk.Frame(form_frame, bg=self.COLOR_BG_CARD)
        col0.grid(row=0, column=0, padx=5, pady=0, sticky="nwe")
        f_amount = self.create_input_group(col0, "المبلغ")
        f_amount.pack(fill="x", pady=PADY_VAL)
        partner_amount_entry = tk.Entry(f_amount, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="right")
        partner_amount_entry.pack(side="left", fill="x", expand=True, padx=4, ipady=IPADY_VAL)
        self.bind_input_glow(partner_amount_entry, f_amount)
        self.enable_copy_paste(partner_amount_entry)

        col1 = tk.Frame(form_frame, bg=self.COLOR_BG_CARD)
        col1.grid(row=0, column=1, padx=5, pady=0, sticky="nwe")
        f_reason = self.create_input_group(col1, "السبب")
        f_reason.pack(fill="x", pady=PADY_VAL)
        partner_reason_entry = tk.Entry(f_reason, font=self.get_font(10), bg=self.COLOR_INPUT_BG, fg=self.COLOR_TEXT_MAIN, insertbackground=self.COLOR_TEXT_MAIN, relief="flat", justify="right")
        partner_reason_entry.pack(side="left", fill="x", expand=True, padx=4, ipady=IPADY_VAL)
        self.bind_input_glow(partner_reason_entry, f_reason)
        self.enable_copy_paste(partner_reason_entry)

        actions_frame = tk.Frame(form_frame, bg=self.COLOR_BG_CARD)
        actions_frame.grid(row=1, column=0, columnspan=2, pady=(10, 0))

        partner_delete_return_btn = self.create_modern_btn(actions_frame, "🗑️ حذف / إرجاع الدين", "#E11D48", "#BE123C", "#2D0A14", "#4C0519", "#E11D48", "#FDA4AF", "#FF4D6D", width=18, pady=3, command=None)
        partner_archive_debt_btn = self.create_modern_btn(actions_frame, "📁 أرشفة الدين", "#0284C7", "#0369A1", "#082F49", "#0C4A6E", "#0284C7", "#7DD3FC", "#00F2FE", width=15, pady=3, command=None)
        partner_add_btn = self.create_modern_btn(actions_frame, "⚡ إضافة للسجل", "#2563EB", "#1D4ED8", "#0A1E3F", "#172554", "#2563EB", "#93C5FD", "#00F2FE", width=15, pady=3, command=None)
        
        partner_delete_return_btn.pack(side="left", padx=5)
        partner_archive_debt_btn.pack(side="left", padx=5)
        partner_add_btn.pack(side="left", padx=5)

        table_wrapper = tk.Frame(partner_win, bg=self.COLOR_BG_CARD, highlightbackground=box_border, highlightthickness=1)
        table_wrapper.pack(fill="both", expand=True, padx=self.PADDING_X, pady=(5, 15))

        columns = ("date", "amount", "reason", "id")
        partner_debt_tree = ttk.Treeview(table_wrapper, columns=columns, show="headings", height=8, selectmode="extended", style="Inventory.Treeview")

        self.partner_debts_mapping = {}
        partner_debt_tree.heading("date", text="التاريخ")
        partner_debt_tree.column("date", width=150, anchor="center")
        partner_debt_tree.heading("amount", text="المبلغ")
        partner_debt_tree.column("amount", width=150, anchor="center")
        partner_debt_tree.heading("reason", text="السبب")
        partner_debt_tree.column("reason", width=350, anchor="center")
        partner_debt_tree.heading("id", text="الرقم")
        partner_debt_tree.column("id", width=50, anchor="center")
        
        even_bg = "#050B17" if self.btn_theme == "Cyber Neon" else self.COLOR_BG_CARD
        odd_bg = "#091224" if self.btn_theme == "Cyber Neon" else self.COLOR_BG_ROW_ALT
        f_color = "#16A34A" if self.btn_theme in self.light_themes_list else "#34D399"

        partner_debt_tree.tag_configure("evenrow", background=even_bg, foreground=f_color)
        partner_debt_tree.tag_configure("oddrow", background=odd_bg, foreground=f_color)

        scr = ttk.Scrollbar(table_wrapper, orient="vertical", command=partner_debt_tree.yview, style="Vertical.TScrollbar")
        partner_debt_tree.configure(yscrollcommand=scr.set)
        partner_debt_tree.pack(side="left", fill="both", expand=True)
        scr.pack(side="right", fill="y")
        self.enable_tree_copy_menu(partner_debt_tree, is_debt=True)

        def load_partner_debts():
            for item in partner_debt_tree.get_children():
                partner_debt_tree.delete(item)
            self.cursor.execute("SELECT id, date, amount, reason, is_hidden FROM partner_debts WHERE is_hidden = 0 ORDER BY id ASC")
            self.partner_debts_mapping.clear()
            for idx, row in enumerate(self.cursor.fetchall()):
                db_id, dt, amt, reason, _ = row
                amt = float(amt or 0.0)
                base_tag = "evenrow" if idx % 2 == 0 else "oddrow"
                item_id = partner_debt_tree.insert("", "end", values=(dt, f"{amt:.2f}", reason, idx + 1), tags=(base_tag,))
                self.partner_debts_mapping[item_id] = db_id
                
            self.cursor.execute("SELECT SUM(amount) FROM partner_debts WHERE is_hidden = 0")
            total_partner_debts_res = self.cursor.fetchone()[0]
            total_partner_debts_amount = float(total_partner_debts_res) if total_partner_debts_res else 0.0

            self.cursor.execute("SELECT SUM(paid_amount - (server_cost + hardware_cost)) FROM services WHERE payment_status != 'غير مدفوع' AND is_archived=0")
            profit_res = self.cursor.fetchone()[0]
            paid_profit = float(profit_res) if profit_res else 0.0

            remaining_half = (paid_profit / 2) - total_partner_debts_amount

            self.partner_debt_total_lbl.config(text=f"{total_partner_debts_amount:.2f} {self.currency_abbr}")
            self.partner_debt_remaining_lbl.config(text=f"{remaining_half:.2f} {self.currency_abbr}")

        def save_partner_debt():
            amt_str, reason = partner_amount_entry.get().strip(), partner_reason_entry.get().strip()
            if not amt_str or not reason:
                return
            try:
                amt = float(amt_str)
            except ValueError:
                return
            dt = datetime.now().strftime("%Y-%m-%d")
            self.cursor.execute("INSERT INTO partner_debts (date, amount, reason, is_hidden) VALUES (?, ?, ?, 0)", (dt, amt, reason))
            self.conn.commit()
            partner_amount_entry.delete(0, tk.END)
            partner_reason_entry.delete(0, tk.END)
            load_partner_debts()
            self.load_data()

        def archive_selected_partner_debt():
            selected = partner_debt_tree.selection()
            debt_ids = [self.partner_debts_mapping.get(item) for item in selected if item in self.partner_debts_mapping]
            if debt_ids and messagebox.askyesno("تأكيد الأرشفة", "هل تريد نقل المحدد إلى أرشيف ديون الشريك؟", parent=partner_win):
                placeholders = ",".join(["?"] * len(debt_ids))
                self.cursor.execute(f"UPDATE partner_debts SET is_hidden = 1 WHERE id IN ({placeholders})", debt_ids)
                self.conn.commit()
                load_partner_debts()
                self.load_data()

        def delete_return_partner_debt():
            selected = partner_debt_tree.selection()
            debt_ids = [self.partner_debts_mapping.get(item) for item in selected if item in self.partner_debts_mapping]
            if debt_ids and messagebox.askyesno("تأكيد العملية", "هل أنت متأكد من حذف السجل المحدد؟", parent=partner_win):
                placeholders = ",".join(["?"] * len(debt_ids))
                self.cursor.execute(f"DELETE FROM partner_debts WHERE id IN ({placeholders})", debt_ids)
                self.conn.commit()
                load_partner_debts()
                self.load_data()

        partner_add_btn.btn.config(command=save_partner_debt)
        partner_archive_debt_btn.btn.config(command=archive_selected_partner_debt)
        partner_delete_return_btn.btn.config(command=delete_return_partner_debt)
        load_partner_debts()

# ==========================================
# 3. نقطة التشغيل الرئيسية مع حماية شاملة للأخطاء
# ==========================================
def main_start():
    root = None
    try:
        is_valid, info, cloud_data = verify_online_license()
        
        if is_valid:
            root = tk.Tk()
            app = GSMProfitApp(root, title_status=info, cloud_license_data=cloud_data)
            root.mainloop()
        else:
            if info == "OFFLINE":
                ActivationWindow(mode="OFFLINE", custom_msg="لا يوجد اتصال بالإنترنت. البرنامج يتطلب انترنت للتحقق.")
            elif info == "RULES_DENIED":
                ActivationWindow(mode="OFFLINE", custom_msg="Firebase رفض قراءة الترخيص (401/403). تحقق من قواعد license_checks، وليس من اتصال الإنترنت.")
            elif info == "SERVER_ERROR":
                ActivationWindow(mode="OFFLINE", custom_msg="حدث خطأ أثناء استجابة Firebase. تحقق من رابط قاعدة البيانات وقواعد الوصول.")
            elif info == "PUNISHED":
                ActivationWindow(mode="PUNISHED")
            elif info == "BANNED":
                ActivationWindow(mode="BANNED")
            elif info == "EXPIRED":
                ActivationWindow(mode="EXPIRED")
            elif info == "TIME_ERROR":
                ActivationWindow(mode="TIME_ERROR")
            else:
                ActivationWindow(mode="NEW")
    except Exception as e:
        err_details = traceback.format_exc()
        if root is None:
            root = tk.Tk()
            root.withdraw()
        messagebox.showerror("خطأ تشغيل فادح", f"حدث خطأ غير متوقع أثناء إقلاع البرنامج:\n{str(e)}\n\n{err_details}")
        try:
            root.destroy()
        except Exception:
            pass

if __name__ == "__main__":
    main_start()