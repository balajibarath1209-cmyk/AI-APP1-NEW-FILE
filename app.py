"""
Face Detective AI - backend (Flask)
Run:  python app.py      then open  http://localhost:5000  in Chrome

Student side : /                      (the camera app)
Admin side   : /records /analytics /people /intruders /download   (password needed)
Saved files  : faces.db (students + faces), photos/, visits.csv, intruders/, backups/
"""
from flask import (Flask, request, jsonify, send_from_directory, send_file,
                   Response, redirect, session)
import json, os, sys, base64, time, re, csv, html, hmac, threading, secrets, ipaddress, socket, shutil, subprocess
import sqlite3, struct
from contextlib import contextmanager
from datetime import datetime
from collections import Counter, deque
from functools import wraps
from urllib.parse import urlparse
from werkzeug.serving import WSGIRequestHandler

WSGIRequestHandler.protocol_version = "HTTP/1.1"       # keep-alive: the phone does not repeat the slow HTTPS handshake for every small request

if getattr(sys, "frozen", False):                           # when built as an .exe, work inside the exe's folder
    os.chdir(os.path.dirname(sys.executable))

# ===================== SETTINGS =====================
ADMIN_USER = "admin"


def load_admin_password():
    """Order: LAB_ADMIN_PASSWORD env var -> admin_password.txt -> create a random one."""
    pw = os.environ.get("LAB_ADMIN_PASSWORD")
    if pw:
        return pw
    if os.path.exists("admin_password.txt"):
        with open("admin_password.txt", encoding="utf-8") as f:
            pw = f.read().strip()
        if pw:
            return pw
    pw = secrets.token_urlsafe(9)
    with open("admin_password.txt", "w", encoding="utf-8") as f:
        f.write(pw)
    print("NEW admin password saved in admin_password.txt:", pw)
    return pw


ADMIN_PASSWORD = load_admin_password()   # change it by editing admin_password.txt
AUTO_STOP_WHEN_CLOSED = True        # True = when you close the app window, the program stops by itself
AUTO_OPEN_BROWSER = True            # True = the app opens Chrome (full screen) by itself when it starts
ALLOW_PHONES = True                # True = phones on the same Wi-Fi can open the app (https://<computer-ip>:5443)
PHONE_PORT = 5443
MAX_RECORDINGS = 30               # keeps only the newest screen recordings (old ones are deleted)
MAX_DENIED_PHOTOS = 100            # keeps only the newest denied-attempt photos
MAX_SAMPLES_PER_PERSON = 12       # face samples kept per student (server side limit)
BACKUP_KEEP = 7                   # daily copies of faces.db kept in the backups folder
MIN_STAY_SECONDS = 120            # a 2nd scan within 2 minutes is ignored (not a check-out)
AUTO_CLOSE_OLD = True             # visits from earlier days that were never checked out are closed as "AUTO"
# ====================================================

def load_secret_key():
    """Kept in secret.key so phones stay logged in after a restart. Never share this file."""
    if os.path.exists("secret.key"):
        with open("secret.key", encoding="utf-8") as f:
            k = f.read().strip()
        if len(k) >= 32:
            return k
    k = secrets.token_hex(32)
    with open("secret.key", "w", encoding="utf-8") as f:
        f.write(k)
    return k


app = Flask(__name__)
app.secret_key = load_secret_key()
app.config.update(MAX_CONTENT_LENGTH=60 * 1024 * 1024, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
app.permanent_session_lifetime = 12 * 3600
DB_FILE = "faces.db"                                         # the database (SQLite - built into Python, nothing to install)
LEGACY_JSON = "faces.json"                                  # old storage: copied into faces.db once, then kept as a backup
HEADER = ["Name", "Register No", "Department", "Purpose", "Date", "Check-in", "Check-out", "Minutes"]
LOCK = threading.Lock()
os.makedirs("photos", exist_ok=True)
os.makedirs("intruders", exist_ok=True)
os.makedirs("recordings", exist_ok=True)
REC_LOCK = threading.Lock()
EVENTS = deque(maxlen=50)
EVENT_SEQ = [0]                                 # live messages for the /live page
esc = html.escape


def clean(v, n=60):
    """Trim, one-line, and remove leading = + - @ (stops Excel formula injection)."""
    v = re.sub(r"\s+", " ", str(v or "")).strip()[:n]
    return v.lstrip("=+-@ ").strip()


def valid_desc(x):
    return isinstance(x, list) and len(x) == 128 and all(isinstance(v, (int, float)) for v in x)


def decode_image(data_url, limit=3 * 1024 * 1024):
    """data:image/...;base64,XXXX -> bytes (or None if it is not a sane image upload)."""
    if not isinstance(data_url, str) or not data_url.startswith("data:image/") or "," not in data_url:
        return None
    try:
        raw = base64.b64decode(data_url.split(",", 1)[1])
    except Exception:
        return None
    return raw if 0 < len(raw) <= limit else None


def same_origin():
    """Blocks forms posted from other websites (CSRF) on the admin buttons."""
    o = request.headers.get("Origin") or request.headers.get("Referer") or ""
    return bool(o) and urlparse(o).netloc == request.host


def valid_date(d):
    try:
        datetime.strptime(d, "%d-%m-%Y")
        return True
    except (ValueError, TypeError):
        return False


def port_in_use(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as t:
        t.settimeout(0.5)
        return t.connect_ex(("127.0.0.1", port)) == 0


# ---------------- admin password (browser login box) ----------------
ADMIN_FAILS = {}                                           # ip -> (wrong tries, blocked until)


def admin_only(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        ip = request.remote_addr
        tries, until = ADMIN_FAILS.get(ip, (0, 0))
        if time.time() < until:
            return Response("Too many wrong tries. Wait one minute.", 429)
        auth = request.authorization
        ok = (auth and auth.username == ADMIN_USER and
              hmac.compare_digest((auth.password or "").encode(), ADMIN_PASSWORD.encode()))
        if not ok:
            if auth:                                       # a password was typed and it was wrong
                tries += 1
                ADMIN_FAILS[ip] = (0, time.time() + 60) if tries >= 5 else (tries, 0)
            return Response("Admin login required", 401, {"WWW-Authenticate": 'Basic realm="Lab Admin"'})
        ADMIN_FAILS.pop(ip, None)
        return fn(*a, **kw)
    return wrapper


def local_only(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        try:
            addr = ipaddress.ip_address(request.remote_addr)
            ok = addr.is_loopback or (ALLOW_PHONES and addr.is_private)   # this computer, or phones on the lab Wi-Fi
        except ValueError:
            ok = False
        if not ok:
            return Response("Local network access only", 403)
        return fn(*a, **kw)
    return wrapper


@app.errorhandler(PermissionError)
def file_locked(e):
    return jsonify(ok=False, error="Close visits.csv in Excel and try again"), 500


# ---------------- database: faces.db (SQLite) ----------------
# students      = one row per registered student (name, register number, department, purpose, photo, dates)
# face_samples  = several face "numbers" (128 values, not a picture) per student
SCHEMA = """
CREATE TABLE IF NOT EXISTS students (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    reg_no      TEXT UNIQUE COLLATE NOCASE,
    dept        TEXT NOT NULL DEFAULT '',
    purpose     TEXT NOT NULL DEFAULT '',
    photo       TEXT,
    created_at  TEXT NOT NULL,
    last_seen   TEXT,
    visit_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS face_samples (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    descriptor BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_samples_student ON face_samples(student_id);
"""
FACES = {"json": None, "ver": 0}                           # faces list is kept ready in memory (rebuilt only when something changes)


def db():
    c = sqlite3.connect(DB_FILE, timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys = ON")
    return c


@contextmanager
def tx():
    """One safe transaction: saved completely, or not at all."""
    c = db()
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()


def pack_desc(d):
    return struct.pack("128f", *[float(x) for x in d])


def unpack_desc(b):
    return [round(x, 7) for x in struct.unpack("128f", b)]


def faces_changed():
    FACES["ver"] += 1
    FACES["json"] = None


def faces_json():
    """Same shape the old faces.json had, so the web page needs no change. Built once, then served from memory."""
    cached = FACES["json"]
    if cached is not None:
        return cached
    ver = FACES["ver"]
    with tx() as c:
        rows = c.execute("SELECT s.name, s.reg_no, s.dept, s.purpose, s.photo, f.descriptor FROM face_samples f "
                         "JOIN students s ON s.id = f.student_id ORDER BY s.id, f.id").fetchall()
    out = json.dumps([{"name": r["name"], "descriptor": unpack_desc(r["descriptor"]), "photo": r["photo"],
                       "info": {"regNo": r["reg_no"] or "", "dept": r["dept"], "purpose": r["purpose"]}} for r in rows],
                     separators=(",", ":"))
    if ver == FACES["ver"]:
        FACES["json"] = out
    return out


def student_by_name(name):
    with tx() as c:
        return c.execute("SELECT * FROM students WHERE name = ?", (name,)).fetchone()


def init_db():
    with tx() as c:
        c.executescript(SCHEMA)
    try:
        os.chmod(DB_FILE, 0o600)                           # only the owner account may read the file (ignored on Windows)
    except OSError:
        pass


def migrate_json():
    """First start only: copies everybody from the old faces.json into faces.db. The old file is kept as a backup."""
    if not os.path.exists(LEGACY_JSON):
        return
    with tx() as c:
        if c.execute("SELECT 1 FROM students LIMIT 1").fetchone():
            return                                         # database already has students: nothing to copy
        try:
            with open(LEGACY_JSON, encoding="utf-8") as f:
                old = json.load(f)
        except (OSError, ValueError):
            print("WARNING: faces.json could not be read - nothing copied to the database")
            return
        people = {}
        for e in old:
            if isinstance(e, dict) and e.get("name"):
                people.setdefault(e["name"], []).append(e)
        moved = 0
        for name, items in people.items():
            info = next((i["info"] for i in reversed(items) if isinstance(i.get("info"), dict) and i["info"]), {})
            reg = clean(info.get("regNo"), 30).upper() or None
            photo = next((i["photo"] for i in items if i.get("photo")), None)
            try:
                cur = c.execute("INSERT INTO students (name, reg_no, dept, purpose, photo, created_at) VALUES (?,?,?,?,?,?)",
                                (clean(name, 40) or name, reg, clean(info.get("dept"), 40), clean(info.get("purpose"), 30),
                                 photo, datetime.now().isoformat(timespec="seconds")))
            except sqlite3.IntegrityError:
                print("WARNING: could not copy", name, "(duplicate name or register number)")
                continue
            for i in items[:MAX_SAMPLES_PER_PERSON]:
                if valid_desc(i.get("descriptor")):
                    c.execute("INSERT INTO face_samples (student_id, descriptor) VALUES (?,?)",
                              (cur.lastrowid, pack_desc(i["descriptor"])))
            moved += 1
    try:
        shutil.copy(LEGACY_JSON, "faces_before_database.json")
    except OSError:
        pass
    print(f"Database ready: {moved} students copied from faces.json into {DB_FILE}")


def backup_db():
    """One copy of faces.db per day in the backups folder (newest BACKUP_KEEP are kept)."""
    os.makedirs("backups", exist_ok=True)
    dst = os.path.join("backups", "faces_" + datetime.now().strftime("%Y%m%d") + ".db")
    if os.path.exists(dst):
        return
    src, out = db(), sqlite3.connect(dst)
    try:
        src.backup(out)
    finally:
        out.close()
        src.close()
    old = sorted(f for f in os.listdir("backups") if f.startswith("faces_") and f.endswith(".db"))
    for f in old[:-BACKUP_KEEP]:
        os.remove(os.path.join("backups", f))


init_db()
migrate_json()


# ---------------- visits.csv (one row = one visit: check-in, check-out, minutes) ----------------
def ensure_visits():
    if os.path.exists("visits.csv"):                       # old format? keep a copy, start fresh
        with open("visits.csv", encoding="utf-8-sig") as f:
            first = f.readline().strip()
        if first != ",".join(HEADER):
            os.replace("visits.csv", "visits_old_" + time.strftime("%Y%m%d_%H%M%S") + ".csv")
    if not os.path.exists("visits.csv"):
        with open("visits.csv", "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(HEADER)


def read_rows():
    ensure_visits()
    with open("visits.csv", newline="", encoding="utf-8-sig") as f:      # utf-8-sig: also works after Excel saved it
        return list(csv.DictReader(f))


def write_rows(rows):
    tmp = "visits.csv.tmp"
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=HEADER, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    os.replace(tmp, "visits.csv")


def append_row(row):
    ensure_visits()
    with open("visits.csv", "a", newline="", encoding="utf-8") as f:
        csv.writer(f).writerow(row)


def close_old(rows):
    """Earlier-day visits that nobody checked out are closed as AUTO (so 'Inside now' stays correct)."""
    today = datetime.now().strftime("%d-%m-%Y")
    changed = False
    for r in rows:
        if r.get("Date") and r["Date"] != today and not r.get("Check-out"):
            r["Check-out"] = "AUTO"
            changed = True
    return changed


def open_session(rows, name):                              # today's visit without check-out
    today = datetime.now().strftime("%d-%m-%Y")
    for i in range(len(rows) - 1, -1, -1):
        r = rows[i]
        if (r.get("Name") or "").lower() == name.lower() and r.get("Date") == today and not r.get("Check-out"):
            return i
    return None


def parse_dt(date, clock):
    return datetime.strptime(date + " " + clock, "%d-%m-%Y %I:%M:%S %p")


# ---------------- PIN for phones (the lab computer itself needs no PIN) ----------------
def load_phone_pin():
    """PIN comes from phone_pin.txt (edit that file to change it). If the file is missing, a random one is made."""
    if os.path.exists("phone_pin.txt"):
        with open("phone_pin.txt", encoding="utf-8") as f:
            pin = f.read().strip()
        if pin:
            return pin
    pin = "".join(secrets.choice("0123456789") for _ in range(6))
    with open("phone_pin.txt", "w", encoding="utf-8") as f:
        f.write(pin)
    print("NEW phone PIN saved in phone_pin.txt:", pin)
    return pin


PHONE_PIN = load_phone_pin()
if len(re.sub(r"\s+", "", PHONE_PIN)) < 6:
    print("WARNING: phone PIN is short/weak. Put 6+ random characters in phone_pin.txt")
PIN_FAILS = {}                                             # ip -> (wrong tries, blocked until)


def norm_pin(x):                                           # spaces and capital/small letters do not matter
    return re.sub(r"\s+", "", x or "").upper()


PIN_HTML = """<html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>
<title>Enter PIN</title></head><body style='font-family:Arial;background:#0f172a;color:#fff;text-align:center;padding:40px 20px'>
<h2>Face Detective AI</h2><p>Enter the PIN to continue</p>
<form method='post' action='/pin'><input name='pin' type='password' autofocus autocomplete='off'
style='padding:14px;font-size:20px;border-radius:8px;border:0;width:80%;max-width:300px'><br><br>
<button style='background:#22c55e;color:#fff;border:0;padding:14px 32px;font-size:18px;border-radius:10px'>OK</button></form>
<p style='color:#facc15'>__MSG__</p></body></html>"""


@app.before_request
def phone_gate():
    if not ALLOW_PHONES or request.endpoint == "pin_page":
        return None
    try:
        if ipaddress.ip_address(request.remote_addr).is_loopback:   # the lab computer: no PIN
            return None
    except ValueError:
        pass
    if session.get("pin_ok"):
        return None
    if request.path.startswith("/api/"):
        return Response("PIN required", 401)
    return Response(PIN_HTML.replace("__MSG__", ""), 200)


@app.route("/pin", methods=["GET", "POST"])
def pin_page():
    ip = request.remote_addr
    tries, until = PIN_FAILS.get(ip, (0, 0))
    msg = ""
    if time.time() < until:
        msg = "Too many wrong tries. Wait one minute."
    elif request.method == "POST":
        if hmac.compare_digest(norm_pin(request.form.get("pin")).encode(), norm_pin(PHONE_PIN).encode()):
            PIN_FAILS.pop(ip, None)
            session.permanent = True
            session["pin_ok"] = True
            return redirect("/")
        tries += 1
        PIN_FAILS[ip] = (0, time.time() + 60) if tries >= 5 else (tries, 0)
        msg = "Wrong PIN"
    return Response(PIN_HTML.replace("__MSG__", esc(msg)), 200)


@app.route("/logo.png")
def logo():
    return send_from_directory(".", "logo.png", max_age=86400)


@app.route("/ironman.png")
def ironman():                                             # flying background picture
    return send_from_directory(".", "ironman.png", max_age=86400)


# ================= student side =================
@app.route("/")
def home():
    return send_from_directory(".", "index.html")


@app.route("/api/faces")
@local_only
def faces():
    return Response(faces_json(), mimetype="application/json")


@app.route("/api/titles")
def titles():
    if not os.path.exists("titles.json"):
        return jsonify([])
    with open("titles.json", encoding="utf-8") as f:
        return jsonify(json.load(f))


@app.route("/api/save", methods=["POST"])
@local_only
def save():                                                # new registration: photo + several face samples
    d = request.get_json(silent=True) or {}
    name = clean(d.get("name"), 40)
    inf = d.get("info") if isinstance(d.get("info"), dict) else {}
    reg = clean(inf.get("regNo"), 30).upper()
    info = {"regNo": reg, "dept": clean(inf.get("dept"), 40), "purpose": clean(inf.get("purpose"), 30)}
    descs = d.get("descriptors") or ([d["descriptor"]] if d.get("descriptor") else [])
    descs = [x for x in descs if valid_desc(x)][:MAX_SAMPLES_PER_PERSON]
    raw = decode_image(d.get("photo"))
    if not name or not reg or not descs or raw is None:
        return jsonify(ok=False, error="bad_data"), 400
    with LOCK:
        try:
            with tx() as c:
                # one register number = one student. Nobody can add a face to someone else's profile.
                if c.execute("SELECT 1 FROM students WHERE reg_no = ?", (reg,)).fetchone():
                    return jsonify(ok=False, error="regno_exists"), 409
                taken = lambda n: c.execute("SELECT 1 FROM students WHERE name = ?", (n,)).fetchone() is not None
                final = name
                if taken(final):                           # same name, different student
                    final = f"{name} {reg[-3:]}"
                n = 2
                while taken(final):
                    final = f"{name} {reg[-3:]}-{n}"
                    n += 1
                safe = re.sub(r"[^A-Za-z0-9_-]", "", final) or "person"
                path = f"photos/{safe}_{int(time.time())}.jpg"
                cur = c.execute("INSERT INTO students (name, reg_no, dept, purpose, photo, created_at) VALUES (?,?,?,?,?,?)",
                                (final, reg, info["dept"], info["purpose"], path, datetime.now().isoformat(timespec="seconds")))
                for desc in descs:
                    c.execute("INSERT INTO face_samples (student_id, descriptor) VALUES (?,?)", (cur.lastrowid, pack_desc(desc)))
                with open(path, "wb") as f:
                    f.write(raw)
        except sqlite3.IntegrityError:
            return jsonify(ok=False, error="regno_exists"), 409
        faces_changed()
    return jsonify(ok=True, name=final)


@app.route("/api/sample", methods=["POST"])
@local_only
def sample():                                              # auto-learning: one more face sample of a KNOWN student
    d = request.get_json(silent=True) or {}
    name = clean(d.get("name"), 60)
    if not name or not valid_desc(d.get("descriptor")):
        return jsonify(ok=False, error="bad_data"), 400
    with LOCK:
        with tx() as c:
            st = c.execute("SELECT id FROM students WHERE name = ?", (name,)).fetchone()
            if not st:
                return jsonify(ok=False, error="unknown"), 404
            have = c.execute("SELECT COUNT(*) FROM face_samples WHERE student_id = ?", (st["id"],)).fetchone()[0]
            if have >= MAX_SAMPLES_PER_PERSON:
                return jsonify(ok=True, skipped=True)
            c.execute("INSERT INTO face_samples (student_id, descriptor) VALUES (?,?)", (st["id"], pack_desc(d["descriptor"])))
        faces_changed()
    return jsonify(ok=True)


@app.route("/api/visit", methods=["POST"])                 # old name still works
@app.route("/api/scan", methods=["POST"])
@local_only
def scan():
    """ONE scan = check-in. If the student is already inside, the next scan = check-out (with minutes)."""
    d = request.get_json(silent=True) or {}
    name = clean(d.get("name"), 40)
    if not name:
        return jsonify(ok=False, error="name required"), 400
    now = datetime.now()
    with LOCK:
        stu = student_by_name(name)                        # registered student: details come from the database, not from the browser
        reg = (stu["reg_no"] if stu and stu["reg_no"] else clean(d.get("regNo"), 30).upper())
        dept = (stu["dept"] if stu and stu["dept"] else clean(d.get("dept"), 40))
        purpose = clean(d.get("purpose"), 30) or (stu["purpose"] if stu else "")
        who = {"name": name, "regNo": reg, "dept": dept, "purpose": purpose}
        rows = read_rows()
        changed = AUTO_CLOSE_OLD and close_old(rows)
        i = open_session(rows, name)
        if i is None:                                      # CHECK-IN
            if changed:
                write_rows(rows)
            append_row([name, reg, dept, purpose, now.strftime("%d-%m-%Y"), now.strftime("%I:%M:%S %p"), "", ""])
            if stu:
                with tx() as c:
                    c.execute("UPDATE students SET last_seen = ?, visit_count = visit_count + 1, purpose = ? WHERE id = ?",
                              (now.isoformat(timespec="seconds"), purpose or stu["purpose"], stu["id"]))
                faces_changed()                            # the saved purpose is part of the faces list
            return jsonify(ok=True, action="in", student=who)
        try:
            secs = (now - parse_dt(rows[i]["Date"], rows[i]["Check-in"])).total_seconds()
        except (ValueError, KeyError):
            secs = MIN_STAY_SECONDS
        if secs < MIN_STAY_SECONDS:                        # scanned again right away: ignore (no duplicate row)
            if changed:
                write_rows(rows)
            return jsonify(ok=True, action="already", student=who)
        minutes = max(0, int(round(secs / 60)))            # CHECK-OUT
        rows[i]["Check-out"] = now.strftime("%I:%M:%S %p")
        rows[i]["Minutes"] = str(minutes)
        write_rows(rows)
    return jsonify(ok=True, action="out", minutes=minutes, student=who)


@app.route("/api/open")
@local_only
def open_status():                                         # is this student already inside today?
    name = clean(request.args.get("name"), 40)
    with LOCK:
        rows = read_rows()
        i = open_session(rows, name)
    if i is None:
        return jsonify(open=False)
    try:
        minutes = int((datetime.now() - parse_dt(rows[i]["Date"], rows[i]["Check-in"])).total_seconds() // 60)
    except (ValueError, KeyError):
        minutes = 0
    return jsonify(open=True, since=rows[i]["Check-in"], minutes=max(minutes, 0))


@app.route("/api/checkout", methods=["POST"])
@local_only
def checkout():                                            # manual CHECK-OUT (the scan above does it automatically)
    d = request.get_json(silent=True) or {}
    name = clean(d.get("name"), 40)
    with LOCK:
        rows = read_rows()
        i = open_session(rows, name)
        if i is None:
            return jsonify(ok=False)
        now = datetime.now()
        minutes = max(0, int(round((now - parse_dt(rows[i]["Date"], rows[i]["Check-in"])).total_seconds() / 60)))
        rows[i]["Check-out"] = now.strftime("%I:%M:%S %p")
        rows[i]["Minutes"] = str(minutes)
        write_rows(rows)
    return jsonify(ok=True, minutes=minutes)


@app.route("/api/intruder", methods=["POST"])
@local_only
def intruder():                                            # photo of a denied attempt
    d = request.get_json(silent=True) or {}
    raw = decode_image(d.get("photo"))
    if raw is None:
        return jsonify(ok=False, error="bad_photo"), 400
    name = datetime.now().strftime("%Y-%m-%d_%H-%M-%S") + ".jpg"
    with open(os.path.join("intruders", name), "wb") as f:
        f.write(raw)
    jpgs = sorted(x for x in os.listdir("intruders") if x.endswith(".jpg"))
    for old in jpgs[:-MAX_DENIED_PHOTOS]:
        os.remove(os.path.join("intruders", old))
    return jsonify(ok=True)


# ================= admin side (password) =================
CSS = """body{font-family:Arial;background:#0f172a;color:#fff;padding:24px;max-width:1000px;margin:auto}
a{color:#38bdf8}.nav{margin-bottom:18px}.nav a{margin-right:18px}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #334155;padding:8px;text-align:left;font-size:14px}
th{background:#1e293b}.stats{display:flex;gap:14px;flex-wrap:wrap;margin:16px 0}
.stat{background:#1e293b;border-radius:12px;padding:16px 24px;text-align:center}
.stat b{display:block;font-size:34px;color:#22c55e}
.card{background:#1e293b;border-radius:12px;padding:16px;margin:14px 0}
.row{display:flex;align-items:center;gap:10px;margin:8px 0}
.lab{width:110px;color:#cbd5e1;font-size:14px}.bar{flex:1;background:#0f172a;border-radius:6px;height:18px}
.bar div{height:18px;border-radius:6px}
.grid{display:flex;flex-wrap:wrap;gap:14px}.person{background:#1e293b;border-radius:12px;padding:12px;width:200px;text-align:center}
.person img{width:100%;border-radius:8px}button{background:#ef4444;color:#fff;border:0;padding:8px 14px;border-radius:8px;cursor:pointer}"""


def page(title, body):
    nav = ("<div class='nav'><a href='/records'>Records</a><a href='/analytics'>Analytics</a>"
           "<a href='/people'>People</a><a href='/intruders'>Denied attempts</a><a href='/recordings'>Recordings</a><a href='/live'>Live</a><a href='/watch'>Watch phone</a>"
           "<a href='/download'>Download Excel</a></div>")
    return (f"<html><head><meta charset='utf-8'><title>{esc(title)}</title><style>{CSS}</style></head>"
            f"<body>{nav}<h1>{esc(title)}</h1>{body}</body></html>")


def bars(title, items, color="#22c55e"):
    if not items:
        return ""
    top = max(v for _, v in items) or 1
    out = f"<div class='card'><h3>{esc(title)}</h3>"
    for label, v in items:
        out += (f"<div class='row'><span class='lab'>{esc(str(label))}</span>"
                f"<div class='bar'><div style='width:{int(v * 100 / top)}%;background:{color}'></div></div><b>{v}</b></div>")
    return out + "</div>"


@app.route("/records")
@admin_only
def records():
    with LOCK:
        rows = read_rows()
    if not rows:
        return page("Lab Entry Records", "<p>No records yet</p>")
    t = "<table><tr>" + "".join(f"<th>{h}</th>" for h in HEADER) + "</tr>"
    for r in reversed(rows):                               # newest first
        t += "<tr>" + "".join(f"<td>{esc(r.get(h) or '')}</td>" for h in HEADER) + "</tr>"
    return page("Lab Entry Records", t + "</table>")


@app.route("/download")
@admin_only
def download():
    with LOCK:
        ensure_visits()
    return send_file("visits.csv", as_attachment=True, download_name="visits.csv")


@app.route("/analytics")
@admin_only
def analytics():
    with LOCK:
        rows = [r for r in read_rows() if valid_date(r.get("Date"))]
    if not rows:
        return page("Lab Entry Analytics", "<p>No records yet</p>")
    today = datetime.now().strftime("%d-%m-%Y")
    students = {(r.get("Register No") or r.get("Name") or "").lower() for r in rows}
    today_rows = [r for r in rows if r["Date"] == today]
    inside = sum(1 for r in today_rows if not r["Check-out"])
    mins = [int(r["Minutes"]) for r in rows if (r.get("Minutes") or "").isdigit()]
    avg = round(sum(mins) / len(mins)) if mins else 0

    per_day = Counter(r["Date"] for r in rows)
    days = sorted(per_day, key=lambda d: datetime.strptime(d, "%d-%m-%Y"))[-7:]
    purpose = Counter((r.get("Purpose") or "Other") for r in rows)
    top_people = Counter(r.get("Name", "") for r in rows).most_common(5)
    hours = Counter()
    for r in rows:
        try:
            hours[datetime.strptime(r["Check-in"], "%I:%M:%S %p").hour] += 1
        except (ValueError, KeyError):
            pass
    hour_items = [(f"{h % 12 or 12} {'AM' if h < 12 else 'PM'}", hours[h]) for h in sorted(hours)]

    body = (f"<div class='stats'><div class='stat'><b>{len(rows)}</b>Total visits</div>"
            f"<div class='stat'><b>{len(students)}</b>Different students</div>"
            f"<div class='stat'><b>{len(today_rows)}</b>Visits today</div>"
            f"<div class='stat'><b>{inside}</b>Inside now</div>"
            f"<div class='stat'><b>{avg}</b>Average stay (min)</div></div>")
    body += bars("Visits per day (last 7 days)", [(d, per_day[d]) for d in days], "#38bdf8")
    body += bars("Purpose of use", purpose.most_common(), "#22c55e")
    body += bars("Busiest hours (check-in)", hour_items, "#facc15")
    body += bars("Most frequent visitors", top_people, "#f472b6")
    return page("Lab Entry Analytics", body)


@app.route("/people")
@admin_only
def people():
    with tx() as c:
        persons = c.execute("SELECT s.name, s.reg_no, s.dept, s.photo, s.created_at, s.last_seen, COUNT(f.id) AS samples "
                            "FROM students s LEFT JOIN face_samples f ON f.student_id = s.id GROUP BY s.id "
                            "ORDER BY s.name COLLATE NOCASE").fetchall()
    with LOCK:
        visits = Counter((r.get("Name") or "").lower() for r in read_rows())
    if not persons:
        return page("Registered People", "<p>Nobody registered yet</p>")
    cards = ""
    for p in persons:
        name = p["name"]
        img = (f"<img src='/photo/{esc(os.path.basename(p['photo']))}'>" if p["photo"] else "")
        cards += (f"<div class='person'>{img}<h3>{esc(name)}</h3>"
                  f"<div>{esc(p['reg_no'] or '')}</div><div>{esc(p['dept'])}</div>"
                  f"<div style='color:#94a3b8;font-size:13px'>{p['samples']} face samples | {visits[name.lower()]} visits</div>"
                  f"<div style='color:#94a3b8;font-size:12px'>Registered: {esc((p['created_at'] or '')[:10])}"
                  f"{' | Last seen: ' + esc(p['last_seen'][:16].replace('T', ' ')) if p['last_seen'] else ''}</div>"
                  f"<form method='post' action='/api/delete_person' data-n='{esc(name)}' onsubmit=\"return confirm('Delete '+this.dataset.n+' and all face data?')\">"
                  f"<input type='hidden' name='name' value='{esc(name)}'><button>Delete</button></form>"
                  f"<form method='post' action='/api/change_regno' style='margin-top:8px'>"
                  f"<input type='hidden' name='name' value='{esc(name)}'>"
                  f"<input name='regno' placeholder='New register no' required style='width:92%;padding:6px;border-radius:6px;border:0;margin-bottom:6px'>"
                  f"<button style='background:#22c55e'>Change Reg No</button></form></div>")
    return page("Registered People", f"<p>{len(persons)} students registered</p><div class='grid'>{cards}</div>")


@app.route("/api/delete_person", methods=["POST"])
@admin_only
def delete_person():                                       # removes face data + photos of one person
    if not same_origin():
        return Response("Blocked (request came from another site)", 403)
    name = request.form.get("name", "")
    with LOCK:
        with tx() as c:
            row = c.execute("SELECT id, photo FROM students WHERE name = ?", (name,)).fetchone()
            if row:
                c.execute("DELETE FROM students WHERE id = ?", (row["id"],))      # face samples are removed with it
        faces_changed()
    if row and row["photo"]:
        fp = os.path.join("photos", os.path.basename(row["photo"]))
        if os.path.exists(fp):
            os.remove(fp)
    return redirect("/people")


@app.route("/api/change_regno", methods=["POST"])
@admin_only
def change_regno():                                        # change the register number of one registered person
    if not same_origin():
        return Response("Blocked (request came from another site)", 403)
    name = request.form.get("name", "")
    new = clean(request.form.get("regno"), 30).upper()
    if not new:
        return Response("Register number cannot be empty. <a href='/people'>Back</a>", 400)
    with LOCK:
        with tx() as c:
            row = c.execute("SELECT id, reg_no FROM students WHERE name = ?", (name,)).fetchone()
            if not row:
                return Response("Person not found. <a href='/people'>Back</a>", 404)
            other = c.execute("SELECT name FROM students WHERE reg_no = ? AND id <> ?", (new, row["id"])).fetchone()
            if other:
                return Response(f"{esc(new)} is already used by {esc(other['name'])}. Delete that duplicate first. <a href='/people'>Back</a>", 409)
            c.execute("UPDATE students SET reg_no = ? WHERE id = ?", (new, row["id"]))
        old = (row["reg_no"] or "").upper()
        try:                                               # keep visits.csv in step with the new number
            rows = read_rows()
            for r in rows:
                if (r.get("Name") or "").lower() == name.lower():
                    r["Register No"] = new
            write_rows(rows)
        except PermissionError:
            return Response("Saved in database, but close visits.csv in Excel and do it again to update old visit rows. <a href='/people'>Back</a>", 500)
        faces_changed()
    return redirect("/people")


@app.route("/photo/<path:fname>")
@admin_only
def photo(fname):
    return send_from_directory("photos", fname)


@app.route("/intruders")
@admin_only
def intruders():
    files = sorted((x for x in os.listdir("intruders") if x.endswith(".jpg")), reverse=True)
    if not files:
        return page("Denied attempts", "<p>No denied attempts yet</p>")
    cards = ""
    for fn in files:
        d_, _, t_ = fn[:-4].partition("_")
        label = d_ + "  " + t_.replace("-", ":")
        cards += (f"<div class='person'><img src='/intruder_img/{esc(fn)}'>"
                  f"<div style='font-size:13px;margin-top:6px'>{esc(label)}</div></div>")
    clear = ("<form method='post' action='/api/intruders_clear' onsubmit=\"return confirm('Delete all denied-attempt photos?')\">"
             "<button>Delete all</button></form><br>")
    return page("Denied attempts", f"<p>{len(files)} photos (photo shown to camera or failed the live-face check)</p>{clear}<div class='grid'>{cards}</div>")


@app.route("/intruder_img/<path:fname>")
@admin_only
def intruder_img(fname):
    return send_from_directory("intruders", fname)


@app.route("/api/intruders_clear", methods=["POST"])
@admin_only
def intruders_clear():
    if not same_origin():
        return Response("Blocked (request came from another site)", 403)
    for fn in os.listdir("intruders"):
        os.remove(os.path.join("intruders", fn))
    return redirect("/intruders")


# ================= live screen (shows what happens on the phone / camera on the laptop) =================
@app.route("/api/event", methods=["POST"])
@local_only
def add_event():
    d = request.get_json(silent=True) or {}
    try:
        from_laptop = ipaddress.ip_address(request.remote_addr).is_loopback
    except ValueError:
        from_laptop = False
    EVENT_SEQ[0] += 1
    EVENTS.appendleft({"id": EVENT_SEQ[0], "time": datetime.now().strftime("%I:%M:%S %p"), "type": str(d.get("type", ""))[:20],
                       "text": str(d.get("text", ""))[:200], "from": "Laptop" if from_laptop else "Phone"})
    return jsonify(ok=True, id=EVENT_SEQ[0])


@app.route("/api/events")
@local_only
def events_since():                                        # the laptop page asks: what did the phone say since id N?
    try:
        after = int(request.args.get("after", 0))
    except ValueError:
        after = 0
    want = "Laptop" if request.args.get("for") == "phone" else "Phone"
    items = [e for e in reversed(EVENTS) if e["id"] > after and e["from"] == want]
    return jsonify(items=items, last=EVENT_SEQ[0])


@app.route("/api/live_data")
@admin_only
def live_data():
    return jsonify([e for e in EVENTS if e["type"] != "said"])


LIVE_JS = """<div id='big' style='font-size:56px;font-weight:bold;text-align:center;background:#1e293b;border-radius:16px;padding:40px 20px;margin:16px 0'>Waiting for a new person...</div>
<div id='from' style='text-align:center;color:#94a3b8;margin-bottom:18px'></div><div id='log'></div>
<script>
async function tick(){
  try{
    const ev = await (await fetch('/api/live_data')).json();
    const big = document.getElementById('big'), log = document.getElementById('log');
    if(ev.length){
      big.textContent = ev[0].text;
      document.getElementById('from').textContent = ev[0].from + '  |  ' + ev[0].time;
    }
    log.textContent = '';
    ev.forEach(e => { const d = document.createElement('div'); d.className = 'card';
      d.textContent = e.time + '  [' + e.from + ']  ' + e.text; log.appendChild(d); });
  }catch(e){}
}
tick(); setInterval(tick, 1500);
</script>"""


@app.route("/live")
@admin_only
def live():
    return page("Live - what is happening now", LIVE_JS)


# ================= stop the program when the app window is closed =================
ALIVE = {"ping": 0.0, "closing": 0.0, "seen": False}


@app.route("/api/alive", methods=["POST"])
@local_only
def alive():                                               # the laptop window says "I am open" every few seconds
    ALIVE.update(ping=time.time(), closing=0.0, seen=True)
    return jsonify(ok=True)


@app.route("/api/closing", methods=["POST"])
@local_only
def closing():                                             # the laptop window says "I am closing"
    ALIVE["closing"] = time.time()
    return jsonify(ok=True)


def stopper():
    while True:
        time.sleep(2)
        if not ALIVE["seen"]:                              # no window opened yet: keep running
            continue
        now = time.time()
        phone_busy = (now - PHONE_SEEN["t"]) < 15          # a phone is still using the app: keep running
        gone = (ALIVE["closing"] and now - ALIVE["closing"] > 6) or (now - ALIVE["ping"] > 150)
        if gone and not phone_busy:
            print("App window closed - stopping the program.")
            os._exit(0)


# ================= phone connected? (the laptop pauses while the phone is being used) =================
PHONE_SEEN = {"t": 0.0}


@app.route("/api/heartbeat", methods=["POST"])
@local_only
def heartbeat():                                           # the phone page calls this every few seconds
    try:
        from_laptop = ipaddress.ip_address(request.remote_addr).is_loopback
    except ValueError:
        from_laptop = False
    if not from_laptop:
        PHONE_SEEN["t"] = time.time()
    return jsonify(ok=True)


@app.route("/api/status")
@local_only
def status():                                              # the laptop page asks: is a phone connected? what is the phone link?
    ip = lan_ip()
    return jsonify(phone_active=(time.time() - PHONE_SEEN["t"]) < 15,
                   phone_url=(f"https://{ip}:{PHONE_PORT}" if (ALLOW_PHONES and ip) else None))


# ================= phone camera + microphone -> laptop (WebRTC, this server only passes the setup messages) =================
RTC = {"id": None, "offer": None, "answer": None, "cands": {"phone": [], "laptop": []}}
RTC_LOCK = threading.Lock()


def rtc_id(v):
    return re.sub(r"[^0-9A-Za-z_-]", "", str(v or ""))[:40]


@app.route("/api/rtc/offer", methods=["GET", "POST"])
@local_only
def rtc_offer():
    with RTC_LOCK:
        if request.method == "POST":                       # phone starts a new live session
            d = request.get_json(silent=True) or {}
            RTC.update(id=rtc_id(d.get("id")), offer=str(d.get("sdp", "")), answer=None,
                       cands={"phone": [], "laptop": []})
            return jsonify(ok=True)
        waiting = RTC["offer"] and RTC["answer"] is None   # laptop asks: is a phone waiting?
        return jsonify(id=RTC["id"], sdp=RTC["offer"] if waiting else None)


@app.route("/api/rtc/answer", methods=["GET", "POST"])
@local_only
def rtc_answer():
    with RTC_LOCK:
        if request.method == "POST":
            d = request.get_json(silent=True) or {}
            if rtc_id(d.get("id")) == RTC["id"]:
                RTC["answer"] = str(d.get("sdp", ""))
            return jsonify(ok=True)
        same = rtc_id(request.args.get("id")) == RTC["id"]
        return jsonify(sdp=RTC["answer"] if same else None)


@app.route("/api/rtc/candidate", methods=["POST"])
@local_only
def rtc_candidate():
    d = request.get_json(silent=True) or {}
    role = d.get("role")
    with RTC_LOCK:
        if role in ("phone", "laptop") and rtc_id(d.get("id")) == RTC["id"] and len(RTC["cands"][role]) < 200:
            RTC["cands"][role].append(d.get("cand"))
    return jsonify(ok=True)


@app.route("/api/rtc/candidates")
@local_only
def rtc_candidates():                                      # returns the OTHER side's candidates
    role = request.args.get("role")
    other = "laptop" if role == "phone" else "phone"
    try:
        after = max(0, int(request.args.get("after", 0)))
    except ValueError:
        after = 0
    with RTC_LOCK:
        if rtc_id(request.args.get("id")) != RTC["id"]:
            return jsonify(items=[], next=0)
        items = RTC["cands"][other][after:]
        return jsonify(items=items, next=after + len(items))


@app.route("/api/rtc/stop", methods=["POST"])
@local_only
def rtc_stop():
    with RTC_LOCK:
        RTC.update(id=None, offer=None, answer=None, cands={"phone": [], "laptop": []})
    return jsonify(ok=True)


WATCH_HTML = """<div style='text-align:center'>
<video id='v' autoplay playsinline muted style='width:100%;max-width:900px;border-radius:12px;background:#000'></video>
<div id='st' style='margin:12px;color:#facc15;font-size:20px'>Waiting for the phone to go live...</div>
<button id='snd' style='font-size:20px;padding:14px 28px'>🔊 Click here to hear the voice</button>
</div>
<script>
const v = document.getElementById('v'), st = document.getElementById('st');
let pc = null, curId = null, after = 0;
const post = (u, b) => fetch(u, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(b)});
document.getElementById('snd').onclick = () => { v.muted = false; v.play(); document.getElementById('snd').style.display = 'none'; };
async function connect(o) {
  if (pc) pc.close();
  curId = o.id; after = 0;
  pc = new RTCPeerConnection({iceServers: []});
  pc.ontrack = e => { v.srcObject = e.streams[0]; st.textContent = '🔴 LIVE from the phone'; };
  pc.onicecandidate = e => { if (e.candidate) post('/api/rtc/candidate', {id: curId, role: 'laptop', cand: e.candidate}); };
  pc.onconnectionstatechange = () => {
    if (['failed', 'closed', 'disconnected'].includes(pc.connectionState)) st.textContent = 'Phone disconnected. Waiting...';
  };
  await pc.setRemoteDescription({type: 'offer', sdp: o.sdp});
  const ans = await pc.createAnswer(); await pc.setLocalDescription(ans);
  await post('/api/rtc/answer', {id: curId, sdp: pc.localDescription.sdp});
  st.textContent = 'Connecting...';
}
async function poll() {
  try {
    const o = await (await fetch('/api/rtc/offer')).json();
    if (o.sdp && o.id !== curId) await connect(o);
    if (pc && curId && pc.remoteDescription) {
      const c = await (await fetch('/api/rtc/candidates?id=' + curId + '&role=laptop&after=' + after)).json();
      for (const x of c.items) { try { await pc.addIceCandidate(x); } catch (e) {} }
      after = c.next;
    }
  } catch (e) { console.warn(e); }
}
setInterval(poll, 1000);
</script>"""


@app.route("/watch")
@admin_only
def watch():
    return page("Live phone camera", WATCH_HTML)


# ================= screen recordings =================
@app.route("/api/recording", methods=["POST"])
@local_only
def recording():                                           # receives the recording in small chunks
    rid = re.sub(r"[^0-9A-Za-z_-]", "", request.args.get("id", ""))[:40]
    if not rid or (request.content_length or 0) > 20 * 1024 * 1024:
        return jsonify(ok=False), 400
    with REC_LOCK:
        with open(os.path.join("recordings", rid + ".webm"), "ab") as f:
            f.write(request.get_data())
        for old in sorted(os.listdir("recordings"))[:-MAX_RECORDINGS]:
            os.remove(os.path.join("recordings", old))
    return jsonify(ok=True)


@app.route("/recordings")
@admin_only
def recordings():
    files = sorted(os.listdir("recordings"), reverse=True)
    if not files:
        return page("Screen recordings", "<p>No recordings yet</p>")
    cards = ""
    for fn in files:
        d_, _, t_ = fn[:-5].partition("_")
        label = d_ + "  " + t_.replace("-", ":")
        size = round(os.path.getsize(os.path.join("recordings", fn)) / 1048576, 1)
        cards += (f"<div class='card'><b>{esc(label)}</b> ({size} MB) "
                  f"<a href='/recording_file/{esc(fn)}' download>Download</a><br><br>"
                  f"<video src='/recording_file/{esc(fn)}' controls preload='none' style='width:100%;max-width:640px'></video></div>")
    clear = ("<form method='post' action='/api/recordings_clear' onsubmit=\"return confirm('Delete all recordings?')\">"
             "<button>Delete all</button></form><br>")
    return page("Screen recordings", f"<p>{len(files)} recordings (newest {MAX_RECORDINGS} are kept)</p>{clear}{cards}")


@app.route("/recording_file/<path:fname>")
@admin_only
def recording_file(fname):
    return send_from_directory("recordings", fname)


@app.route("/api/recordings_clear", methods=["POST"])
@admin_only
def recordings_clear():
    if not same_origin():
        return Response("Blocked (request came from another site)", 403)
    with REC_LOCK:
        for fn in os.listdir("recordings"):
            os.remove(os.path.join("recordings", fn))
    return redirect("/recordings")


def open_chrome():
    """Opens the app in Chrome like a real app window (no address bar, full screen, camera allowed)."""
    url = "http://localhost:5000"
    cands = [os.path.join(os.environ.get(k, ""), "Google", "Chrome", "Application", "chrome.exe")
             for k in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA")]
    chrome = next((c for c in cands if os.path.exists(c)), None) or shutil.which("chrome") or shutil.which("google-chrome")
    if chrome:
        profile = os.path.join(os.path.expanduser("~"), "face_profile")
        subprocess.Popen([chrome, f"--user-data-dir={profile}", f"--app={url}", "--start-fullscreen",
                          "--use-fake-ui-for-media-stream", "--autoplay-policy=no-user-gesture-required"])
    else:
        import webbrowser
        webbrowser.open(url)


def lan_ip():
    """This computer's Wi-Fi/LAN address, or None when it cannot be found (never a fake text)."""
    try:
        t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        t.connect(("8.8.8.8", 80))                         # no data is sent; just finds this computer's address
        ip = t.getsockname()[0]
        t.close()
        if not ip.startswith("127."):
            return ip
    except OSError:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if not ip.startswith("127."):
            return ip
    except OSError:
        pass
    return None


def start_phone_server():
    # phones need HTTPS to use their camera, so a second (secure) server runs beside the normal one
    try:
        import cryptography                                # noqa: F401
    except ImportError:
        print("Phone access needs:  python -m pip install cryptography")
        return
    ip = lan_ip()
    if ip:
        link = f"https://{ip}:{PHONE_PORT}"
        print(f"PHONE: open  {link}  (same Wi-Fi). Accept the security warning once.")
        try:
            with open("phone_link.txt", "w", encoding="utf-8") as f:
                f.write(link)
        except OSError:
            pass
    else:
        print("PHONE: no Wi-Fi/LAN address found - connect this computer to the network (phone_link.txt not changed).")
    threading.Thread(target=lambda: app.run(host="0.0.0.0", port=PHONE_PORT, ssl_context="adhoc",
                                            threaded=True, use_reloader=False, debug=False),
                     daemon=True).start()


if __name__ == "__main__":
    if port_in_use(5000):                                  # autostart + desktop icon + .vbs can all start it: only one may run
        print("Face Detective AI is already running. This second copy will close.")
        sys.exit(0)
    try:
        backup_db()
    except (OSError, sqlite3.Error) as e:
        print("Backup skipped:", e)
    if ALLOW_PHONES:
        start_phone_server()
    if AUTO_STOP_WHEN_CLOSED:
        threading.Thread(target=stopper, daemon=True).start()
    if AUTO_OPEN_BROWSER and not os.environ.get("NO_BROWSER"):
        threading.Timer(2.5, open_chrome).start()
    app.run(host="127.0.0.1", port=5000, debug=False)     # the lab computer itself
