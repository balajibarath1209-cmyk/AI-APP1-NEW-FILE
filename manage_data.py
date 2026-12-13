"""
Face Detective AI - data manager (run it in the VS Code terminal)
    python manage_data.py
Shows / deletes registered students, single face samples and visit rows.
A backup copy is made BEFORE every change (folder: backups\\manual_...).
CLOSE the Face Detective AI app first.
"""
import csv, math, os, shutil, socket, sqlite3, struct, sys
from datetime import datetime

os.chdir(os.path.dirname(os.path.abspath(__file__)))
DB, CSV = "faces.db", "visits.csv"


def app_running():
    s = socket.socket(); s.settimeout(0.5)
    try:
        return s.connect_ex(("127.0.0.1", 5000)) == 0
    finally:
        s.close()


def backup():
    d = os.path.join("backups", "manual_" + datetime.now().strftime("%Y%m%d_%H%M%S"))
    os.makedirs(d, exist_ok=True)
    for f in (DB, CSV):
        if os.path.exists(f):
            shutil.copy2(f, d)
    print("  Backup saved in:", d)


def connect():
    c = sqlite3.connect(DB)
    c.execute("PRAGMA foreign_keys = ON")
    c.row_factory = sqlite3.Row
    return c


def list_students():
    c = connect()
    rows = c.execute("SELECT s.id, s.name, s.reg_no, s.dept, s.role, COUNT(f.id) n "
                     "FROM students s LEFT JOIN face_samples f ON f.student_id=s.id GROUP BY s.id ORDER BY s.id").fetchall()
    print("\n  ID | NAME | REG NO | DEPT | ROLE | FACE SAMPLES")
    for r in rows:
        print(f"  {r['id']:>2} | {r['name']} | {r['reg_no']} | {r['dept']} | {r['role']} | {r['n']}")
    c.close()


def list_samples(sid):
    c = connect()
    rows = c.execute("SELECT id, descriptor FROM face_samples WHERE student_id=? ORDER BY id", (sid,)).fetchall()
    if not rows:
        print("  No samples for that ID"); return
    ds = {r["id"]: struct.unpack("<128f", r["descriptor"]) for r in rows}
    dist = lambda a, b: math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))
    print("\n  SAMPLE ID | typical distance to this person's other samples (about 0.3-0.4 is normal; 0.6+ = looks like a different face)")
    for i, d in ds.items():
        o = sorted(dist(d, e) for j, e in ds.items() if j != i)
        print(f"  {i:>9} | {o[len(o)//2]:.2f}" if o else f"  {i:>9} | (only one sample)")
    c.close()


def delete_student(sid):
    c = connect()
    r = c.execute("SELECT name, photo FROM students WHERE id=?", (sid,)).fetchone()
    if not r:
        print("  No such ID"); return
    if input(f"  Delete {r['name']} and ALL face data? (type YES): ").strip() != "YES":
        print("  Cancelled"); return
    backup()
    c.execute("DELETE FROM face_samples WHERE student_id=?", (sid,))
    c.execute("DELETE FROM students WHERE id=?", (sid,))
    c.commit(); c.close()
    if r["photo"]:
        p = os.path.join("photos", os.path.basename(r["photo"]))
        if os.path.exists(p):
            os.remove(p)
    print("  Deleted. (Their visit rows stay in visits.csv - use option 5 to remove them too.)")


def delete_sample(fid):
    c = connect()
    r = c.execute("SELECT student_id FROM face_samples WHERE id=?", (fid,)).fetchone()
    if not r:
        print("  No such sample ID"); return
    left = c.execute("SELECT COUNT(*) FROM face_samples WHERE student_id=?", (r["student_id"],)).fetchone()[0]
    if left <= 1:
        print("  That is the person's last sample - delete the student instead (option 3)."); return
    if input(f"  Delete sample {fid}? (type YES): ").strip() != "YES":
        print("  Cancelled"); return
    backup()
    c.execute("DELETE FROM face_samples WHERE id=?", (fid,))
    c.commit(); c.close()
    print("  Deleted.")


def delete_visits(reg):
    if not os.path.exists(CSV):
        print("  No visits.csv"); return
    raw = open(CSV, "rb").read()
    bom = raw.startswith(b"\xef\xbb\xbf")
    rows = list(csv.reader(raw.decode("utf-8-sig").splitlines()))
    head, body = rows[0], rows[1:]
    keep = [r for r in body if len(r) < 2 or r[1].strip().lower() != reg.strip().lower()]
    gone = len(body) - len(keep)
    print(f"  {gone} visit row(s) for {reg} found")
    if not gone or input("  Remove them? (type YES): ").strip() != "YES":
        print("  Nothing changed"); return
    backup()
    with open(CSV, "w", newline="", encoding="utf-8-sig" if bom else "utf-8") as f:
        w = csv.writer(f, lineterminator="\r\n")
        w.writerow(head); w.writerows(keep)
    print("  Done.")


def change_regno(sid):
    c = connect()
    r = c.execute("SELECT name, reg_no FROM students WHERE id=?", (sid,)).fetchone()
    if not r:
        print("  No such ID"); return
    new = input(f"  New Register No for {r['name']} (now {r['reg_no']}): ").strip().upper()
    if not new:
        print("  Cancelled"); return
    o = c.execute("SELECT name FROM students WHERE reg_no=? AND id<>?", (new, sid)).fetchone()
    if o:
        print(f"  {new} is already used by {o['name']} - delete that duplicate first (option 3)."); return
    backup()
    c.execute("UPDATE students SET reg_no=? WHERE id=?", (new, sid))
    c.commit(); c.close()
    if os.path.exists(CSV):                                # keep old visit rows in step
        raw = open(CSV, "rb").read()
        bom = raw.startswith(b"\xef\xbb\xbf")
        rows = list(csv.reader(raw.decode("utf-8-sig").splitlines()))
        for row in rows[1:]:
            if len(row) > 1 and row[0].strip().lower() == r["name"].strip().lower():
                row[1] = new
        with open(CSV, "w", newline="", encoding="utf-8-sig" if bom else "utf-8") as f:
            csv.writer(f, lineterminator="\r\n").writerows(rows)
    print("  Register No changed.")


MENU = """
  ===== Face Detective AI - data manager =====
  1  Show registered students
  2  Show face samples of one student (find a wrong one)
  3  Delete one student (all face data + photo)
  4  Delete ONE face sample
  5  Delete visit rows of one Register No
  6  CHANGE the Register No of one student
  0  Exit
"""

if __name__ == "__main__":
    if not os.path.exists(DB):
        sys.exit("faces.db not found - run this file inside the project folder.")
    if app_running():
        sys.exit("The app is running. Close Face Detective AI first, then run this again.")
    while True:
        print(MENU)
        k = input("  Choose: ").strip()
        try:
            if k == "1": list_students()
            elif k == "2": list_students(); list_samples(int(input("  Student ID: ")))
            elif k == "3": list_students(); delete_student(int(input("  Student ID to delete: ")))
            elif k == "4": list_students(); sid = int(input("  Student ID: ")); list_samples(sid); delete_sample(int(input("  Sample ID to delete: ")))
            elif k == "5": delete_visits(input("  Register No (example 2024CSC044): "))
            elif k == "6": list_students(); change_regno(int(input("  Student ID: ")))
            elif k == "0": break
        except ValueError:
            print("  Please type a number.")
