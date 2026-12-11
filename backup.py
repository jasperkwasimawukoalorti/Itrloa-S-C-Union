"""Safe copy of the database (works while the app runs). Keeps the newest 30."""
import os, sqlite3, time, glob
db = os.getenv("DB", "union.db"); d = os.path.join(os.path.dirname(os.path.abspath(db)), "backups"); os.makedirs(d, exist_ok=True)
out = os.path.join(d, time.strftime("union-%Y%m%d-%H%M.db"))
src, dst = sqlite3.connect(db), sqlite3.connect(out); src.backup(dst); dst.close(); src.close()
for old in sorted(glob.glob(os.path.join(d, "union-*.db")))[:-30]: os.remove(old)
print("saved", out)
