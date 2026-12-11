"""itrola Susu & Credit Union API: phone + PIN login, admin approvals, susu circles, loans, dividends, messages.
Run: SECRET=change-me uvicorn main:app --reload"""
import os, re, math, time, sqlite3, hashlib, hmac, secrets, urllib.parse, urllib.request
import jwt
from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel, Field

DB = os.getenv("DB", "union.db")
KEY = os.getenv("SECRET") or secrets.token_hex(32)  # set SECRET so logins survive restarts
RATE, LIMIT_X, LATE, MO = 0.05, 3, 0.02, 30 * 86400
app = FastAPI(title="itrola Susu & Credit Union")

def con():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

def q(sql, a=()):
    with con() as c: return c.execute(sql, a).fetchall()

def one(sql, a=()):
    r = q(sql, a); return r[0] if r else None

def run(sql, a=()):
    with con() as c: return c.execute(sql, a).lastrowid

with con() as c:
    c.executescript("""
    create table if not exists users(id integer primary key, name text, phone text unique, salt text, pin text, role text default 'member', tries integer default 0, locked_until real default 0, ts real);
    create table if not exists tx(id integer primary key, uid int, kind text, amt real, status text default 'pending', reason text, ref int, months int, due real, due_at real, by int, ts real);
    create table if not exists circles(id integer primary key, name text, amount real, freq text, by int, round int default 0, ts real);
    create table if not exists cm(cid int, uid int, pos int, unique(cid, uid));
    create table if not exists cc(cid int, round int, uid int, ts real, unique(cid, round, uid));
    create table if not exists payouts(cid int, round int, uid int, total real, ts real);
    create table if not exists messages(id integer primary key, frm int, to_uid int, text text, ts real);""")

# ---------- auth ----------
def norm(p):  # 024 123 4567 -> +233241234567
    d = re.sub(r"\D", "", p)
    return "+" + d if d.startswith("233") else "+233" + d.lstrip("0") if len(d) <= 10 else "+" + d

def hpin(pin, salt): return hashlib.pbkdf2_hmac("sha256", pin.encode(), bytes.fromhex(salt), 200_000).hex()

class Cred(BaseModel):
    phone: str = Field(min_length=9, max_length=15)
    pin: str = Field(pattern=r"^\d{4,6}$")

class Signup(Cred):
    name: str = Field(min_length=2, max_length=80)

def token(uid): return jwt.encode({"sub": str(uid), "exp": time.time() + 7 * 86400}, KEY, "HS256")

def me(authorization: str = Header("")):
    try:
        uid = int(jwt.decode(authorization.removeprefix("Bearer "), KEY, ["HS256"])["sub"])
    except Exception:
        raise HTTPException(401, "Please log in")
    u = one("select * from users where id=?", (uid,))
    if not u: raise HTTPException(401, "Please log in")
    return u

def admin(authorization: str = Header("")):
    u = me(authorization)
    if u["role"] != "admin": raise HTTPException(403, "Admins only")
    return u

@app.post("/signup")
def signup(b: Signup):
    if one("select 1 from users where phone=?", (norm(b.phone),)): raise HTTPException(409, "Phone already registered")
    salt = secrets.token_hex(16)
    role = "admin" if not one("select 1 from users") else "member"  # first sign-up becomes admin
    uid = run("insert into users(name,phone,salt,pin,role,ts) values(?,?,?,?,?,?)", (b.name, norm(b.phone), salt, hpin(b.pin, salt), role, time.time()))
    return {"token": token(uid), "role": role}

@app.post("/login")
def login(b: Cred):
    u = one("select * from users where phone=?", (norm(b.phone),))
    if u and u["locked_until"] > time.time(): raise HTTPException(429, "Too many tries. Try again in 15 minutes")
    if not u or not hmac.compare_digest(hpin(b.pin, u["salt"]), u["pin"]):
        if u:
            n = u["tries"] + 1
            run("update users set tries=?, locked_until=? where id=?", (0 if n >= 5 else n, time.time() + 900 if n >= 5 else 0, u["id"]))
        raise HTTPException(401, "Wrong phone or PIN")
    run("update users set tries=0 where id=?", (u["id"],))
    return {"token": token(u["id"]), "role": u["role"]}

@app.post("/members/{uid}/role")  # admin promotes a treasurer
def set_role(uid: int, role: str, authorization: str = Header("")):
    admin(authorization)
    if role not in ("member", "admin"): raise HTTPException(400, "role must be member or admin")
    run("update users set role=? where id=?", (role, uid)); return {"ok": True}

@app.get("/members")
def members(authorization: str = Header("")):
    me(authorization); return [dict(r) for r in q("select id,name,role,ts from users")]

# ---------- money ----------
def s(sql, a=()): return one(sql, a)[0] or 0
def total(kind, uid=None):
    return s("select coalesce(sum(amt),0) from tx where kind=? and status='approved'" + (" and uid=?" if uid else ""), (kind, uid) if uid else (kind,))
def bal(uid): return total("deposit", uid) + total("dividend", uid) - total("withdrawal", uid)
def pool(): return total("deposit") - total("withdrawal") - total("loan") + total("repayment")
def owed(l):
    late = time.time() - l["due_at"]
    fee = round(l["due"] * LATE * math.ceil(late / MO), 2) if late > 0 else 0
    return round(l["due"] + fee - s("select coalesce(sum(amt),0) from tx where kind='repayment' and status='approved' and ref=?", (l["id"],)), 2)
def active_loan(uid):
    for l in q("select * from tx where uid=? and kind='loan' and status='approved'", (uid,)):
        if owed(l) > 0.005: return l
def avail_div():
    ints = sum(max(0, s("select coalesce(sum(amt),0) from tx where kind='repayment' and status='approved' and ref=?", (l["id"],)) - l["amt"]) for l in q("select * from tx where kind='loan' and status='approved'"))
    return round(ints - total("dividend"), 2)

@app.get("/wallet")
def wallet(authorization: str = Header("")):
    u = me(authorization); l = active_loan(u["id"])
    pend_wd = s("select coalesce(sum(amt),0) from tx where uid=? and kind='withdrawal' and status='pending'", (u["id"],))
    return {"balance": bal(u["id"]), "available": bal(u["id"]) - pend_wd, "pool": pool(),
            "loan": l and {"id": l["id"], "borrowed": l["amt"], "owed": owed(l), "pay_by": l["due_at"]}, "loan_limit": LIMIT_X * bal(u["id"])}

class Req(BaseModel):
    kind: str = Field(pattern="^(deposit|withdrawal|loan|repayment)$")
    amount: float = Field(gt=0, le=1_000_000)
    months: int = 3

@app.post("/requests")
def request(b: Req, authorization: str = Header("")):
    u = me(authorization); uid = u["id"]; x = round(b.amount, 2)
    if one("select 1 from tx where uid=? and kind=? and status='pending'", (uid, b.kind)): raise HTTPException(409, f"You already have a {b.kind} waiting")
    ref = None
    if b.kind == "withdrawal" and x > bal(uid): raise HTTPException(400, "More than your balance")
    if b.kind == "loan":
        if active_loan(uid): raise HTTPException(400, "Repay your current loan first")
        if x > LIMIT_X * bal(uid): raise HTTPException(400, f"Limit is {LIMIT_X}x your savings")
        if x > pool(): raise HTTPException(400, "The pool can't cover that yet")
        if b.months not in (3, 6, 12): raise HTTPException(400, "months must be 3, 6 or 12")
    if b.kind == "repayment":
        l = active_loan(uid)
        if not l or x > owed(l) + 0.005: raise HTTPException(400, "Amount must be up to what you owe")
        ref = l["id"]
    return {"id": run("insert into tx(uid,kind,amt,ref,months,ts) values(?,?,?,?,?,?)", (uid, b.kind, x, ref, b.months, time.time()))}

@app.get("/requests")
def my_requests(authorization: str = Header("")):
    u = me(authorization); return [dict(r) for r in q("select * from tx where uid=? order by ts desc", (u["id"],))]

@app.get("/admin/pending")
def pending(authorization: str = Header("")):
    admin(authorization)
    return {"pool": pool(), "available_dividend": avail_div(),
            "requests": [dict(r) for r in q("select t.*,u.name from tx t join users u on u.id=t.uid where status='pending' order by ts")]}

class Decision(BaseModel):
    approve: bool
    reason: str = Field("", max_length=120)

@app.post("/admin/requests/{rid}/decide")
def decide(rid: int, b: Decision, authorization: str = Header("")):
    a = admin(authorization); r = one("select * from tx where id=? and status='pending'", (rid,))
    if not r: raise HTTPException(404, "Request not found or already decided")
    if b.approve and r["kind"] in ("withdrawal", "loan") and r["amt"] > pool(): raise HTTPException(400, "The pool can't cover this yet")
    if b.approve and r["kind"] == "withdrawal" and r["amt"] > bal(r["uid"]): raise HTTPException(400, "Member balance too low")
    due = due_at = None
    if b.approve and r["kind"] == "loan": due, due_at = round(r["amt"] * (1 + RATE), 2), time.time() + r["months"] * MO
    run("update tx set status=?, reason=?, by=?, due=?, due_at=? where id=?", ("approved" if b.approve else "declined", None if b.approve else b.reason, a["id"], due, due_at, rid))
    return {"ok": True}

class Div(BaseModel):
    amount: float = Field(gt=0)

@app.post("/admin/dividends")
def dividend(b: Div, authorization: str = Header("")):
    a = admin(authorization); x = round(b.amount, 2)
    if x > avail_div() + 1e-9: raise HTTPException(400, f"Only {avail_div()} interest is available")
    bs = [(u["id"], bal(u["id"])) for u in q("select id from users")]; bs = [t for t in bs if t[1] > 0]; tot = sum(v for _, v in bs)
    if not tot: raise HTTPException(400, "No savings to share with")
    for uid, v in bs:
        run("insert into tx(uid,kind,amt,status,by,ts) values(?,?,?,?,?,?)", (uid, "dividend", round(x * v / tot, 2), "approved", a["id"], time.time()))
    return {"ok": True}

# ---------- susu circles ----------
class Circle(BaseModel):
    name: str = Field(min_length=2, max_length=60)
    amount: float = Field(gt=0)
    freq: str = Field(pattern="^(weekly|fortnightly|monthly)$")

def circle_view(c):
    ms = q("select uid from cm where cid=? order by pos", (c["id"],)); n = len(ms)
    paid = [r["uid"] for r in q("select uid from cc where cid=? and round=?", (c["id"], c["round"]))]
    return {**dict(c), "members": [m["uid"] for m in ms], "receiver": ms[c["round"] % n]["uid"] if n else None, "paid": paid, "pot": c["amount"] * n}

@app.post("/circles")
def new_circle(b: Circle, authorization: str = Header("")):
    u = me(authorization); cid = run("insert into circles(name,amount,freq,by,ts) values(?,?,?,?,?)", (b.name, b.amount, b.freq, u["id"], time.time()))
    run("insert into cm values(?,?,0)", (cid, u["id"])); return {"id": cid}

@app.get("/circles")
def circles(authorization: str = Header("")):
    me(authorization); return [circle_view(c) for c in q("select * from circles order by ts desc")]

@app.post("/circles/{cid}/join")
def join(cid: int, authorization: str = Header("")):
    u = me(authorization)
    if not one("select 1 from circles where id=?", (cid,)): raise HTTPException(404, "No such circle")
    run("insert or ignore into cm values(?,?,?)", (cid, u["id"], s("select count(*) from cm where cid=?", (cid,)))); return {"ok": True}

@app.post("/circles/{cid}/pay")
def pay(cid: int, authorization: str = Header("")):
    u = me(authorization); c = one("select * from circles where id=?", (cid,))
    if not c or not one("select 1 from cm where cid=? and uid=?", (cid, u["id"])): raise HTTPException(403, "Join the circle first")
    run("insert or ignore into cc values(?,?,?,?)", (cid, c["round"], u["id"], time.time())); return {"ok": True}

@app.post("/circles/{cid}/payout")
def payout(cid: int, authorization: str = Header("")):
    u = me(authorization); v = circle_view(one("select * from circles where id=?", (cid,)))
    if v["by"] != u["id"] and u["role"] != "admin": raise HTTPException(403, "Only the circle creator or an admin")
    if len(v["paid"]) < len(v["members"]): raise HTTPException(400, "Not everyone has paid yet")
    run("insert into payouts values(?,?,?,?,?)", (cid, v["round"], v["receiver"], v["pot"], time.time()))
    run("update circles set round=round+1 where id=?", (cid,)); return {"paid_to": v["receiver"], "total": v["pot"]}

# ---------- messages ----------
class Msg(BaseModel):
    to: int | None = None  # null = everyone
    text: str = Field(min_length=1, max_length=500)

@app.post("/messages")
def send(b: Msg, authorization: str = Header("")):
    u = me(authorization); return {"id": run("insert into messages(frm,to_uid,text,ts) values(?,?,?,?)", (u["id"], b.to, b.text, time.time()))}

@app.get("/messages")
def inbox(with_: int | None = None, authorization: str = Header("")):
    u = me(authorization)
    if with_ is None: rows = q("select * from messages where to_uid is null order by ts")
    else: rows = q("select * from messages where (frm=? and to_uid=?) or (frm=? and to_uid=?) order by ts", (u["id"], with_, with_, u["id"]))
    return [dict(r) for r in rows]

# ---------- PIN reset by SMS code ----------
run("create table if not exists otp(phone text primary key, code text, exp real, tries int, ts real)")

def sms(to, text):
    u, k = os.getenv("AT_USERNAME"), os.getenv("AT_API_KEY")  # Africa's Talking
    if not (u and k): print(f"[DEV SMS to {to}] {text}"); return
    f = {"username": u, "to": to, "message": text}
    if os.getenv("AT_SENDER"): f["from"] = os.getenv("AT_SENDER")
    r = urllib.request.Request(os.getenv("AT_URL", "https://api.africastalking.com/version1/messaging"), urllib.parse.urlencode(f).encode(), {"apiKey": k, "Accept": "application/json"})
    try: urllib.request.urlopen(r, timeout=10)
    except Exception as e: print("SMS failed:", e)

def chash(code): return hashlib.sha256((code + KEY).encode()).hexdigest()

class Phone(BaseModel):
    phone: str = Field(min_length=9, max_length=15)

@app.post("/forgot")
def forgot(b: Phone):
    p = norm(b.phone); o = one("select ts from otp where phone=?", (p,))
    if one("select 1 from users where phone=?", (p,)) and not (o and time.time() - o["ts"] < 60):
        code = f"{secrets.randbelow(10**6):06d}"
        run("insert or replace into otp values(?,?,?,0,?)", (p, chash(code), time.time() + 600, time.time()))
        sms(p, f"Your itrola Union code is {code}. It expires in 10 minutes.")
    return {"ok": True}  # same answer whether or not the number exists

class Reset(Cred):
    code: str = Field(pattern=r"^\d{6}$")

@app.post("/reset")
def reset(b: Reset):
    p = norm(b.phone); o = one("select * from otp where phone=?", (p,))
    if not o or o["exp"] < time.time() or o["tries"] >= 5: raise HTTPException(400, "Code expired. Ask for a new one")
    if not hmac.compare_digest(chash(b.code), o["code"]):
        run("update otp set tries=tries+1 where phone=?", (p,)); raise HTTPException(400, "Wrong code")
    salt = secrets.token_hex(16)
    run("update users set salt=?, pin=?, tries=0, locked_until=0 where phone=?", (salt, hpin(b.pin, salt), p))
    run("delete from otp where phone=?", (p,)); return {"ok": True}

@app.get("/me")
def whoami(authorization: str = Header("")):
    u = me(authorization); return {k: u[k] for k in ("id", "name", "phone", "role")}

from fastapi.staticfiles import StaticFiles  # keep last: serves the app screens
app.mount("/", StaticFiles(directory=os.path.join(os.path.dirname(os.path.abspath(__file__)), "static"), html=True))
