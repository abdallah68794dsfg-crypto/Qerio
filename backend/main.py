import os, sqlite3, secrets, hashlib
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, Field
import jwt

DB_PATH = os.getenv("DATABASE_PATH", "qureo.db")
JWT_SECRET = os.getenv("JWT_SECRET", "CHANGE_THIS_SECRET_BEFORE_DEPLOY")
ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "").lower()
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
app = FastAPI(title="QUREO API", version="1.0.0")
bearer = HTTPBearer(auto_error=False)

def db():
    c = sqlite3.connect(DB_PATH); c.row_factory = sqlite3.Row; return c
def now(): return datetime.now(timezone.utc).isoformat()
def hash_password(password):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 240000).hex()
    return salt + "$" + digest
def verify_password(password, stored):
    try:
        salt, expected = stored.split("$", 1)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 240000).hex()
        return secrets.compare_digest(actual, expected)
    except ValueError: return False
def init_db():
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,is_admin INTEGER NOT NULL DEFAULT 0,points INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL)")
        c.execute("CREATE TABLE IF NOT EXISTS codes(code TEXT PRIMARY KEY,points INTEGER NOT NULL,max_uses INTEGER NOT NULL,used_count INTEGER NOT NULL DEFAULT 0,expires_at TEXT NOT NULL,created_by INTEGER NOT NULL,created_at TEXT NOT NULL)")
        c.execute("CREATE TABLE IF NOT EXISTS redemptions(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,code TEXT NOT NULL,redeemed_at TEXT NOT NULL,UNIQUE(user_id,code))")
        if ADMIN_EMAIL and ADMIN_PASSWORD and not c.execute("SELECT id FROM users WHERE email=?", (ADMIN_EMAIL,)).fetchone():
            c.execute("INSERT INTO users(email,password_hash,is_admin,created_at) VALUES(?,?,1,?)", (ADMIN_EMAIL,hash_password(ADMIN_PASSWORD),now()))
def token_for(user):
    return jwt.encode({"sub":str(user["id"]),"exp":datetime.now(timezone.utc)+timedelta(days=7)},JWT_SECRET,algorithm="HS256")
def current_user(credentials: HTTPAuthorizationCredentials = Depends(bearer)):
    if not credentials: raise HTTPException(401,"يلزم تسجيل الدخول")
    try: uid=int(jwt.decode(credentials.credentials,JWT_SECRET,algorithms=["HS256"])["sub"])
    except Exception: raise HTTPException(401,"جلسة غير صالحة")
    with db() as c: user=c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not user: raise HTTPException(401,"الحساب غير موجود")
    return user
def admin_user(user=Depends(current_user)):
    if not user["is_admin"]: raise HTTPException(403,"هذه الميزة للأدمن فقط")
    return user

class RegisterBody(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8,max_length=128)
class LoginBody(BaseModel):
    email: EmailStr
    password: str
class RedeemBody(BaseModel):
    code: str = Field(min_length=3,max_length=64)
class CreateCodeBody(BaseModel):
    points: int = Field(ge=1,le=100000)
    max_uses: int = Field(ge=1,le=100000)
    hours: int = Field(ge=1,le=8760)

@app.on_event("startup")
def startup():
    if JWT_SECRET == "CHANGE_THIS_SECRET_BEFORE_DEPLOY": print("WARNING: configure JWT_SECRET")
    init_db()
@app.get("/")
def health(): return {"app":"QUREO API","status":"online"}
@app.post("/auth/register")
def register(body:RegisterBody):
    with db() as c:
        try: c.execute("INSERT INTO users(email,password_hash,created_at) VALUES(?,?,?)",(body.email.lower(),hash_password(body.password),now()))
        except sqlite3.IntegrityError: raise HTTPException(409,"البريد مسجل بالفعل")
        user=c.execute("SELECT * FROM users WHERE email=?",(body.email.lower(),)).fetchone()
    return {"access_token":token_for(user),"token_type":"bearer","is_admin":False,"email":user["email"],"points":user["points"]}
@app.post("/auth/login")
def login(body:LoginBody):
    with db() as c: user=c.execute("SELECT * FROM users WHERE email=?",(body.email.lower(),)).fetchone()
    if not user or not verify_password(body.password,user["password_hash"]): raise HTTPException(401,"بيانات الدخول غير صحيحة")
    return {"access_token":token_for(user),"token_type":"bearer","is_admin":bool(user["is_admin"]),"email":user["email"],"points":user["points"]}
@app.get("/me")
def me(user=Depends(current_user)): return {"email":user["email"],"is_admin":bool(user["is_admin"]),"points":user["points"]}
@app.post("/redeem")
def redeem(body:RedeemBody,user=Depends(current_user)):
    code=body.code.strip().upper()
    with db() as c:
        item=c.execute("SELECT * FROM codes WHERE code=?",(code,)).fetchone()
        if not item: raise HTTPException(404,"الكود غير صحيح")
        if datetime.fromisoformat(item["expires_at"]) <= datetime.now(timezone.utc): raise HTTPException(410,"انتهت صلاحية الكود")
        if item["used_count"] >= item["max_uses"]: raise HTTPException(409,"اكتمل عدد استخدامات الكود")
        try: c.execute("INSERT INTO redemptions(user_id,code,redeemed_at) VALUES(?,?,?)",(user["id"],code,now()))
        except sqlite3.IntegrityError: raise HTTPException(409,"سبق لك استخدام هذا الكود")
        c.execute("UPDATE codes SET used_count=used_count+1 WHERE code=?",(code,))
        c.execute("UPDATE users SET points=points+? WHERE id=?",(item["points"],user["id"]))
        points=c.execute("SELECT points FROM users WHERE id=?",(user["id"],)).fetchone()["points"]
    return {"message":"تم تفعيل الكود بنجاح","added_points":item["points"],"points":points}
@app.post("/admin/codes")
def create_code(body:CreateCodeBody,user=Depends(admin_user)):
    code="QUR-"+secrets.token_hex(5).upper()
    expires=(datetime.now(timezone.utc)+timedelta(hours=body.hours)).isoformat()
    with db() as c: c.execute("INSERT INTO codes(code,points,max_uses,expires_at,created_by,created_at) VALUES(?,?,?,?,?,?)",(code,body.points,body.max_uses,expires,user["id"],now()))
    return {"code":code,"points":body.points,"max_uses":body.max_uses,"expires_at":expires}
@app.get("/admin/codes")
def list_codes(user=Depends(admin_user)):
    with db() as c: rows=c.execute("SELECT code,points,max_uses,used_count,expires_at FROM codes ORDER BY created_at DESC LIMIT 100").fetchall()
    return [dict(x) for x in rows]
@app.get("/admin/users")
def list_users(user=Depends(admin_user)):
    with db() as c: rows=c.execute("SELECT id,email,is_admin,points,created_at FROM users ORDER BY id DESC LIMIT 200").fetchall()
    return [dict(x) for x in rows]
