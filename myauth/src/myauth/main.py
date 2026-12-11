from src.myauth.models import User, RefreshToken, TokenBlocklist
from src.myauth.database import Base, engine, SessionLocal
from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
from src.myauth.schema import UserProfile
from src.myauth.models import User
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from datetime import datetime, timedelta, date
from src.myauth.auth import (
    REFRESH_TOKEN_EXPIRE_DAYS,
    decode_token,
    create_token,
    create_refresh_token,
    hash_refresh_token,
    hash_password,
    verify_password,
)

app = FastAPI()

# Base.metadata.create_all(bind=engine)

security = HTTPBearer()

def get_db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()

def get_current_user(credentials : HTTPAuthorizationCredentials = Depends(security), db: Session = Depends(get_db)):
    if not credentials:
        raise HTTPException(status_code=401, detail="Credentials not found.")
    token = credentials.credentials
    payload = decode_token(token=token)
    jti = payload.get("jti")
    if jti and isinstance(db, Session):
        blocklisted = db.query(TokenBlocklist).filter(TokenBlocklist.jti == jti).first()
        if blocklisted:
            raise HTTPException(status_code=401, detail="Token has been revoked.")
    username = payload.get("sub")
    if not username:
        raise HTTPException(status_code=401, detail="Not valid credentials.")
    return username


@app.get("/")
def get_status():
    return {"msg":"OK", "date": date.today().isoformat()}

@app.api_route("/register", methods=["POST"])
def register_user(username:str, password:str, email:str, db:Session = Depends(get_db)):
    hashed_password = hash_password(password)
    user = User(username = username, hashed_password = hashed_password, email = email)
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="username already exists")
    return {"msg":"user registered successfully !!"}

@app.api_route("/login", methods=["POST"])
def login_user(username:str, password:str, db:Session = Depends(get_db)):
    user = db.query(User).filter(User.username == username).first()
    if not user:
        raise HTTPException(status_code=401, detail="user not found")
    if not verify_password(password, user.hashed_password):
        raise HTTPException(status_code=401, detail="incorrect password")
    access_token = create_token({"sub":user.username})
    refresh_token = create_refresh_token({"sub":user.username})
    refresh_payload = decode_token(token=refresh_token)
    db.add(RefreshToken(
        username=user.username,
        token_hash=hash_refresh_token(refresh_token),
        family_id=refresh_payload["family"],
        jti=refresh_payload["jti"],
        expires_at=datetime.utcfromtimestamp(refresh_payload["exp"]),
        revoked=False,
    ))
    db.commit()
    return {"msg":"login successful", "access_token":access_token, "refresh_token":refresh_token}

@app.api_route("/refresh", methods=["POST"])
def refresh_access_token(refresh_token:str, db:Session = Depends(get_db)):
    token_hash = hash_refresh_token(refresh_token)
    stored = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
    if not stored or stored.expires_at < datetime.utcnow():
        raise HTTPException(status_code=401, detail="invalid or expired refresh token")
    if stored.revoked:
        db.query(RefreshToken).filter(RefreshToken.family_id == stored.family_id).update({"revoked": True})
        db.commit()
        raise HTTPException(status_code=401, detail="refresh token replay detected")
    stored.revoked = True
    family_id = stored.family_id
    new_access_token = create_token({"sub":stored.username})
    new_refresh_token = create_token(
        {"sub":stored.username, "family":family_id},
        expiry_time=timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS),
    )
    new_refresh_payload = decode_token(token=new_refresh_token)
    db.add(RefreshToken(
        username=stored.username,
        token_hash=hash_refresh_token(new_refresh_token),
        family_id=family_id,
        jti=new_refresh_payload["jti"],
        expires_at=datetime.utcfromtimestamp(new_refresh_payload["exp"]),
        revoked=False,
    ))
    db.commit()
    return {"msg":"token refreshed", "access_token":new_access_token, "refresh_token":new_refresh_token}

@app.api_route("/logout", methods=["POST"])
def logout_user(refresh_token:str, username:str = Depends(get_current_user), credentials:HTTPAuthorizationCredentials = Depends(security), db:Session = Depends(get_db)):
    token_hash = hash_refresh_token(refresh_token)
    stored = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
    if stored:
        stored.revoked = True
    payload = decode_token(token=credentials.credentials)
    jti = payload.get("jti")
    if jti:
        blocklisted = db.query(TokenBlocklist).filter(TokenBlocklist.jti == jti).first()
        if not blocklisted:
            db.add(TokenBlocklist(jti=jti, expires_at=datetime.utcfromtimestamp(payload["exp"])))
    db.commit()
    return {"msg":"logout successful"}

@app.get("/profile", response_model=UserProfile)
def get_profile(username : str = Depends(get_current_user), db:Session = Depends(get_db)):
    user = db.query(User).filter(User.username == username).first()
    if user:
        return user
    else:
        raise HTTPException(status_code=400, detail="details not found.")
    

