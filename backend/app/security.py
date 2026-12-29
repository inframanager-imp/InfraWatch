import hashlib
import hmac
from datetime import datetime, timedelta

import bcrypt
import jwt
from fastapi import Depends, HTTPException, Query, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from .config import settings
from .database import get_db
from .models import User

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")
# A download carries its credential in the query string, so the header is
# optional on those routes rather than required.
oauth2_optional = OAuth2PasswordBearer(tokenUrl="/auth/login", auto_error=False)

# Long enough to survive a slow click, short enough that the URL is worthless
# by the time anyone reads it out of a log.
DOWNLOAD_TICKET_SECONDS = 60


MIN_PASSWORD_LENGTH = 12
# bcrypt reads no further than this; anything longer is an error or is
# silently cut short, depending on the version.
MAX_PASSWORD_BYTES = 72


def check_new_password(password: str) -> None:
    """Refuse a password too weak to set. Only for new ones: an existing
    shorter password still signs in until it is next changed."""
    if len(password.strip()) < MIN_PASSWORD_LENGTH:
        raise HTTPException(status_code=400,
                            detail=f"Password must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password.encode()) > MAX_PASSWORD_BYTES:
        raise HTTPException(status_code=400,
                            detail=f"Password must be at most {MAX_PASSWORD_BYTES} bytes")


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, password_hash: str) -> bool:
    # Too long to be any password set here, and newer bcrypt raises on it.
    if len(password.encode()) > MAX_PASSWORD_BYTES:
        return False
    return bcrypt.checkpw(password.encode(), password_hash.encode())


def _password_stamp(user: User) -> str:
    """Ties a token to the password it was issued under.

    Changing the password changes the stored hash and so this value, which
    ends every session signed in with the old one -- no list of live tokens
    to keep. Keyed, so the token gives away nothing about the hash.
    """
    return hmac.new(settings.jwt_secret.encode(), user.password_hash.encode(),
                    hashlib.sha256).hexdigest()[:32]


def _token_user(payload: dict, db: Session) -> User | None:
    email = payload.get("sub")
    if not email:
        return None
    user = db.query(User).filter(User.email == email).first()
    if not user or not hmac.compare_digest(str(payload.get("pw") or ""), _password_stamp(user)):
        return None
    return user


def create_access_token(user: User) -> str:
    expire = datetime.utcnow() + timedelta(minutes=settings.jwt_expire_minutes)
    payload = {"sub": user.email, "exp": expire, "pw": _password_stamp(user)}
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def get_user_from_token(token: str, db: Session) -> User | None:
    """Shared by the HTTP auth dependency and WebSocket handlers (which have
    no header-based auth, so take the token as a plain query param instead)."""
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except jwt.PyJWTError:
        return None
    # A scoped token is good for its one purpose only. Without this a
    # download ticket, which travels in a URL, would be a full sign-in.
    if payload.get("scope"):
        return None
    return _token_user(payload, db)


# The browser cannot set an Authorization header on a WebSocket, and a token
# in the URL ends up in every proxy's access log. The handshake's
# subprotocol list is the one header it can set, so the token rides there:
# the page offers [WS_AUTH_PROTOCOL, <token>] and the server picks the first.
WS_AUTH_PROTOCOL = "infrawatch.auth"


def websocket_token(websocket, query_token: str | None) -> tuple[str | None, str | None]:
    """The stream's credential and the subprotocol to accept with.

    The query-string form is still read so a page loaded before this change
    keeps working until it is refreshed; the current page never sends it.
    """
    offered = [p.strip() for p in
               (websocket.headers.get("sec-websocket-protocol") or "").split(",") if p.strip()]
    if len(offered) >= 2 and offered[0] == WS_AUTH_PROTOCOL:
        return offered[1], WS_AUTH_PROTOCOL
    return query_token, None


def create_download_ticket(user: User) -> str:
    """A credential for one file download, safe to put in a URL.

    Scoped rather than reused: an access token in a query string would be a
    full-privilege credential sitting in browser history and proxy logs for
    as long as those are kept. This one expires in a minute and is accepted
    for nothing but downloads.
    """
    expire = datetime.utcnow() + timedelta(seconds=DOWNLOAD_TICKET_SECONDS)
    payload = {"sub": user.email, "exp": expire, "scope": "download",
               "pw": _password_stamp(user)}
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def get_download_user(
    token: str | None = Depends(oauth2_optional),
    ticket: str | None = Query(None),
    db: Session = Depends(get_db),
) -> User:
    """The usual bearer token, or a download ticket in the query string."""
    if token:
        user = get_user_from_token(token, db)
        if user:
            return user
    if ticket:
        try:
            payload = jwt.decode(ticket, settings.jwt_secret,
                                 algorithms=[settings.jwt_algorithm])
        except jwt.PyJWTError:
            payload = None
        # The scope check is the point of the whole arrangement: an ordinary
        # access token must not be usable here, because this is the one place
        # a credential is accepted from somewhere it leaks out of.
        if payload and payload.get("scope") == "download":
            user = _token_user(payload, db)
            if user:
                return user
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)) -> User:
    user = get_user_from_token(token, db)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_admin(user: User = Depends(get_current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin access required")
    return user
