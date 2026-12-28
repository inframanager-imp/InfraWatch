from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from .. import schemas, throttle
from ..database import get_db
from ..models import User
from ..security import (create_access_token, create_download_ticket,
                        get_current_user, verify_password)

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=schemas.Token)
def login(request: Request, form: OAuth2PasswordRequestForm = Depends(),
          db: Session = Depends(get_db)):
    # Checked before any password work: a throttled caller does no bcrypt and
    # a correct guess cannot slip through mid-cooldown. Counted per account
    # and per caller address -- see throttle.py for what each window stops.
    address = throttle.client_address(request)
    wait = throttle.retry_after(form.username, address)
    if wait:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed sign-in attempts. Try again later.",
            headers={"Retry-After": str(wait)},
        )

    user = db.query(User).filter(User.email == form.username).first()
    if not user or not verify_password(form.password, user.password_hash):
        # Record against the email that was tried, whether or not it exists, so
        # guessing a real account's password is what the window counts.
        throttle.record_failure(form.username, address)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    # A correct sign-in wipes the account's failure history.
    throttle.clear(form.username, address)
    # Recorded on the credential check, not on every authenticated request --
    # this is "last signed in", not "last seen".
    user.last_login_at = datetime.utcnow()
    db.commit()

    token = create_access_token(subject=user.email)
    return schemas.Token(access_token=token)


@router.post("/download-ticket")
def download_ticket(current_user: User = Depends(get_current_user)):
    """A one-minute credential so a file download can authenticate itself."""
    return {"ticket": create_download_ticket(subject=current_user.email)}


@router.get("/me", response_model=schemas.UserOut)
def me(current_user: User = Depends(get_current_user)):
    return current_user
