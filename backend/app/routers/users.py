from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import schemas
from ..audit import log_action
from ..database import get_db
from ..models import AwsLogAccount, User, UserAwsLogAccess, UserVMAccess, VM
from ..security import check_new_password, hash_password, require_admin

router = APIRouter(prefix="/users", tags=["users"])


def _user_out(user: User) -> schemas.UserOut:
    out = schemas.UserOut.model_validate(user)
    out.vm_ids = [a.vm_id for a in user.vm_access]
    out.vm_namespaces = {a.vm_id: a.pod_namespaces.split(",") for a in user.vm_access if a.pod_namespaces}
    out.aws_account_ids = [a.account_id for a in user.aws_log_access]
    return out


def _grant_vms(db: Session, user: User, vm_ids: list[str], namespaces: dict[str, list[str]]) -> None:
    for vm_id in dict.fromkeys(vm_ids):
        if db.query(VM.id).filter(VM.id == vm_id).first():
            db.add(UserVMAccess(user_id=user.id, vm_id=vm_id,
                                pod_namespaces=",".join(sorted(set(namespaces.get(vm_id, []))))))


@router.get("", response_model=list[schemas.UserOut])
def list_users(db: Session = Depends(get_db), _: User = Depends(require_admin)):
    users = db.query(User).order_by(User.email).all()
    return [_user_out(u) for u in users]


@router.post("", response_model=schemas.UserOut)
def create_user(payload: schemas.UserCreate, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status_code=400, detail="A user with this email already exists")
    if payload.role not in ("admin", "readonly"):
        raise HTTPException(status_code=400, detail="role must be 'admin' or 'readonly'")

    check_new_password(payload.password)

    user = User(
        email=payload.email,
        name=payload.name,
        password_hash=hash_password(payload.password),
        role=payload.role,
    )
    db.add(user)
    db.flush()

    for account_id in payload.aws_account_ids:
        if db.query(AwsLogAccount).filter(AwsLogAccount.id == account_id).first():
            db.add(UserAwsLogAccess(user_id=user.id, account_id=account_id))
    _grant_vms(db, user, payload.vm_ids, payload.vm_namespaces)

    db.commit()
    db.refresh(user)
    log_action(db, admin.email, "user.create", target=user.email)
    return _user_out(user)


@router.patch("/{user_id}", response_model=schemas.UserOut)
def update_user(user_id: str, payload: schemas.UserUpdate, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    if payload.role is not None and payload.role not in ("admin", "readonly"):
        raise HTTPException(status_code=400, detail="role must be 'admin' or 'readonly'")

    demoting = payload.role == "readonly" and user.role == "admin"
    if demoting and db.query(User).filter(User.role == "admin", User.id != user.id).count() == 0:
        raise HTTPException(status_code=400, detail="Can't demote the last admin")

    # Before anything is changed, so a refusal leaves the account as it was.
    if payload.password:
        check_new_password(payload.password)

    if payload.name is not None:
        user.name = payload.name
    if payload.role is not None:
        user.role = payload.role
    if payload.password:
        user.password_hash = hash_password(payload.password)
    if payload.aws_account_ids is not None:
        db.query(UserAwsLogAccess).filter(UserAwsLogAccess.user_id == user.id).delete()
        for account_id in payload.aws_account_ids:
            if db.query(AwsLogAccount).filter(AwsLogAccount.id == account_id).first():
                db.add(UserAwsLogAccess(user_id=user.id, account_id=account_id))
    if payload.vm_ids is not None or payload.vm_namespaces is not None:
        # Read before the rows go: a caller that says nothing about a VM's
        # namespaces is not asking for them to be cleared.
        namespaces = {a.vm_id: a.pod_namespaces.split(",") for a in user.vm_access if a.pod_namespaces}
        namespaces.update(payload.vm_namespaces or {})
        vm_ids = payload.vm_ids if payload.vm_ids is not None else [a.vm_id for a in user.vm_access]
        db.query(UserVMAccess).filter(UserVMAccess.user_id == user.id).delete()
        _grant_vms(db, user, vm_ids, namespaces)

    db.commit()
    db.refresh(user)
    log_action(db, admin.email, "user.update", target=user.email)
    return _user_out(user)


@router.delete("/{user_id}", status_code=204)
def delete_user(user_id: str, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user.id == admin.id:
        raise HTTPException(status_code=400, detail="You can't delete your own account")
    if user.role == "admin" and db.query(User).filter(User.role == "admin", User.id != user.id).count() == 0:
        raise HTTPException(status_code=400, detail="Can't delete the last admin")

    db.delete(user)
    db.commit()
    log_action(db, admin.email, "user.delete", target=user.email)
