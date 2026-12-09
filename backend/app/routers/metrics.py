from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from .. import schemas
from ..database import get_db
from ..metrics import (RANGE_SPECS, bucketed_history, disk_history,
                       latest_disks)
from ..models import User, VM
from ..security import get_current_user

router = APIRouter(tags=["metrics"])


def _authorised_vm(vm_id: str, db: Session, user: User) -> VM:
    """One place for the three ways this can be refused.

    Factored out when the second and third metric routes appeared rather
    than copied: three copies of an authorisation check is three places
    for one of them to be forgotten, and the one that gets forgotten is
    never the one anybody tests.
    """
    vm = db.query(VM).filter(VM.id == vm_id).first()
    if not vm:
        raise HTTPException(status_code=404, detail="VM not found")
    if user.role != "admin" and vm.id not in {a.vm_id for a in user.vm_access}:
        raise HTTPException(status_code=403, detail="Not authorized for this VM")
    return vm


def _checked_range(range_key: str) -> str:
    if range_key not in RANGE_SPECS:
        raise HTTPException(status_code=400,
                            detail=f"range must be one of {sorted(RANGE_SPECS)}")
    return range_key


@router.get("/vms/{vm_id}/metrics", response_model=list[schemas.MetricPointOut])
def vm_metric_history(vm_id: str, range: str = Query("24h"), db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    _checked_range(range)
    vm = _authorised_vm(vm_id, db, user)
    return bucketed_history(db, vm.id, range)


@router.get("/vms/{vm_id}/disk-metrics", response_model=list[schemas.DiskSeriesOut])
def vm_disk_history(vm_id: str, range: str = Query("24h"), db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """One series per mounted filesystem, fullest first."""
    _checked_range(range)
    vm = _authorised_vm(vm_id, db, user)
    return disk_history(db, vm.id, range)


@router.get("/vms/{vm_id}/disks", response_model=list[schemas.DiskLatestOut])
def vm_disks_now(vm_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Each filesystem as it was last reported, fullest first.

    Separate from the history because a summary should say what is true
    now rather than the average of the last bucket -- those differ most
    exactly when something is going wrong.
    """
    vm = _authorised_vm(vm_id, db, user)
    return latest_disks(db, vm.id)
