from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from typing import List, Dict, Any

from ..models import AuditLog, ApprovedConfig
from ..database import get_db

router = APIRouter(prefix="/api/v1", tags=["Audit"])

@router.get("/audit", response_model=List[Dict[str, Any]])
async def get_audit_logs(limit: int = 50, db: Session = Depends(get_db)):
    """
    Retrieve audit logs for verification and approval events.
    """
    logs = db.query(AuditLog).order_by(AuditLog.timestamp.desc()).limit(limit).all()
    return [
        {
            "id": log.id,
            "timestamp": log.timestamp.isoformat() if log.timestamp else None,
            "action": log.action,
            "result": log.result,
            "config_name": log.config_name,
            "reason": log.reason
        }
        for log in logs
    ]

@router.get("/configs", response_model=List[Dict[str, Any]])
async def get_approved_configs(db: Session = Depends(get_db)):
    """
    Retrieve a list of all approved configurations.
    """
    configs = db.query(ApprovedConfig).all()
    return [
        {
            "id": c.id,
            "config_name": c.config_name,
            "config_hash": c.config_hash,
            "created_at": c.created_at.isoformat() if c.created_at else None,
            "is_active": c.is_active
        }
        for c in configs
    ]
