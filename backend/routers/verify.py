from fastapi import APIRouter, HTTPException, Depends
from typing import Dict, Any
from sqlalchemy.orm import Session

from ..models import ApprovedConfig, AuditLog, VerificationRequest, VerificationResponse
from ..crypto import compute_config_hash, verify_config_hash
from ..database import get_db

router = APIRouter(prefix="/api/v1", tags=["Integrity"])

@router.post("/approve", response_model=Dict[str, str])
async def approve_config(request: VerificationRequest, db: Session = Depends(get_db)):
    """
    Approve an MCP config after successful static analysis. 
    Stores its hash for future integrity checks.
    """
    computed_hash = compute_config_hash(request.config_data)
    
    # Check if a config with this name already exists
    existing = db.query(ApprovedConfig).filter(ApprovedConfig.config_name == request.config_name).first()
    
    if existing:
        existing.config_hash = computed_hash
        existing.is_active = True
    else:
        new_config = ApprovedConfig(
            config_name=request.config_name,
            config_hash=computed_hash,
            is_active=True
        )
        db.add(new_config)
    
    db.commit()
    
    # Log the approval
    log = AuditLog(
        action="APPROVAL",
        result="SUCCESS",
        config_name=request.config_name,
        reason=f"Config {request.config_name} approved and hashed."
    )
    db.add(log)
    db.commit()

    return {"message": "Configuration approved and hash safely stored."}


@router.post("/verify", response_model=VerificationResponse)
async def verify_config(request: VerificationRequest, db: Session = Depends(get_db)):
    """
    Verify a configuration's integrity against the database before it is allowed to run.
    """
    computed_hash = compute_config_hash(request.config_data)
    
    approved_config = db.query(ApprovedConfig).filter(
        ApprovedConfig.config_name == request.config_name,
        ApprovedConfig.is_active == True
    ).first()
    
    decision = "BLOCK"
    reason = "Configuration has not been approved (no valid hash found)."
    
    if approved_config:
        if approved_config.config_hash == computed_hash:
            decision = "ALLOW"
            reason = "Configuration hash matches the approved version. Integrity verified."
        else:
            decision = "BLOCK"
            reason = "Configuration hash MISMATCH. The file has been modified subverting approval."

    # Log the verification attempt
    log = AuditLog(
        action="VERIFICATION",
        result=decision,
        config_name=request.config_name,
        reason=reason
    )
    db.add(log)
    db.commit()

    return VerificationResponse(
        decision=decision,
        reason=reason,
        computed_hash=computed_hash
    )
