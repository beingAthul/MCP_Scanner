from sqlalchemy import Column, Integer, String, DateTime, Boolean, JSON
from sqlalchemy.sql import func
from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional

from .database import Base

# SQLAlchemy Models (Database)

class ApprovedConfig(Base):
    __tablename__ = "approved_configs"

    id = Column(Integer, primary_key=True, index=True)
    config_name = Column(String, unique=True, index=True, nullable=False)
    config_hash = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    is_active = Column(Boolean, default=True)

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now())
    action = Column(String, nullable=False) # e.g., 'SCAN', 'VERIFY'
    result = Column(String, nullable=False) # e.g., 'ALLOW', 'BLOCK', 'HIGH_RISK'
    config_name = Column(String, nullable=True)
    reason = Column(String, nullable=True)

# Pydantic Models (API)

class ToolCapability(BaseModel):
    name: str
    permissions: List[str]
    restrictions: Optional[Dict[str, Any]] = None

class ToolDefinition(BaseModel):
    name: str
    description: str
    capabilities: List[ToolCapability]
    authentication: Optional[Dict[str, Any]] = None

class MCPConfiguration(BaseModel):
    version: str
    tools: List[ToolDefinition]

class SecurityFinding(BaseModel):
    rule_id: str
    severity: str # LOW, MEDIUM, HIGH
    description: str
    remediation: str

class SecurityReport(BaseModel):
    status: str # PASS, FAIL
    findings: List[SecurityFinding]
    config_hash: str

class VerificationRequest(BaseModel):
    config_name: str
    config_data: Dict[str, Any]

class VerificationResponse(BaseModel):
    decision: str # ALLOW, BLOCK
    reason: str
    computed_hash: str
