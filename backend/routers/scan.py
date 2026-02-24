from fastapi import APIRouter, HTTPException, Depends
from typing import Dict, Any
from sqlalchemy.orm import Session

from ..models import MCPConfiguration, SecurityReport
from ..analysis import SecurityScanner
from ..crypto import compute_config_hash
from ..database import get_db

router = APIRouter(prefix="/api/v1", tags=["Scan"])
scanner = SecurityScanner()

@router.post("/scan", response_model=SecurityReport)
async def scan_config(config_data: Dict[str, Any]):
    """
    Perform a static security analysis on the provided MCP configuration.
    """
    try:
        # Validate that it matches MCPConfiguration structure
        mcp_config = MCPConfiguration(**config_data)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid configuration format: {e}")
        
    config_hash = compute_config_hash(config_data)
    report = scanner.scan(mcp_config, config_hash)
    
    return report
