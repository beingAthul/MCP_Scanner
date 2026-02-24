from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from .database import engine, Base

# Import routers
from .routers import scan, verify, audit

# Create database tables
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="MCPGuard API",
    description="Deterministic Security and Integrity for MCP Configurations",
    version="1.0.0"
)

# Allow CORS for local testing with Streamlit if needed
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(scan.router)
app.include_router(verify.router)
app.include_router(audit.router)

@app.get("/")
def read_root():
    return {"message": "Welcome to the MCPGuard Security API"}
