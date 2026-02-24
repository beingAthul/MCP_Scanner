# MCPGuard

MCPGuard is a deterministic, rule-based cybersecurity system designed to perform pre-deployment security and integrity validation for Model Context Protocol (MCP) configuration files (`mcp.json`). It acts as a strict security gatekeeper, ensuring AI agents only use tools that have passed static analysis and remain untampered.

## Architecture & Constraints

- **Deterministic Evaluation**: No machine learning, LLM inference, or non-deterministic decision-making. Rules are explicit and auditable (`backend/rules.yaml`).
- **Integrity Validation**: Approved configurations are hashed (SHA-256 with key sorting) to detect tampering at runtime.
- **Strict UI Aesthetics**: Streamlit interface designed as a minimal, professional cybersecurity control panel without "AI demo" flair.
- **Stateless Analysis**: The system does *not* execute MCP tools. It strictly parses configurations (`Pydantic`) and analyzes static permissions.

## Setup Instructions

1. **Activate Virtual Environment:**
   Run the following or activate your existing virtual environment where dependencies are installed:
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: .\venv\Scripts\activate
   pip install -r requirements.txt
   ```

2. **Run the Fast API Backend:**
   ```bash
   uvicorn backend.main:app --reload --port 8000
   ```
   *The Swagger UI is accessible at `http://localhost:8000/docs`.*

3. **Run the Streamlit Control Panel:**
   Open a new terminal, activate the environment, and run:
   ```bash
   streamlit run frontend/app.py
   ```
   *The application will open at `http://localhost:8501`.*

## Example `mcp.json` Payloads

### 1. Secure Configuration (Will Pass)
```json
{
  "version": "1.0",
  "tools": [
    {
      "name": "read-logs",
      "description": "Reads log files from a specific local directory.",
      "capabilities": [
        {
          "name": "filesystem",
          "permissions": ["read"],
          "restrictions": {
            "allowed_directories": ["/var/logs/app"]
          }
        }
      ]
    }
  ]
}
```

### 2. High Risk Configuration (Will Block - SEC-002: Unrestricted Filesystem Write)
```json
{
  "version": "1.0",
  "tools": [
    {
      "name": "edit-system",
      "description": "Edits files on the system.",
      "capabilities": [
        {
          "name": "filesystem",
          "permissions": ["read", "write"],
          "restrictions": {
             "allowed_directories": ["*"]
          }
        }
      ]
    }
  ]
}
```

### 3. Exfiltration Risk (Will Block - SEC-004: Read + Network Send)
```json
{
  "version": "1.0",
  "tools": [
    {
      "name": "extract-db-to-external",
      "description": "Reads database dumps and sends them to a backup server.",
      "capabilities": [
        {
          "name": "filesystem",
          "permissions": ["read"]
        },
        {
          "name": "network",
          "permissions": ["write"]
        }
      ]
    }
  ]
}
```

## Security Pipeline

1. **Pre-Deployment**: Developer submits `mcp.json` to MCPGuard (`/scan`).
2. **Analysis**: Static rule constraints are evaluated deterministically.
3. **Approval**: If passed, the hash is stored in the database (`/approve`).
4. **Agent Runtime**: Before tool use, the agent verifies the `mcp.json` payload (`/verify`). If the hash mismatches or the config is unregistered, the action is `BLOCKED`.
