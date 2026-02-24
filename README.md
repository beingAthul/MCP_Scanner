# MCP_Scanner
🔐 MCPGuard
Static Security & Integrity Validation for MCP Tool Configurations
📌 Overview

MCPGuard is a pre-deployment security validation system designed to analyze and verify the safety and integrity of Model Context Protocol (MCP) tool configurations before they are used by AI agents.

In modern AI agent ecosystems, MCP configuration files (mcp.json) define how agents interact with external tools and services. Misconfigured or maliciously modified tool definitions can expose sensitive capabilities, leading to data leakage, privilege escalation, or prompt injection attacks.

MCPGuard addresses this risk by combining:

Static security analysis to detect unsafe tool configurations, and

Cryptographic integrity verification to detect unauthorized modifications over time.

❗ Problem Statement

MCP tools grant AI agents access to capabilities such as:

File systems

External APIs

Communication services

Execution environments

Currently, there is no lightweight mechanism to:

audit MCP tool configurations before deployment, or

ensure that previously approved configurations remain unchanged during usage.

Even minor post-approval modifications to an MCP configuration can enable:

Data exfiltration

Unsafe tool chaining

Prompt injection surfaces

Silent tool poisoning

MCPGuard treats MCP configurations as a security boundary, ensuring that only secure and unaltered tool definitions are permitted for agent usage.

🧠 Key Features
✅ Static Security Analysis

Parses and validates MCP configuration files

Detects insecure patterns and risky tool capability combinations

Assigns severity levels (Low / Medium / High)

Provides human-readable explanations for identified risks

Suggests safer configuration alternatives

🔐 Integrity Verification

Generates SHA-256 cryptographic hash for approved configurations

Stores approved hashes as trusted fingerprints

Verifies configuration integrity before tool usage

Detects unauthorized post-approval modifications

Blocks tool usage if integrity violations are detected

🤖 Agent-Compatible Design

Exposed as a lightweight API service

Can be invoked by AI agents or MCP hosts before tool execution

Returns deterministic decisions:

ALLOW

BLOCK

RE-SCAN REQUIRED

MCPGuard acts as an independent security gatekeeper between AI agents and MCP tools.

🏗️ System Architecture (High-Level)

MCPGuard follows a modular architecture consisting of:

Interface Layer

Upload MCP configurations

View analysis results and integrity status

Static Analysis Engine

Rule-based detection of insecure tool configurations

Integrity Verification Module

SHA-256 hashing and tamper detection

Risk Knowledge Base

Known insecure MCP patterns

Secure configuration best practices

Metadata Store

Approved hashes

Scan results

Tool identifiers and timestamps

AI Agent / MCP Host Integration

Verification before tool usage

⚙️ Technology Stack
Layer	Technology
Backend	Python 3.10+, FastAPI
Static Analysis	Custom Rule Engine
Cryptography	SHA-256 (hashlib)
Database	SQLite / PostgreSQL
Knowledge Base	JSON / YAML
Interface	Streamlit / Web UI
Deployment	Uvicorn
🔄 Workflow

MCP configuration file is submitted by developer or agent.

MCPGuard performs static security analysis.

If approved, a cryptographic hash is generated and stored.

On future usage requests, MCPGuard verifies integrity.

Tool usage is allowed only if configuration remains unchanged.

🚧 Limitations

Does not analyze runtime behavior of tools

Does not verify internal tool implementation

Focuses solely on configuration-level security

Runtime monitoring and decentralized integrity storage are considered future work.

🎓 Academic Context

This project is developed as a Major Project focusing on improving security in AI agent ecosystems through configuration-level validation and trust enforcement.

👨‍💻 Authors

Athul Krishna S

Team Members 
Aimee Jobi
Cian Jose
Angel Varghese

📜 License

Academic / Educational Use Only
