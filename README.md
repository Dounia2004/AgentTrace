# AgentTrace

AgentTrace is a project focused on identity management, delegation tracking, and security controls for AI agents.

## Project Overview

The goal of AgentTrace is to provide traceability and security mechanisms for interactions and permission delegation between AI agents.

## Current Implementation

The current backend includes:

- **Agent Identity Registry:** registration and management of agents, owners, and authorized tools.
- **Mission Tokens:** creation and verification of JWT tokens associated with agents and missions.
- **Delegation Chain Tracker:** creation, validation, and revocation of permission delegations.
- **Permission Control:** prevention of unauthorized delegation and permission escalation.
- **Automated Tests:** tests covering identity, token management, and delegation workflows.

## Technology Stack

- Python 3.12
- FastAPI
- Pydantic
- JWT (HS256)
- NetworkX
- Pytest

## Run Locally

Activate the Python virtual environment:

    source .venv/bin/activate

Start the API:

    uvicorn backend.app.main:app --reload --host 0.0.0.0 --port 8000

Open the API documentation:

    http://localhost:8000/docs

## Run Tests

    pytest backend/tests/ -v

## Security Configuration

Application settings are managed through environment variables in `.env`.

Use `.env.example` as a template and configure a strong, unique JWT secret key.

Never commit the real `.env` file or expose secret keys.

## Project Status

AgentTrace is under active development. The current implementation focuses on agent identity, mission tokens, and delegation-chain management.
