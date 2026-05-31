# key-service

Policy-aware envelope-encryption key service. See the knowledge base in
`../key-service-obsidian/` for the canonical design (ADRs, threat model, specs).

## Dev setup
    python -m venv .venv && . .venv/bin/activate
    pip install -e ".[dev]"
    pytest

## Run
    uvicorn key_service.api.app:app --reload
