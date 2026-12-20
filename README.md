# idmesh-sdk-python

The Python SDK for integrating Django, Flask or FastAPI systems with an idmesh
authority.

**Status: Phase 1 skeleton.** Configuration and URL helpers only.

## Layout

```
idmesh/__init__.py
idmesh/client.py    Config, Client
pyproject.toml
```

## Install (editable)

```sh
python -m venv .venv
.venv/Scripts/activate      # Windows
pip install -e .
```

## Example

```python
from idmesh import Client, Config

idmesh = Client(Config(
    authority_url="http://10.20.30.40:8080",
    client_id="portal",
    redirect_uri="http://localhost:8000/callback",
))

print(idmesh.authorize_url("state-123"))
```

## Documentation

- [SDK integration](../docs/sdk-integration.md)
- [Protocol](../docs/protocol.md)
- OpenAPI contract: [idmesh-spec](../idmesh-spec/openapi)
