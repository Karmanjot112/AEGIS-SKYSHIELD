# Quickstart (development only)

Install the package in a Python 3.10+ virtual environment:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

Set private environment values in your service environment (do not commit them):

```bash
export AEGIS_ADMIN_API_TOKEN='use-a-long-random-secret'
export AEGIS_NODE_SHARED_TOKEN='use-a-different-long-random-secret'
export AEGIS_STATE_DIR='/var/lib/aegis-skyshield'
```

Start the development API bound to localhost:

```bash
uvicorn aegis.api:app --host 127.0.0.1 --port 8765
```

Check health:

```bash
curl http://127.0.0.1:8765/health
```

Admin endpoints require the `X-Aegis-Admin` header. Keep the API on localhost or behind a properly configured TLS reverse proxy and firewall. The current prototype is not suitable for direct public exposure.

Run tests:

```bash
python -m unittest discover -s tests -v
```
