# MCP + Gemini Baseline Server

This folder contains a minimal Python MCP server that exposes Gemini-backed tools over stdio.
It uses `fastmcp` so it does not conflict with this folder name (`mcp/`).

## Files

- `server.py`: MCP server with `gemini_generate` and `server_health` tools.
- `requirements.txt`: Python dependencies.
- `.env.example`: Environment variable template.

## Setup

```bash
cd /Users/austingrey/coding/bullshitreponame/mcp
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Set `GEMINI_API_KEY` in `.env`.

## Run (manual)

```bash
cd /Users/austingrey/coding/bullshitreponame/mcp
source .venv/bin/activate
set -a; source .env; set +a
python server.py
```

## MCP Client Config Example

Use this shape in your MCP client config (adjust to your client format as needed):

```json
{
  "mcpServers": {
    "bullshitrepo-gemini": {
      "command": "/Users/austingrey/coding/bullshitreponame/mcp/.venv/bin/python",
      "args": ["/Users/austingrey/coding/bullshitreponame/mcp/server.py"],
      "env": {
        "GEMINI_API_KEY": "${GEMINI_API_KEY}",
        "GEMINI_MODEL": "gemini-2.0-flash"
      }
    }
  }
}
```

## Tools Exposed

- `gemini_generate(prompt, model, temperature)`
- `server_health()`
