# oauth-debug-mcp

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![MCP](https://img.shields.io/badge/MCP-FastMCP-6E56CF)
![License](https://img.shields.io/badge/license-MIT-green)

An [MCP](https://modelcontextprotocol.io) server that gives an AI assistant a toolbox for **debugging OAuth 2.0 / OIDC flows, JWTs, PKCE, and client configuration** — straight from a chat. Point Claude (or any MCP client) at a token, an authorization URL, or an issuer, and get a structured breakdown of what's right, what's wrong, and why.

Built with `FastMCP` on top of the official `mcp` Python SDK.

> ⚠️ **Security note:** `decode_jwt` reads a token **without verifying its signature**. It is an inspection aid only — never use its output to make an authorization decision. Use `verify_jwt` or `verify_jwt_online` when trust matters.

## Why

OAuth and OIDC fail in small, hard-to-spot ways: a malformed `redirect_uri`, a missing `code_challenge`, an expired `exp`, a mismatched `issuer`, a bad JWKS lookup. This server turns each of those checks into a tool an assistant can call while you debug, so you can ask *"why is this login failing?"* in plain language instead of hand-decoding base64 and reading specs.

## Tools

The server exposes **10 tools**:

| Tool | What it does |
|---|---|
| `decode_jwt` | Decodes a JWT **without** checking its signature and analyzes the `exp` / `iat` / `nbf` claims. |
| `verify_jwt` | Verifies a JWT signature against an HMAC secret or a PEM public key. |
| `verify_jwt_online` | Verifies a JWT against a live **JWKS** endpoint, optionally checking `audience` and `issuer`. |
| `generate_pkce` | Generates a fresh PKCE `code_verifier` + S256 `code_challenge` pair. |
| `verify_pkce` | Checks whether a `code_verifier` matches a given `code_challenge`. |
| `analyze_authorization_url` | Parses an OAuth authorization request URL and flags common problems. |
| `discover_oidc` | Fetches an OIDC discovery document and summarizes its endpoints and capabilities. |
| `build_authorization_url` | Builds an authorization-code login URL, with optional PKCE. |
| `simulate_auth_code_flow` | Walks through an Authorization Code + PKCE flow end to end (discovery → PKCE → URL → next steps). |
| `lint_client_config` | Checks an OAuth client configuration for common misconfigurations. |

## Requirements

- Python **3.10+**
- [`uv`](https://docs.astral.sh/uv/) (recommended) or `pip`

Dependencies: `mcp`, `pyjwt`, `cryptography`, `httpx`.

## Installation

### Using uv (recommended)

```bash
git clone https://github.com/tarunn01/oauth-debug-mcp.git
cd oauth-debug-mcp
uv sync
```

### Using pip

```bash
git clone https://github.com/tarunn01/oauth-debug-mcp.git
cd oauth-debug-mcp
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e .
```

## Running

The server communicates over **stdio**, which is how MCP clients launch it.

```bash
uv run oauth-debug-mcp
# or
uv run python server.py
```

If you installed with pip, the console script is available directly:

```bash
oauth-debug-mcp
```

## Use with an MCP client

### Claude Desktop

Add the server to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "oauth-debug": {
      "command": "uv",
      "args": [
        "--directory",
        "/absolute/path/to/oauth-debug-mcp",
        "run",
        "oauth-debug-mcp"
      ]
    }
  }
}
```

Replace the path with your local clone. Restart Claude Desktop, and the OAuth debugging tools appear in the tools menu.

### Claude Code

```bash
claude mcp add oauth-debug -- uv --directory /absolute/path/to/oauth-debug-mcp run oauth-debug-mcp
```

## Example

Once connected, you can ask your assistant things like:

- *"Decode this JWT and tell me if it's expired."*
- *"Generate a PKCE pair for me."*
- *"This login redirect isn't working — analyze this authorization URL."*
- *"Fetch the OIDC discovery doc for `https://accounts.example.com` and show me its endpoints."*
- *"Verify this token against the provider's JWKS and check the audience is `my-api`."*

The assistant calls the matching tool and returns a structured result.

## Project structure

```
oauth-debug-mcp/
├── server.py            # FastMCP server — registers all 10 tools
├── utils/
│   ├── __init__.py
│   ├── jwt_utils.py     # JWT decode / verify / JWKS helpers
│   ├── oauth_utils.py   # PKCE, authorization URLs, OIDC discovery
│   └── lint_utils.py    # Client-config and URL linting
├── pyproject.toml
├── uv.lock
└── README.md
```

## Development

```bash
uv run pytest        # run tests
uv run ruff check .  # lint
```

## License

Released under the [MIT License](LICENSE).
