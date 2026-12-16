# Claude gateway (no Google OAuth client)

A small single-owner OAuth server in front of classic-mail-mcp in HTTP bearer mode. Claude registers itself (DCR),
the owner approves the connection with a personal code, Claude gets short-lived tokens.

- Only the two Claude callback URLs can be registered; PKCE S256 is required.
- The owner code and all tokens are stored as hashes. Logs contain tool names only, no arguments.
- `install.sh install URL CONFIG IMAGE` creates a second mail container, a systemd service and a Caddy site.
  The existing stdio instance is not changed. `install.sh remove` undoes it.
- `gateway.py new-code` prints a new owner code once. `gateway.py disconnect-all` revokes every connection.
- `owner.sh add NAME URL PORT` gives one more person a separate sign-in to the same mail server: own address, own code,
  own tokens. `owner.sh remove NAME` disables it without touching the main entry.
- Tests: `python -m unittest test_gateway`.

The mail server has full access in this setup. Set sending and deleting tools to "ask every time" in Claude:
text in an incoming letter can try to give the assistant instructions.
