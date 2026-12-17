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
- `install.sh update` installs new gateway code from this checkout: runs the tests, copies the files, restarts every
  `mail-claude*` gateway and restores the previous files if one does not answer. It also adds `/wait/*` to the Caddy sites.
- Tests: `python -m unittest test_gateway test_mail_wait`.

## New-mail subscriptions (`mail_wait.py`)

So that an assistant does not search the mailbox on a timer, the gateway serves six tools of its own next to the
mail server's: `begin_mail_subscription`, `begin_mail_wait`, `list_mail_waits`, `cancel_mail_wait`,
`set_mail_wait_rules`, `get_mail_wait_rules`. A subscription is a reusable URL `/wait/<id>/<secret>?minutes=N`:
a watcher script keeps one long poll open, and it returns within about 30 seconds of a new letter that passes the
rules (subject, sender address or domain, text, attachment names), or at the end of `minutes`. Letters that do not
pass come back in `skipped` with the reason.

- Cursors are IMAP UIDs per folder, stored with UIDVALIDITY in `GATEWAY_PRIVATE/mail-subscriptions.json`; saved rules
  are in `GATEWAY_PRIVATE/mail-wait-rules/`. The URL secret is kept only as SHA-256. Subscriptions survive restarts.
- The gateway reads the mailbox itself (EXAMINE and BODY.PEEK, nothing is marked as read): one IMAP STATUS per
  watched folder every 30 seconds, shared by all waits. It uses the account from `mail/config.json` next to
  `gateway.py` (`GATEWAY_MAIL_CONFIG`, `GATEWAY_MAIL_ACCOUNT` to override). Without that file the tools are off.
- Each woken letter carries `id`, which `read_message` and `get_attachment` accept.
- `alert_after_minutes` stores the same fields as the Telegram connector's subscriptions, so its
  `subscription_watchdog.py` can alert when no watcher has been connected for that long.

The mail server has full access in this setup. Set sending and deleting tools to "ask every time" in Claude:
text in an incoming letter can try to give the assistant instructions.
