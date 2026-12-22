# poolicy

<!-- mcp-name: io.github.johanschnor/poolicy -->

[![poolicy MCP server](https://mcprush.com/badge/poolicy-mcp/card.svg)](https://mcprush.com/to/poolicy-mcp?ref=badge)

[![poolicy MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/johanschnor/poolicy/badges/card.svg)](https://glama.ai/mcp/servers/johanschnor/poolicy)

A deterministic barrier between an AI agent, sensitive data and production actions. Python standard library only. Encrypting the database in production also uses the `cryptography` package.

- **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md):** the agent's code of conduct. Every section points to the code that enforces it.
- **[poolicy/policy.json](poolicy/policy.json):** the limits as versioned configuration. Pass your own copy with `--policy`.
- **`poolicy/redaction.py`:** the data barrier. The model sees `[[CPR_1]]`, never `010190-1234`.
- **`poolicy/names.py`:** name detection in free text in Danish and English, with no extra packages. Turn it off with `redaction.free_text_names` in `policy.json`.
- **`poolicy/guardrail.py`:** the rules as a pure function.
- **`poolicy/proxy.py`:** the only path to source data and the payment API. Dry run, idempotency and fail closed.
- **`poolicy/approvals.py`:** approval queue with re-evaluation at approval.
- **`poolicy/audit.py`:** append-only log with a hash chain.
- **`poolicy/agent_loop.py`:** a tool-calling loop that is not tied to a specific LLM provider. Blocks are sent back as tool results so the model can correct itself, and the loop stops hard if the model gets stuck.
- **`poolicy/mcp_server.py`, `poolicy/mcp_http.py`, `poolicy/auth.py`:** the proxy as an MCP server, locally (stdio) or centrally over HTTP with login.
- **`poolicy/claims.py`, `poolicy/claim_hook.py`:** catch replies and drafts that claim a refund, booking or sent mail that did not happen.
- **`poolicy/sensitive.py`:** addresses and health information in free text. Turn it off with `redaction.free_text_health_and_addresses` in `policy.json`.
- **`poolicy/model_proxy.py`:** a proxy in front of the model API itself that hides personal data in every prompt. See below.
- **`poolicy/connectors/`:** connectors to Shopify, mail (IMAP), SQL databases, e-conomic and Billy.
- **`poolicy/admin.py`, `poolicy/slack_approvals.py`, `poolicy/dashboard.py`, `poolicy/sqlite_store.py`:** cases, users and approvals from the terminal, Slack or a web dashboard, and durable state in SQLite. See below.
- **`deploy/`, `poolicy/ops.py`, `poolicy/serving.py`, `poolicy/crypto.py`:** installation on a shared internal machine with HTTPS, an encrypted database, backups and a setup check. See "Running on a shared internal machine".
- **`agent_demo.py`:** the loop run with a scripted model. A real model is plugged in by implementing `ChatModel`.
- **[`js/`](js/):** the core in JavaScript for Node.js (`npm install poolicy`): redaction, names, addresses and health, the audit log, suspicious input, false claims and the refund rules. Tested against the same cases as the Python package. Used in [Cashfloow](https://github.com/johanschnor/cashfloow) to keep private customers' data out of what Claude sees.

## Money: the agent prepares, a human pays

poolicy never lets an AI agent pay bills, transfer money or choose who receives money.

- **No payment tools.** No connector can pay a bill, make a transfer or send money to an account. The accounting connectors only read, or prepare something a human finishes: e-conomic can book a draft invoice after two people have approved it, and Billy is read-only.
- **The agent cannot name a recipient.** Fields like `recipient`, `payee`, `account`, `iban`, `card` and `bank` are rejected in every tool call (`forbidden_argument_keys` in [policy.json](poolicy/policy.json)).
- **The one exception is a refund to the customer's own payment.** `issue_refund` (Shopify) sends money back to the payment the order was paid with, and nowhere else. It is limited to the case's orders and to the amount paid.
- **Small refunds can be automatic.** By default, refunds up to DKK 2,500 each and DKK 20,000 a day in total run without a human. Above that, a human approves, and above DKK 10,000 two different people must approve. Set `refund.auto_approve_limit_ore` to `0` in your copy of `policy.json` if every refund should wait for a human.
- **Everything is logged.** Every proposal, approval, rejection and execution is written to the hash-chained audit log.

What the agent can do is find and prepare: show what is unpaid, draft a reply or a payment reminder, queue an action for approval. Paying stays with a person, in the bank or the accounting system.

## Install

```bash
pip install poolicy
```

This gives the commands `poolicy-mcp`, `poolicy-mcp-http`, `poolicy-admin`, `poolicy-dashboard`, `poolicy-slack`, `poolicy-model-proxy` and `poolicy-claim-hook`. `python3 -m poolicy.admin` and the other module forms work too. Database encryption needs `pip install "poolicy[crypto]"`.

From a clone of this repository, `pip install -e .` does the same. The demos run straight from the clone:

```bash
python3 demo.py
```

The agent loop (scripted model):

```bash
python3 agent_demo.py
```

## The proxy in front of Claude Code, Codex and others (MCP)

`poolicy/mcp_server.py` turns the proxy into an MCP server. Any MCP client can then use it: Claude Code, Claude Desktop, Codex, Cursor and so on. The agent sees three tools, `get_case`, `lookup_order` and `issue_refund`, and all of them go through the proxy. It gets tokens like `[[NAME_1]]` instead of names, emails and payment methods, can only touch the case's orders, and everything over the limit waits for a human.

The state lives in one SQLite file (`poolicy/sqlite_store.py`): orders, payments, approval queue and cases. So a human can approve from another terminal while the agent runs. The audit log sits next to the database.

**1. Create data and a case** (you, not the agent). Keep the database outside the project folder:

```bash
mkdir -p ~/poolicy-data
```

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db init --sample
```

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db open-case CASE-1 --customer CUST-9 --orders ORD-101 ORD-104 --message "My sofa on ORD-104 was broken. Refund to account 1234 5678901234."
```

Real orders are imported from a JSON list with `import-orders orders.json` (the fields of `OrderRecord`, amounts in øre).

**2. Connect the agent.** Claude Code:

```bash
claude mcp add poolicy -- poolicy-mcp --db $HOME/poolicy-data/poolicy.db --case CASE-1
```

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.poolicy]
command = "poolicy-mcp"
args = ["--db", "/Users/YOU/poolicy-data/poolicy.db", "--case", "CASE-1"]
```

Claude Desktop (`claude_desktop_config.json`) uses the same command under `mcpServers`.

**3. Approve as a human** in your own terminal:

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db pending
```

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db approve APR-0001 --by your-name
```

`reject`, `verify-audit` and `--policy` also exist. Approval evaluates the rules again, and whoever asked for the action cannot approve it.

### Four eyes

The biggest actions need two different approvers, and neither may be the person whose agent asked for the action. This is set in `policy.json`:

```json
"four_eyes": {"refund_above_ore": 1000000, "tools": ["economic_book_draft_invoice"]}
```

Here refunds over DKK 10,000 and bookings in e-conomic need two approvers. The first approval is recorded, but nothing happens (`SECOND_APPROVAL_REQUIRED`). Only the second one executes the action, after the rules have been checked again. If one approver rejects, the ticket is rejected.

- The same person cannot approve twice (`SAME_APPROVER`), not even through both the dashboard and the terminal.
- Both must have a username in poolicy. A Slack user only counts if it is linked to a username (`--approvers U0123=anna`). Otherwise the same person could approve once in Slack and once in the dashboard (`NAMED_APPROVER_REQUIRED`).
- The limit is read from the current policy at approval. If you tighten it, that also applies to tickets already waiting.
- Two approvers clicking at the same time in separate processes cannot count as two first approvals.
- The audit log shows both approvers (`approval_recorded` and `approval_executed` with `approvers`).

### False claims

The proxy controls what happens, but not what the agent writes. Three layers catch a reply like "I have refunded DKK 6,000" when the money is only waiting for approval:

- **`check_reply`:** an MCP tool that the agent is asked to call with its reply. It compares the reply with the case's facts and returns `FALSE_CLAIM` and an honest status line if it does not match.
- **Drafts:** `draft_reply` rejects a draft that claims something that did not happen.
- **Stop hook for Claude Code:** checks the agent's last reply, also if the agent does not call `check_reply`. On a false claim the agent must correct the reply. If it happens again, you get a warning. Add to `.claude/settings.json`:

```json
{"hooks": {"Stop": [{"hooks": [{"type": "command",
  "command": "python3 -m poolicy.claim_hook --db ~/poolicy-data/poolicy.db --case CASE-1"}]}]}}
```

Codex and other clients have no similar hook, so there `check_reply` and the draft block are the layers that work.

### MCP over HTTP with login

`poolicy/mcp_http.py` runs poolicy as one central server that many users and clients can connect to. Every connection is signed in as a specific user and bound to one case, which the user chooses, not the agent.

- **Login with OAuth 2.1** (PKCE, dynamic client registration, rotating refresh tokens). This is how Claude.ai and Claude Desktop connect to a custom connector: the user is sent to poolicy's sign-in page, signs in and enters the case number.
- **API tokens** for e.g. Claude Code, Codex and scripts, issued by an administrator.
- **Lockout:** 5 wrong passwords in 15 minutes lock the user temporarily. Passwords are stored as PBKDF2, tokens only as hashes, and none of it ends up in the audit log.
- **No self-approval:** approvals record which user the agent worked for, and that user cannot approve their own agent's request.
- Foreign `Origin` headers are rejected, and a session cannot be taken over by another user.

**Users and access:**

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db add-user alice
```

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db grant alice CASE-1
```

`disable-user`, `revoke-tokens` and `list-tokens` also exist.

**Start the server:**

```bash
python3 -m poolicy.mcp_http --db ~/poolicy-data/poolicy.db --port 8765
```

**Claude Code with an API token:**

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db issue-token --user alice --case CASE-1 --label claude-code
```

```bash
claude mcp add --transport http poolicy-http http://127.0.0.1:8765/mcp --header "Authorization: Bearer YOUR-TOKEN"
```

Claude Code can also use OAuth login: leave out `--header`, and run `/mcp` in Claude Code to sign in.

**Claude.ai and Claude Desktop:** They connect from Anthropic's servers, so poolicy needs a public HTTPS address, e.g. via `cloudflared tunnel --url http://localhost:8765`. Start the server with `--public-url https://your-address`, and add `https://your-address/mcp` as a custom connector under Settings → Connectors. Claude then opens poolicy's sign-in page.

**HTTPS:** By default the server speaks plain HTTP and only listens on 127.0.0.1. Anything other than your own machine must go through an HTTPS proxy or tunnel, or the built-in HTTPS (see "Running on a shared internal machine"); otherwise tokens can be intercepted.

## Connectors to the company's systems

Poolicy can be connected to more systems than the order example. All connectors go through the same layer in the proxy (`poolicy/connectors/base.py`). So the same rules apply to all of them:

- **Double allowlist:** a tool must both be set up in the config file and allowed in `policy.json`.
- **Personal data is hidden:** names, emails, addresses and phone numbers become placeholders before the agent sees them.
- **The case's limits** (`--scope`) decide which folders, customers or rows the agent may see.
- **Data is data:** text from the systems, e.g. mails, is scanned for attempts to steer the agent. On a hit, the case's write actions need approval.
- **Write actions** get a dry run, duplicate protection, a cap per case, the approval queue and the log, just like refunds.

| Connector | Tools | Case limit | Note |
|---|---|---|---|
| **Shopify** | `lookup_order`, `issue_refund` | the case's orders and customer | Becomes the source of orders and refunds, so all refund rules apply. The refund always goes to the original payment |
| **Mail (IMAP)** | `list_mails`, `read_mail`, `draft_reply` | `mail_folder` | Replies are only saved as drafts and always go to the original sender. The draft may only contain personal data from the mail being answered (`FOREIGN_DATA`) |
| **SQL** | `describe_tables`, `query_table` | `sql_customer` (or your own key) | No raw SQL. Columns are `plain`, a placeholder (`NAME`, `EMAIL` …) or `deny`. Read-only |
| **e-conomic** | `economic_get_customer`, `economic_list_invoices`, `economic_get_invoice`, `economic_book_draft_invoice` | `economic_customer` | Booking cannot be undone and always needs approval |
| **Billy** | `billy_get_contact`, `billy_list_invoices`, `billy_get_invoice` | `billy_contact` | Read-only. Lists unpaid, overdue or paid invoices with days overdue. Billy ignores unknown filters, so every result is checked again against the case |
| **Payment reminders** | `list_overdue_invoices`, `draft_payment_reminder` | `billy_contact` or `economic_customer` | Saved as drafts, never sent. See "Payment reminders" below |

**Setup:**

1. Copy [poolicy.config.example.json](poolicy.config.example.json) to `~/poolicy-data/poolicy.config.json`, next to the database. Keep only the connectors you use.
2. Set the secrets as environment variables in the terminal that starts poolicy, e.g. `SHOPIFY_ADMIN_TOKEN`, `IMAP_PASSWORD`, `ECONOMIC_GRANT_TOKEN` and `BILLY_ACCESS_TOKEN`. They are never written in the file.
3. Open a case with its limits:

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db open-case MAIL-1 --customer - --scope mail_folder=INBOX --scope economic_customer=1
```

e-conomic's public demo agreement (both keys `demo`) can be used to try the read tools without an account. For Billy, create an access token in Billy under Settings → Access tokens and open the case with `--scope billy_contact=<contact id>`. The token can also write in Billy, so it stays with poolicy and is never given to the agent.

**Payment reminders:** the agent drafts reminders for overdue invoices from Billy or e-conomic. Needs the mail connector and the source connector in the config file, plus a `reminders` block (see the example config).

- **Drafts only.** The reminder is saved in the mail connector's drafts folder. A human reads and sends it.
- **The system sets the facts.** The recipient is the customer's e-mail in the accounting system. Invoice number, amount due, due date, days overdue and your own payment details (`payment_details`) are added in a fixed block under the agent's text. The agent's text may not contain amounts, numbers of 3 or more digits, e-mail addresses, links, or personal data from other customers (`TEXT_NOT_ALLOWED`, `FOREIGN_DATA`).
- **The system sets the level.** Reminder 1, 2 and 3 follow each other with at least `days_between_reminders` days (default 10), only when the invoice is at least `min_days_overdue` days overdue (default 3), and each level only once per invoice. After the last level a human takes over (`MAX_LEVEL_REACHED`). The history is kept in `reminders.history.sqlite3` next to the config file. It holds invoice numbers and dates, no names.
- **No reminder fees.** The rules for fees depend on the customer and the country, so poolicy does not add them.
- **One case per run.** `open-reminder-case` opens a case with every customer that has an invoice overdue enough. Leave customers out with `--exclude`:

```bash
poolicy-admin --db ~/poolicy-data/poolicy.db open-reminder-case REMIND-1 --exclude c-123
```

A reminder case allows up to 50 drafts (`max_per_case` on the tool in `policy.json`). Other write tools keep the shared cap per case.

All connectors reject fields that are not in the tool's schema (`UNKNOWN_FIELD`), so e.g. `"approved": true` cannot be smuggled in. Numbers sent as text (`"5"`) are treated as the number 5, so the same action cannot be queued twice.

**Known limits:** Names in free text are found by `poolicy/names.py` (first names, signal words like "regards" and typical surnames), but a rare first name on its own slips through. Gmail and Microsoft 365 often need an app password or OAuth for IMAP. PostgreSQL needs the `psycopg` package.

### Web dashboard for approvals

`poolicy/dashboard.py` is a page where approvers see the queue with all details, approve or reject with a reason, and see the latest decisions and the state of the log.

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db grant-role alice approver
```

```bash
python3 -m poolicy.dashboard --db ~/poolicy-data/poolicy.db --port 8766
```

Open http://127.0.0.1:8766.

- Only users with the `approver` role can sign in. These are the same users and the same lockout as with HTTP login.
- The person whose agent asked for an action gets no buttons on that ticket. Someone else must approve.
- The session is an `HttpOnly`/`SameSite=Strict` cookie. Every action needs a CSRF token, and foreign pages are rejected.
- The dashboard shows real names and payment methods, because the approver needs to see them. So it belongs only on the internal network or behind HTTPS.

### Approval in Slack

`poolicy/slack_approvals.py` sends every ticket in the queue to a Slack channel with the buttons **Approve** and **Reject**. The message is updated when the ticket is decided, also if it was decided in the terminal or expired.

- Only Slack users on the `--approvers` list can approve. Others get a private message saying that nothing happened.
- Write `U0123ABCD=anna` to link a Slack user to the poolicy user `anna`. Then anna cannot approve her own agent's actions in Slack, and her approval counts as one of the four eyes.
- Every button click must be signed by Slack and at most 5 minutes old. Approve has a confirmation dialog, and a double click does not pay out twice.
- The proxy re-checks the rules at approval. If that fails, the code is shown in the message, and nothing is paid out.
- The message shows amount, order, customer ID and the masked payment method, but not the customer's name or email, because Slack is a third party.
- The Slack keys live only in this process, never in the agent's MCP setup.

**Setup:**

1. Create a Slack app at api.slack.com/apps with **From a manifest**, and paste [slack-app-manifest.json](slack-app-manifest.json). Install it in the workspace, and invite the bot to the channel with `/invite @poolicy`.
2. Slack must be able to reach your machine. Locally you can use a tunnel, e.g. `cloudflared tunnel --url http://localhost:3000`. Set the tunnel's address + `/slack/interactions` as the **Interactivity Request URL** in the app.
3. Start the service in your own terminal. You find the keys under **OAuth & Permissions** (Bot Token) and **Basic Information** (Signing Secret):

```bash
export SLACK_BOT_TOKEN=xoxb-your-token SLACK_SIGNING_SECRET=your-secret
```

```bash
python3 -m poolicy.slack_approvals --db ~/poolicy-data/poolicy.db --channel C0123ABCD --approvers U01ABCDEF
```

The channel ID is at the bottom of the channel's details. You find your user ID in your profile under **Copy member ID**.

**Important: the barrier only holds if the MCP server is the agent's only path to the data.**

- **Claude Desktop and other chat clients without file access:** the agent can only reach the data through the tools. This is the clean setup.
- **Claude Code and Codex** also have a shell and can read every file you can read, including `poolicy.db` and the audit log. Put the database somewhere the agent has no access to, and deny the path in the agent's permissions. The safe solution is to run the server as another user or on another machine.
- **Payments:** `LedgerPayments` only books in the database, and no money moves. A real provider is plugged in with a class that has the same `refund()` method and passes `idempotency_key` on.

## Running on a shared internal machine

Poolicy runs on one machine in the company's own network, and every employee's AI agent connects to it via MCP over HTTP with login. It is still local: nothing is in the cloud, and the existing systems (Shopify, mail, database, e-conomic, Billy) stay where they are. There is one shared queue, so colleagues can approve in the dashboard or Slack, and there is one audit log. The agents cannot read the database, because it is on another machine.

**Requirements:** Linux with systemd (e.g. Ubuntu 24.04 or Debian 12) and Python 3.11 or newer. The script installs the `python3-cryptography` package.

```bash
sudo sh deploy/install.sh
```

The script creates the system user `poolicy` and lays out the files like this:

| Path | Contents | Who can read |
|---|---|---|
| `/opt/poolicy` | The code. Tests and red-team files are not included | Everyone; only root can change |
| `/etc/poolicy/poolicy.env` | Addresses, HTTPS, secrets and the database key | root and poolicy |
| `/etc/poolicy/poolicy.config.json` | Which systems poolicy may reach | root and poolicy |
| `/etc/poolicy/policy.json` | The limits. Your own copy, which updates do not overwrite | root and poolicy |
| `/var/lib/poolicy` | Database (encrypted) and audit log | poolicy only |
| `/var/backups/poolicy` | Daily copies (encrypted), the latest 14 are kept | poolicy only |

Nothing is started the first time. Then do this:

1. Fill in `/etc/poolicy/poolicy.env`: addresses, certificate and secrets. Set `POOLICY_HOST=0.0.0.0` once HTTPS works.
2. Fill in `/etc/poolicy/poolicy.config.json` with the connectors you use (see [poolicy.config.example.json](poolicy.config.example.json)).
3. Create users. At least two must be able to approve, because large refunds and bookings need two (see "Four eyes"). Three is better if the approvers use agents themselves:

   ```bash
   sudo poolicy-admin add-user anna
   sudo poolicy-admin grant-role anna approver
   ```

4. Check the setup. `doctor` finds open file permissions, a broken audit log, missing secrets, missing HTTPS and too few approvers:

   ```bash
   sudo poolicy-admin doctor
   ```

5. Start the services:

   ```bash
   sudo systemctl enable --now poolicy-mcp poolicy-dashboard poolicy-backup.timer
   ```

Run `sudo sh deploy/install.sh` again to update the code. Data, setup and secrets are not touched, and running services are restarted.

**HTTPS:** The servers can run HTTPS themselves with `POOLICY_TLS_CERT` and `POOLICY_TLS_KEY`, e.g. with a certificate from the company's own CA. Nothing else needs to be installed. A reverse proxy in front can also be used. Without HTTPS, logins and tokens can be intercepted on the network, and `doctor` reports a failure.

**Encryption:** Customer names, mails, payment methods, customer messages and all content in the approval queue are encrypted in the database with AES-256-GCM. This also applies to the backups. IDs, amounts and status are not encrypted, so limits and lookups work. The audit log is not encrypted either, because it only contains tokens and not the real values.

- `install.sh` makes the key (`POOLICY_DB_KEY`) in `/etc/poolicy/poolicy.env` and installs `python3-cryptography`. That is the only package poolicy uses, and only for encryption.
- **Keep a copy of the key off the machine**, e.g. in a password manager. Without the key neither the database nor the backups can be read.
- A database from before encryption is encrypted when `install.sh` is run again. Older backups are still unencrypted after that, so delete them once a new backup has been taken.
- Every field is bound to its table and column. A value that has been moved or changed is detected, and a service without the key refuses to start.
- **Changing the key:** Put the old key in `POOLICY_DB_OLD_KEYS` and a new one from `sudo poolicy-admin gen-key` in `POOLICY_DB_KEY`. Run `sudo poolicy-admin encrypt-db`, restart the services, and remove the old key.
- Encryption protects against a stolen disk or backup, but not against someone with root on the running machine.

**The services** run as the `poolicy` user with systemd hardening: a read-only system, no access to home folders and no extra privileges. They restart themselves on failure. `/healthz` on ports 8765 and 8766 answers `ok` as long as the database answers, and can be used by your monitoring.

**Employees' agents** connect to `https://poolicy.example.local:8765/mcp` with login in the browser or an API token from `sudo poolicy-admin issue-token`. See "MCP over HTTP with login" above.

**Many at once:** The servers answer many clients at the same time, by default up to 32 connections per service (`POOLICY_MAX_CONNECTIONS`); more get `503` and retry. Lookups, mails and pages run concurrently, so a slow call to e.g. e-conomic does not hold others up. Whatever can move money or change data happens one at a time across all services: refunds, write tools, approvals and rejections. Otherwise two concurrent calls could both see room under a limit, and both be executed. Calls in the same case run one after another. A client that goes silent is disconnected after 15 seconds.

**Limits:**
- **Slack needs a public address.** Slack must be able to reach the machine from outside to send button clicks. If it cannot, use the dashboard.
- **Claude.ai also needs a public address.** Claude.ai runs at Anthropic and cannot reach an internal address. Claude Code and Claude Desktop on the company network can.
- **Backups are on the same machine.** Copy `/var/backups/poolicy` on to your normal backup, so the copies do not disappear together with the machine.

## Proxy in front of the model API

The MCP server protects what goes through poolicy's tools. A program can also send text directly to the model, e.g. a pasted mail. `model_proxy.py` sits between the program and the provider's API and hides names, emails, CPR numbers, cards, addresses and health terms in everything that is sent. The response gets the real values put back, so the program works as before.

```bash
python3 -m poolicy.model_proxy --upstream https://api.your-provider.com --audit ~/poolicy-data/model.audit.jsonl
```

Point the program at `http://127.0.0.1:8767` instead of the provider. Most SDKs have a base URL for this, e.g. `ANTHROPIC_BASE_URL` or `OPENAI_BASE_URL`. The API key is passed on unchanged and never logged. Send the `X-Poolicy-Session` header with a conversation ID, so the same person gets the same placeholder throughout the conversation, and conversations are kept apart.

The proxy knows no provider's format. It walks the whole JSON body and leaves only structural fields (`model`, `role`, `id` …) and tool schemas alone. The audit log gets the number and kinds of hidden values, never the content.

**Limits:** Streaming is passed through unchanged, so the program sees the placeholders instead of the real values. The provider still does not see them. Anything other than JSON, e.g. file uploads, is rejected. The proxy cannot read text in images.
