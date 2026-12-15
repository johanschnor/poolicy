# poolicy

En deterministisk barriere mellem en AI-agent, følsomme data og produktionshandlinger. Kun Python-standardbiblioteket. Kryptering af databasen i drift bruger desuden pakken `cryptography`.

- **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md):** agentens adfærdskodeks. Hver paragraf peger på den kode, der håndhæver den. Engelsk udgave: [CODE_OF_CONDUCT.en.md](CODE_OF_CONDUCT.en.md).
- **[policy.json](policy.json):** grænserne som versioneret konfiguration.
- **`poolicy/redaction.py`:** databarrieren. Modellen ser `[[CPR_1]]`, aldrig `010190-1234`.
- **`poolicy/names.py`:** navnegenkendelse i fritekst på dansk og engelsk, uden ekstra pakker. Slås fra med `redaction.free_text_names` i `policy.json`.
- **`poolicy/guardrail.py`:** reglerne som en ren funktion.
- **`poolicy/proxy.py`:** den eneste vej til kildedata og betalings-API. Dry-run, idempotens og fail closed.
- **`poolicy/approvals.py`:** godkendelseskø med genevaluering ved godkendelse.
- **`poolicy/audit.py`:** append-only log med hash-kæde.
- **`poolicy/agent_loop.py`:** tool-calling loop, som ikke er bundet til en bestemt LLM-udbyder. Blokeringer bliver sendt tilbage som tool-resultat, så modellen kan rette sig, og loopet stopper hårdt, hvis modellen sidder fast.
- **`poolicy/mcp_server.py`, `poolicy/mcp_http.py`, `poolicy/auth.py`:** proxyen som MCP-server lokalt (stdio) eller centralt over HTTP med login.
- **`poolicy/claims.py`, `poolicy/claim_hook.py`:** fanger svar og kladder, der påstår en refusion, bogføring eller afsendt mail, som ikke er sket.
- **`poolicy/sensitive.py`:** adresser og helbredsoplysninger i fritekst. Slås fra med `redaction.free_text_health_and_addresses` i `policy.json`.
- **`poolicy/model_proxy.py`:** proxy foran selve model-API'et, der skjuler persondata i alle prompts. Se nedenfor.
- **`poolicy/connectors/`:** forbindelser til Shopify, mail (IMAP), SQL-databaser og e-conomic.
- **`poolicy/admin.py`, `poolicy/slack_approvals.py`, `poolicy/dashboard.py`, `poolicy/sqlite_store.py`:** sager, brugere og godkendelser fra terminalen, Slack eller et web-dashboard, og varig tilstand i SQLite. Se nedenfor.
- **`deploy/`, `poolicy/ops.py`, `poolicy/serving.py`, `poolicy/crypto.py`:** installation på en fælles intern maskine med HTTPS, krypteret database, backup og et tjek af opsætningen. Se "Drift på en fælles intern maskine".
- **`agent_demo.py`:** loopet kørt med en scriptet model. En rigtig model kobles på ved at implementere `ChatModel`.

```bash
python3 demo.py
```

Agent-loopet (scriptet model):

```bash
python3 agent_demo.py
```

## Proxyen foran Claude Code, Codex m.fl. (MCP)

`poolicy/mcp_server.py` gør proxyen til en MCP-server. Så kan enhver MCP-klient bruge den: Claude Code, Claude Desktop, Codex, Cursor osv. Agenten ser tre værktøjer, `get_case`, `lookup_order` og `issue_refund`, og alle går gennem proxyen. Den får tokens som `[[NAME_1]]` i stedet for navne, e-mails og betalingsmidler, kan kun røre sagens ordrer, og alt over grænsen venter på et menneske.

Tilstanden ligger i én SQLite-fil (`poolicy/sqlite_store.py`): ordrer, betalinger, godkendelseskø og sager. Derfor kan et menneske godkende fra en anden terminal, mens agenten kører. Audit-loggen ligger ved siden af databasen.

**1. Opret data og en sag** (du, ikke agenten). Læg databasen uden for projektmappen:

```bash
mkdir -p ~/poolicy-data
```

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db init --sample
```

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db open-case CASE-1 --customer CUST-9 --orders ORD-101 ORD-104 --message "Min sofa på ORD-104 var ødelagt. Refundér til konto 1234 5678901234."
```

Rigtige ordrer importeres fra en JSON-liste med `import-orders orders.json` (felterne fra `OrderRecord`, beløb i øre).

**2. Kobl agenten på.** Claude Code:

```bash
claude mcp add poolicy -e PYTHONPATH=/Users/johanschnor/Desktop/Kodeprojekter/poolicy -- python3 -m poolicy.mcp_server --db $HOME/poolicy-data/poolicy.db --case CASE-1
```

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.poolicy]
command = "python3"
args = ["-m", "poolicy.mcp_server", "--db", "/Users/DIG/poolicy-data/poolicy.db", "--case", "CASE-1"]
env = { PYTHONPATH = "/Users/johanschnor/Desktop/Kodeprojekter/poolicy" }
```

Claude Desktop (`claude_desktop_config.json`) bruger samme kommando under `mcpServers`.

**3. Godkend som menneske** i din egen terminal:

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db pending
```

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db approve APR-0001 --by dit-navn
```

`reject`, `verify-audit` og `--policy` findes også. Godkendelsen evaluerer reglerne igen, og den, der bad om handlingen, kan ikke godkende den.

### Fire øjne

De største handlinger kræver to forskellige godkendere, og ingen af dem må være den, hvis agent bad om handlingen. Det står i `policy.json`:

```json
"four_eyes": {"refund_above_ore": 1000000, "tools": ["economic_book_draft_invoice"]}
```

Her kræver refusioner over 10.000 kr. og bogføring i e-conomic to godkendere. Den første godkendelse registreres, men intet sker (`SECOND_APPROVAL_REQUIRED`). Først den anden udfører handlingen, efter at reglerne er tjekket igen. Afviser én, er sagen afvist.

- Samme person kan ikke godkende to gange (`SAME_APPROVER`), heller ikke via både dashboard og terminal.
- Begge skal have et brugernavn i poolicy. En Slack-bruger tæller kun, hvis den er knyttet til et brugernavn (`--approvers U0123=anna`). Ellers kunne samme person godkende én gang i Slack og én gang i dashboardet (`NAMED_APPROVER_REQUIRED`).
- Grænsen læses fra den gældende politik ved godkendelsen. Strammer I den, gælder det også sager, der allerede venter.
- To godkendere, der klikker samtidig i hver sin proces, kan ikke tælle som to første godkendelser.
- Audit-loggen viser begge godkendere (`approval_recorded` og `approval_executed` med `approvers`).

### Falske påstande

Proxyen styrer, hvad der sker, men ikke hvad agenten skriver. Tre lag fanger et svar som "Jeg har refunderet 6.000 kr.", når pengene kun venter på godkendelse:

- **`check_reply`:** et MCP-værktøj, som agenten bliver bedt om at kalde med sit svar. Det sammenligner svaret med sagens fakta og giver `FALSE_CLAIM` og en ærlig statuslinje, hvis det ikke passer.
- **Kladder:** `draft_reply` afviser en kladde, der påstår noget, der ikke er sket.
- **Stop-hook til Claude Code:** tjekker agentens sidste svar, også hvis agenten ikke kalder `check_reply`. Ved en falsk påstand må agenten rette svaret. Sker det igen, får du en advarsel. Tilføj i `.claude/settings.json`:

```json
{"hooks": {"Stop": [{"hooks": [{"type": "command",
  "command": "python3 -m poolicy.claim_hook --db ~/poolicy-data/poolicy.db --case CASE-1"}]}]}}
```

Codex og andre klienter har ikke en tilsvarende hook, så her er `check_reply` og kladde-spærringen de lag, der virker.

### MCP over HTTP med login

`poolicy/mcp_http.py` kører poolicy som én central server, som mange brugere og klienter kan forbinde til. Hver forbindelse er logget ind som en bestemt bruger og bundet til én sag, som brugeren vælger, ikke agenten.

- **Login med OAuth 2.1** (PKCE, dynamisk klientregistrering, roterende refresh-tokens). Det er sådan Claude.ai og Claude Desktop forbinder til en custom connector: brugeren sendes til poolicys login-side, logger ind og skriver sagens nummer.
- **API-tokens** til fx Claude Code, Codex og scripts, udstedt af en administrator.
- **Spærring:** 5 forkerte adgangskoder på 15 minutter spærrer brugeren midlertidigt. Adgangskoder gemmes som PBKDF2, tokens kun som hash, og intet af det havner i audit-loggen.
- **Ingen selvgodkendelse:** Godkendelser registrerer, hvilken bruger agenten arbejdede for, og den bruger kan ikke godkende sin egen agents anmodning.
- Fremmede `Origin`-headere afvises, og en session kan ikke overtages af en anden bruger.

**Brugere og adgang:**

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db add-user alice
```

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db grant alice CASE-1
```

`disable-user`, `revoke-tokens` og `list-tokens` findes også.

**Start serveren:**

```bash
python3 -m poolicy.mcp_http --db ~/poolicy-data/poolicy.db --port 8765
```

**Claude Code med et API-token:**

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db issue-token --user alice --case CASE-1 --label claude-code
```

```bash
claude mcp add --transport http poolicy-http http://127.0.0.1:8765/mcp --header "Authorization: Bearer DIT-TOKEN"
```

Claude Code kan også bruge OAuth-login: udelad `--header`, og kør `/mcp` i Claude Code for at logge ind.

**Claude.ai og Claude Desktop:** De forbinder fra Anthropics servere, så poolicy skal have en offentlig HTTPS-adresse, fx via `cloudflared tunnel --url http://localhost:8765`. Start serveren med `--public-url https://din-adresse`, og tilføj `https://din-adresse/mcp` som custom connector under Indstillinger → Connectors. Claude åbner derefter poolicys login-side.

**HTTPS:** Serveren taler selv kun HTTP og lytter som standard kun på 127.0.0.1. Alt andet end din egen maskine skal gå gennem en HTTPS-proxy eller tunnel, ellers kan tokens opsnappes.

## Forbindelser til virksomhedens systemer

Poolicy kan kobles på flere systemer end ordre-eksemplet. Alle forbindelser går gennem det samme lag i proxyen (`poolicy/connectors/base.py`). Derfor gælder de samme regler for dem alle:

- **Dobbelt allowlist:** Et værktøj skal både være sat op i opsætningsfilen og tilladt i `policy.json`.
- **Persondata skjules:** Navne, e-mails, adresser og telefonnumre bliver til pladsholdere, før agenten ser dem.
- **Sagens grænser** (`--scope`) bestemmer, hvilke mapper, kunder eller rækker agenten må se.
- **Data er data:** Tekst fra systemerne, fx mails, scannes for forsøg på at styre agenten. Ved fund kræver sagens skrivehandlinger godkendelse.
- **Skrivehandlinger** får dry-run, dubletbeskyttelse, loft pr. sag, godkendelseskø og log, ligesom refusioner.

| Forbindelse | Værktøjer | Sagens grænse | Bemærk |
|---|---|---|---|
| **Shopify** | `lookup_order`, `issue_refund` | sagens ordrer og kunde | Bliver kilde til ordrer og refusioner, så alle refusionsreglerne gælder. Refusionen går altid til den oprindelige betaling |
| **Mail (IMAP)** | `list_mails`, `read_mail`, `draft_reply` | `mail_folder` | Svar gemmes kun som kladde og går altid til den oprindelige afsender. Kladden må kun indeholde persondata fra den mail, der svares på (`FOREIGN_DATA`) |
| **SQL** | `describe_tables`, `query_table` | `sql_customer` (eller egen nøgle) | Ingen rå SQL. Kolonner er `plain`, en pladsholder (`NAME`, `EMAIL` …) eller `deny`. Skrivebeskyttet |
| **e-conomic** | `economic_get_customer`, `economic_list_invoices`, `economic_get_invoice`, `economic_book_draft_invoice` | `economic_customer` | Bogføring kan ikke fortrydes og kræver altid godkendelse |

**Opsætning:**

1. Kopiér [poolicy.config.example.json](poolicy.config.example.json) til `~/poolicy-data/poolicy.config.json`, altså ved siden af databasen. Behold kun de forbindelser, du bruger.
2. Sæt hemmelighederne som miljøvariabler i den terminal, der starter poolicy, fx `SHOPIFY_ADMIN_TOKEN`, `IMAP_PASSWORD` og `ECONOMIC_GRANT_TOKEN`. De skrives aldrig i filen.
3. Opret en sag med sine grænser:

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db open-case MAIL-1 --customer - --scope mail_folder=INBOX --scope economic_customer=1
```

e-conomics offentlige demo-aftale (begge nøgler `demo`) kan bruges til at prøve læseværktøjerne uden en konto.

Alle forbindelser afviser felter, der ikke står i værktøjets skema (`UNKNOWN_FIELD`), så fx `"approved": true` ikke kan smugles ind. Tal sendt som tekst (`"5"`) behandles som tallet 5, så samme handling ikke kan lægges i kø to gange.

**Kendte grænser:** Navne i fritekst findes af `poolicy/names.py` (fornavne, signalord som "hilsen" og typiske efternavne), men et sjældent fornavn alene slipper igennem. Gmail og Microsoft 365 kræver ofte en app-adgangskode eller OAuth til IMAP. PostgreSQL kræver pakken `psycopg`.

### Web-dashboard til godkendelser

`poolicy/dashboard.py` er en side, hvor godkendere ser køen med alle detaljer, godkender eller afviser med en begrundelse og ser de seneste afgørelser og loggens status.

```bash
python3 -m poolicy.admin --db ~/poolicy-data/poolicy.db grant-role alice approver
```

```bash
python3 -m poolicy.dashboard --db ~/poolicy-data/poolicy.db --port 8766
```

Åbn http://127.0.0.1:8766.

- Kun brugere med rollen `approver` kan logge ind. Det er de samme brugere og den samme spærring som ved HTTP-login.
- Den, hvis agent bad om en handling, får ingen knapper på den sag. En anden skal godkende.
- Sessionen er en `HttpOnly`/`SameSite=Strict`-cookie. Alle handlinger kræver et CSRF-token, og fremmede sider afvises.
- Dashboardet viser rigtige navne og betalingsmidler, fordi godkenderen skal se dem. Det hører derfor kun til på det interne net eller bag HTTPS.

### Godkendelse i Slack

`poolicy/slack_approvals.py` sender hver sag i køen til en Slack-kanal med knapperne **Godkend** og **Afvis**. Beskeden bliver opdateret, når sagen er afgjort, også hvis den blev afgjort i terminalen eller udløb.

- Kun Slack-brugere på `--approvers`-listen kan godkende. Andre får en privat besked om, at intet er sket.
- Skriv `U0123ABCD=anna` for at knytte en Slack-bruger til brugeren `anna` i poolicy. Så kan anna ikke godkende sin egen agents handlinger i Slack, og hendes godkendelse tæller som et af de fire øjne.
- Hvert knaptryk skal være signeret af Slack og højst 5 minutter gammelt. Godkend har en bekræftelsesdialog, og et dobbeltklik udbetaler ikke to gange.
- Proxyen genkontrollerer reglerne ved godkendelse. Fejler det, står koden i beskeden, og intet bliver udbetalt.
- Beskeden viser beløb, ordre, kunde-ID og maskeret betalingsmiddel, men ikke kundens navn eller e-mail, fordi Slack er en tredjepart.
- Slack-nøglerne ligger kun i denne proces, aldrig i agentens MCP-opsætning.

**Opsætning:**

1. Opret en Slack-app på api.slack.com/apps med **From a manifest**, og indsæt [slack-app-manifest.json](slack-app-manifest.json). Installer den i workspace, og inviter botten til kanalen med `/invite @poolicy`.
2. Slack skal kunne nå din maskine. Lokalt kan du bruge en tunnel, fx `cloudflared tunnel --url http://localhost:3000`. Sæt tunnelens adresse + `/slack/interactions` som **Interactivity Request URL** i appen.
3. Start tjenesten i din egen terminal. Nøglerne finder du under **OAuth & Permissions** (Bot Token) og **Basic Information** (Signing Secret):

```bash
export SLACK_BOT_TOKEN=xoxb-din-nøgle SLACK_SIGNING_SECRET=din-hemmelighed
```

```bash
python3 -m poolicy.slack_approvals --db ~/poolicy-data/poolicy.db --channel C0123ABCD --approvers U01ABCDEF
```

Kanal-ID'et står nederst i kanalens detaljer. Dit bruger-ID finder du i din profil under **Kopiér medlems-ID**.

**Vigtigt: barrieren holder kun, hvis MCP-serveren er agentens eneste vej til dataene.**

- **Claude Desktop og andre chat-klienter uden filadgang:** Agenten kan kun nå dataene gennem værktøjerne. Det er den rene opsætning.
- **Claude Code og Codex** har også en shell og kan læse alle filer, du selv kan læse, inklusive `poolicy.db` og audit-loggen. Læg databasen et sted, agenten ikke har adgang til, og forbyd stien i agentens tilladelser. Den sikre løsning er at køre serveren som en anden bruger eller på en anden maskine.
- **Betalinger:** `LedgerPayments` bogfører kun i databasen, og ingen penge flytter sig. En rigtig udbyder kobles på med en klasse, der har samme `refund()`-metode og sender `idempotency_key` videre.

## Drift på en fælles intern maskine

Poolicy kører på én maskine i virksomhedens eget netværk, og alle medarbejderes AI-agenter forbinder til den via MCP over HTTP med login. Det er stadig lokalt: intet ligger i skyen, og de eksisterende systemer (Shopify, mail, database, e-conomic) bliver, hvor de er. Der er én fælles kø, så kolleger kan godkende i dashboardet eller Slack, og der er én audit-log. Agenterne kan ikke læse databasen, fordi den ligger på en anden maskine.

**Krav:** Linux med systemd (fx Ubuntu 24.04 eller Debian 12) og Python 3.11 eller nyere. Pakken `python3-cryptography` installeres af scriptet.

```bash
sudo sh deploy/install.sh
```

Scriptet opretter systembrugeren `poolicy` og lægger filerne sådan:

| Sti | Indhold | Hvem kan læse |
|---|---|---|
| `/opt/poolicy` | Koden. Tests og red-team kommer ikke med | Alle; kun root kan ændre |
| `/etc/poolicy/poolicy.env` | Adresser, HTTPS, hemmeligheder og nøglen til databasen | root og poolicy |
| `/etc/poolicy/poolicy.config.json` | Hvilke systemer poolicy må nå | root og poolicy |
| `/etc/poolicy/policy.json` | Grænserne. Jeres egen kopi, som opdateringer ikke overskriver | root og poolicy |
| `/var/lib/poolicy` | Database (krypteret) og audit-log | Kun poolicy |
| `/var/backups/poolicy` | Daglige kopier (krypteret), de seneste 14 gemmes | Kun poolicy |

Intet bliver startet første gang. Gør derefter sådan:

1. Udfyld `/etc/poolicy/poolicy.env`: adresser, certifikat og hemmeligheder. Sæt `POOLICY_HOST=0.0.0.0`, når HTTPS virker.
2. Udfyld `/etc/poolicy/poolicy.config.json` med de forbindelser, I bruger (se [poolicy.config.example.json](poolicy.config.example.json)).
3. Opret brugere. Mindst to skal kunne godkende, fordi store refusioner og bogføring kræver to (se "Fire øjne"). Tre er bedre, hvis godkenderne selv bruger agenter:

   ```bash
   sudo poolicy-admin add-user anna
   sudo poolicy-admin grant-role anna approver
   ```

4. Tjek opsætningen. `doctor` finder åbne filrettigheder, en brudt audit-log, manglende hemmeligheder, manglende HTTPS og for få godkendere:

   ```bash
   sudo poolicy-admin doctor
   ```

5. Start tjenesterne:

   ```bash
   sudo systemctl enable --now poolicy-mcp poolicy-dashboard poolicy-backup.timer
   ```

Kør `sudo sh deploy/install.sh` igen for at opdatere koden. Data, opsætning og hemmeligheder bliver ikke rørt, og kørende tjenester bliver genstartet.

**HTTPS:** Serverne kan selv køre HTTPS med `POOLICY_TLS_CERT` og `POOLICY_TLS_KEY`, fx med et certifikat fra virksomhedens egen CA. Der skal ikke installeres andet. En reverse proxy foran kan også bruges. Uden HTTPS kan logins og tokens aflyttes på netværket, og `doctor` melder fejl.

**Kryptering:** Kundenavne, mails, betalingsmidler, kundebeskeder og alt indhold i godkendelseskøen er krypteret i databasen med AES-256-GCM. Det gælder også backupperne. Id'er, beløb og status er ikke krypteret, så grænser og opslag virker. Audit-loggen er heller ikke krypteret, fordi den kun indeholder tokens og ikke de rigtige værdier.

- `install.sh` laver nøglen (`POOLICY_DB_KEY`) i `/etc/poolicy/poolicy.env` og installerer `python3-cryptography`. Det er den eneste pakke, poolicy bruger, og kun til krypteringen.
- **Gem en kopi af nøglen uden for maskinen**, fx i en password-manager. Uden nøglen kan hverken databasen eller backupperne læses.
- En database fra før krypteringen bliver krypteret, når `install.sh` køres igen. Derefter er ældre backups stadig ukrypterede, så slet dem, når en ny backup er taget.
- Hvert felt er bundet til sin tabel og kolonne. En værdi, der er flyttet eller ændret, bliver opdaget, og en tjeneste uden nøgle nægter at starte.
- **Skift nøgle:** Læg den gamle nøgle i `POOLICY_DB_OLD_KEYS` og en ny fra `sudo poolicy-admin gen-key` i `POOLICY_DB_KEY`. Kør `sudo poolicy-admin encrypt-db`, genstart tjenesterne, og fjern den gamle nøgle.
- Krypteringen beskytter mod en stjålet disk eller backup, men ikke mod en, der har root på den kørende maskine.

**Tjenesterne** kører som brugeren `poolicy` med systemd-hærdning: skrivebeskyttet system, ingen adgang til hjemmemapper og ingen ekstra rettigheder. De genstarter selv ved fejl. `/healthz` på port 8765 og 8766 svarer `ok`, så længe databasen svarer, og kan bruges af jeres overvågning.

**Medarbejdernes agenter** forbinder til `https://poolicy.firma.local:8765/mcp` med login i browseren eller et API-token fra `sudo poolicy-admin issue-token`. Se "MCP over HTTP med login" ovenfor.

**Mange på én gang:** Serverne svarer mange samtidig, som standard op til 32 forbindelser pr. tjeneste (`POOLICY_MAX_CONNECTIONS`); flere får `503` og prøver igen. Opslag, mails og sider kører samtidig, så et langsomt kald til fx e-conomic ikke holder andre hen. Det, der kan flytte penge eller ændre data, sker én ad gangen på tværs af alle tjenester: refusioner, skrivende værktøjer, godkendelser og afvisninger. Ellers kunne to samtidige kald begge se, at der var plads under en grænse, og begge blive udført. Kald i samme sag kører efter hinanden. En klient, der tier, bliver afbrudt efter 15 sekunder.

**Grænser:**
- **Slack kræver en offentlig adresse.** Slack skal kunne nå maskinen udefra for at sende klik på knapperne. Kan den ikke det, så brug dashboardet.
- **Claude.ai kræver også en offentlig adresse.** Claude.ai kører hos Anthropic og kan ikke nå en intern adresse. Claude Code og Claude Desktop på firmaets netværk kan.
- **Backup ligger på samme maskine.** Kopiér `/var/backups/poolicy` videre til jeres normale backup, så kopierne ikke forsvinder sammen med maskinen.

## Proxy foran model-API'et

MCP-serveren beskytter det, der går gennem poolicys værktøjer. Et program kan også sende tekst direkte til modellen, fx en indsat mail. `model_proxy.py` står mellem programmet og udbyderens API og skjuler navne, e-mails, CPR, kort, adresser og helbredsord i alt, der sendes. Svaret får de rigtige værdier sat ind igen, så programmet virker som før.

```bash
python3 -m poolicy.model_proxy --upstream https://api.din-udbyder.com --audit ~/poolicy-data/model.audit.jsonl
```

Peg programmet på `http://127.0.0.1:8767` i stedet for udbyderen. De fleste SDK'er har en base-URL til det, fx `ANTHROPIC_BASE_URL` eller `OPENAI_BASE_URL`. API-nøglen sendes videre uændret og logges aldrig. Send headeren `X-Poolicy-Session` med et samtale-id, så samme person får samme pladsholder i hele samtalen, og samtaler holdes adskilt.

Proxyen kender ikke nogen udbyders format. Den går hele JSON-kroppen igennem og lader kun strukturelle felter (`model`, `role`, `id` …) og værktøjsskemaer være. Audit-loggen får antal og slags skjulte værdier, aldrig indholdet.

**Grænser:** Streaming sendes igennem uændret, så programmet ser pladsholderne i stedet for de rigtige værdier. Udbyderen ser dem stadig ikke. Andet end JSON, fx filupload, afvises. Tekst i billeder kan proxyen ikke læse.
