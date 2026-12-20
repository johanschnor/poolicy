# poolicy for JavaScript

The core of [poolicy](https://github.com/johanschnor/poolicy) for Node.js: hide sensitive data before text reaches an AI model, put it back afterwards, and keep a log that shows if anyone has changed it. No dependencies. Node.js 18 or later.

```bash
npm install poolicy
```

Used in [Cashfloow](https://github.com/johanschnor/cashfloow), where it keeps private customers' names, emails and CPR numbers out of what Claude sees.

## Hide and restore

```js
import { Vault } from "poolicy";

const vault = new Vault("case-1", { detectNames: true, detectProse: true });
vault.register("Mette Kragh", "PERSON");          // values you know are sensitive

const forModel = vault.redact({
  customer: "Mette Kragh",
  note: "Venlig hilsen Karsten Brøgger, Skovvej 3, 2. th. Jeg er sygemeldt. CPR 010190-1234, kort 4111 1111 1111 1111.",
  amount: 4000,
});
// { customer: "[[PERSON_1]]",
//   note: "Venlig hilsen [[NAME_3]], [[ADDRESS_1]]. Jeg er [[HEALTH_1]]. CPR [[CPR_1]], kort [[CARD_1]].",
//   amount: 4000 }
// (NAME_1 and NAME_2 went to "Mette Kragh" and "Mette", found by name detection in the customer field.)

vault.resolve("Send a reminder to [[PERSON_1]]");  // "Send a reminder to Mette Kragh"
vault.resolve("[[PERSON_7]]");                     // throws UnknownTokenError: the model made it up
```

`redact()` walks strings in objects and arrays and leaves keys, numbers and booleans alone. What it hides:

| Kind | How |
|---|---|
| Values you `register()` | Exactly, longest first. Values under 4 characters only as whole words. |
| `EMAIL`, `IBAN`, `CARD` (Luhn-checked), `ACCOUNT` (Danish reg. + account), `CPR` (valid day and month), `PHONE` | Patterns |
| `NAME` with `detectNames` | First-name list, cue words ("Venlig hilsen", "Dear") and typical surnames, Danish and English |
| `ADDRESS`, `HEALTH` with `detectProse` | Danish and English street addresses, and health terms (GDPR art. 9) |

Name and health detection are heuristics: they would rather hide too much than too little, and they do not catch everything.

## Tamper-evident log

```js
import { AuditLog } from "poolicy";

const log = new AuditLog("/path/to/audit.jsonl");   // created with permissions 0600
log.append("tool_call", { tool: "customer", persons_hidden: 2 });
log.verify();   // false if an entry has been changed, removed or reordered
```

Log tokens and counts, never the raw values. The format is the same as the Python package's, so a log written by one can be verified by the other. One process writes at a time (the Python version also locks the file across processes).

## Also in the package

- `scanTaint(text)`: text that tries to steer the agent (fake system messages, "ignore your rules", internal tool names).
- `falseClaims(text, { executed })`: a reply that says a refund, booking or sent mail happened when it did not.
- `evaluateRefund({...})` and `loadPolicy()`: poolicy's deterministic refund rules, from the same `policy.json`.
- `detectNames(text)`, `detectSensitive(text)`, `formatDkk(ore)`.

## Same rules as the Python package

The JavaScript core is a port of the Python modules `redaction`, `names`, `sensitive`, `audit`, `taint`, `policy`, `guardrail` and `claims`. Both are tested against the same cases in [`testdata/vectors.json`](../testdata/vectors.json), written from the Python code by `scripts/make_vectors.py`. JavaScript's `\b` and `\w` only know ASCII, so the patterns are translated to treat æ, ø, å and other letters like Python does (`src/pyre.js`).

One difference: JavaScript has no separate float type, so an amount of `500.0` is the integer `500` and passes the integer check in `evaluateRefund`. `500.5` is refused in both.

The proxy, the MCP servers, approvals in Slack and the web dashboard are in the Python package.

## Tests

```bash
npm test                              # JavaScript, including the shared cases
python3 ../scripts/make_vectors.py --check  # Python against the same cases
```

## Licence

MIT
