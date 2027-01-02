# ShieldPrompt — Setup & Usage

This guide walks you through installing ShieldPrompt, wiring it into
Claude Code, and using it from the CLI or Python.

**Contents**

1. [Setup Claude Code](#1-setup-claude-code)
2. [Install the package](#2-install-the-package)
3. [CLI usage](#3-cli-usage)
4. [Python library](#4-python-library)
5. [FastAPI middleware](#5-fastapi-middleware)
6. [What ShieldPrompt detects](#6-what-shieldprompt-detects)
7. [FAQ & gotchas](#7-faq--gotchas)

---

## 1. Setup Claude Code

ShieldPrompt includes an MCP helper, not a pre-send privacy filter. A model sees
its prompt before it invokes a tool. Do not paste secrets into Claude and expect
`shield_mask` to hide them retroactively. Use the local CLI or Python library
before text enters any model context; review masked output before sending.

### Prerequisites


| What                | Check with          | If missing                                               |
| ------------------- | ------------------- | -------------------------------------------------------- |
| Python 3.9 to 3.14  | `python3 --version` | Install from https://www.python.org/downloads            |
| Claude Code CLI     | `claude --version`  | Install from https://docs.claude.com/en/docs/claude-code |

### Step 1 — Install ShieldPrompt

```bash
pip install --upgrade git+https://github.com/modelpath-dev/ShieldPrompt
```

This guide installs from GitHub because the version on PyPI (0.1.5) is older and
needs pip and Python 3.12 or below.

Then install the spaCy model that finds names, companies and places. Run this
again after every upgrade, because the model has to match the spaCy version:

```bash
python -m spacy download en_core_web_sm
```

ShieldPrompt does not install model packages during a request. Missing models
cause a clear failure rather than silently reducing privacy protection.

### Step 2 — Register the MCP server with Claude Code

Run this **one command** — it writes the required JSON into Claude Code's
config for you, no manual editing:

```bash
claude mcp add shieldprompt -- python -m shieldprompt.mcp_server
```

That's it. Verify it was added:

```bash
claude mcp list
```

You should see `shieldprompt` in the output.

> **Prefer to edit JSON yourself?** Add this block to your Claude Code
> settings (`~/.claude.json` for user-scope, or `.mcp.json` in your project
> for project-scope):
>
> ```json
> {
>   "mcpServers": {
>     "shieldprompt": {
>       "command": "python",
>       "args": ["-m", "shieldprompt.mcp_server"]
>     }
>   }
> }
> ```

### Step 3 — Restart Claude Code

Close and reopen your Claude Code session. The ShieldPrompt tools will
now be available: `shield_mask`, `shield_inspect`, `shield_clear`.

### Step 4 — Keep originals outside the model context

Try MCP only with synthetic, non-sensitive examples. It does not automatically
protect a conversation, intercept files, or mask prompts before Claude receives
them. Inspection returns entity types and positions, never original values.
The MCP server deliberately does not expose unmask or vault-export tools.

For real data, run masking in a local terminal first:

```bash
shieldprompt mask --file input.txt --save-vault private.vault.json > masked.txt
```

Review `masked.txt`, then send only that file's contents to the model. Keep
`input.txt` and `private.vault.json` out of the model's accessible files, prompts,
and tools. Restore the response locally, not through a model-visible tool:

```bash
shieldprompt unmask --file response.txt --vault private.vault.json
```

Detection is best effort: even a functioning detector can miss sensitive values.
Do not treat masked output as a guarantee that no personal data remains.

---

## 2. Install the package

```bash
pip install --upgrade git+https://github.com/modelpath-dev/ShieldPrompt
python -m spacy download en_core_web_sm
```

Optional extras (install only if you need them):


| Extra     | What it adds                                                       |
| --------- | ------------------------------------------------------------------ |
| `ner`     | HuggingFace transformer NER as a fallback/alternative to Presidio. |
| `fastapi` | The FastAPI / Starlette middleware.                                |
| `all`     | Everything.                                                        |

```bash
pip install --upgrade "shieldprompt[fastapi] @ git+https://github.com/modelpath-dev/ShieldPrompt"
```

The core install includes Presidio and spaCy but not the `en_core_web_sm` model.
Without the model, name, company and place detection stops with an error.

---

## 3. CLI usage

Three commands are installed: `shieldprompt` (full), `pii` (shortcut for
masking), `retrace` (shortcut for unmasking).

For `mask`, `unmask`, and `inspect` (including aliases), provide either
positional text or `--file`, not both. Omit both to read piped stdin.

```bash
# --- masking ---
pii "My email is alice@example.com"                    # one-liner
echo "Call +1-415-555-1234" | pii                      # from stdin
pii --file notes.txt --in-place                        # file in place (+ sidecar vault)
pii "text" --entities EMAIL_ADDRESS CREDIT_CARD        # only these types
pii "text" --no-ner                                    # regex-only, skip Presidio

# --- unmasking ---
retrace --file notes.txt --in-place                    # uses sidecar automatically

# --- inspect what would be detected (no masking) ---
shieldprompt inspect "Alice works at alice@acme.com"
shieldprompt inspect --file notes.txt --json           # types and positions, not the values

# --- dump a sidecar vault for debugging ---
shieldprompt map --file notes.txt --json   # includes original values, even as JSON — keep private
```

To try an explicit vault without a spaCy model, run both commands in a new,
private directory. The vault contains plaintext, so use a fresh path and
keep it out of Git. Restore the email with the vault from the same run.

```bash
pii "Email alice@example.com" --no-ner --save-vault my_vault.json
# Email [EMAIL_ADDRESS_1]
retrace "Hi [EMAIL_ADDRESS_1]" --vault my_vault.json
# Hi alice@example.com
```

To inspect this vault, run `shieldprompt map --vault my_vault.json`.

Plain `shieldprompt inspect` can display the matched text; add `--json` when
you need entity types and exact character offsets without including the values.

**Example: read exact spans from JSON.** The offsets are zero-based Python
string indices. `start` is inclusive and `end` is exclusive, so
`text[start:end]` returns the matched substring. Python string indices count
Unicode code points, not UTF-8 bytes; the `👋` character here occupies one
index.

```bash
shieldprompt inspect '👋 alice@example.com or bob@example.com' --no-ner --json
```

Output:

```json
[
  {
    "entity_type": "EMAIL_ADDRESS",
    "start": 2,
    "end": 19,
    "score": 1.0
  },
  {
    "entity_type": "EMAIL_ADDRESS",
    "start": 23,
    "end": 38,
    "score": 1.0
  }
]
```

Use the original text locally to display each matched value:

```python
import json
import subprocess

text = "👋 alice@example.com or bob@example.com"
result = subprocess.run(
    ["shieldprompt", "inspect", text, "--no-ner", "--json"],
    check=True,
    capture_output=True,
    text=True,
)
spans = json.loads(result.stdout)

for span in spans:
    start, end = span["start"], span["end"]
    print(f"{start}:{end} -> {text[start:end]}")
```

Output:

```text
2:19 -> alice@example.com
23:38 -> bob@example.com
```

An input with no detected matches returns an empty JSON array:

```bash
shieldprompt inspect 'hello' --no-ner --json
```

```json
[]
```

The JSON output contains entity types and positions, not the matched values.
The Python example retrieves values only from the original local string.

**Example: inspection versus default URL masking.**

`inspect` can report more entity types than `mask` masks by default.
Run `shieldprompt entities` to see the supported types and their defaults:
`URL` is a regex-detected type with a default of `no`.

```console
$ shieldprompt inspect 'https://example.org/demo' --no-ner --json
[
  {
    "entity_type": "URL",
    "start": 0,
    "end": 24,
    "score": 1.0
  }
]
$ shieldprompt mask 'https://example.org/demo' --no-ner
https://example.org/demo
$ shieldprompt mask 'https://example.org/demo' --no-ner --entities URL
[URL_1]
```

An explicit `--entities URL` selects **only** URLs; it replaces rather than
extends the default masking set. Other types, including normally masked email
addresses, are left unchanged. Include every entity type you want to mask and
review the resulting text before sending it to a model.

**Example: mask a file and unmask it back.**

```bash
(
  work=$(mktemp -d) || exit 1
  cd "$work" || exit 1

  # starting file
  echo "Email alice@example.com about the invoice." > notes.txt || exit 1

  # mask in place (writes notes.txt + notes.txt.shieldprompt.vault.json)
  pii --file notes.txt --in-place --no-ner --entities EMAIL_ADDRESS || exit 1

  cat notes.txt || exit 1
  # → Email [EMAIL_ADDRESS_1] about the invoice.

  # unmask using the sidecar vault automatically
  retrace --file notes.txt --in-place || exit 1

  cat notes.txt || exit 1
  # → Email alice@example.com about the invoice.

  printf 'Recovery files: %s\n' "$work"
)
```

The subshell leaves your starting directory unchanged. Each run uses a fresh
private directory. The file `notes.txt.shieldprompt.vault.json` still holds the
original address after restoration. Preserve existing recovery files and use a
fresh directory for the next run.

Vault files are written with `0600` permissions (owner-only). **Treat
them like password files** — anyone who reads the vault can re-identify
every redaction.

---

## 4. Python library

```python
from shieldprompt import Shield, Vault

shield = Shield(vault=Vault())

masked = shield.mask("Email alice@example.com or call +1-415-555-1234")
# → "Email [EMAIL_ADDRESS_1] or call [PHONE_NUMBER_1]"

original = shield.unmask(masked)
# → "Email alice@example.com or call +1-415-555-1234"
```

On a server, do this for every user or request. A plain `Shield()` reuses the
vault of the current context. Later calls on the same thread, and async tasks
started from it, can share that vault, so one user's values could be restored for
another.

Pick specific entity types:

```python
from shieldprompt import Shield
from shieldprompt.entities import EntityType

shield = Shield(entities={EntityType.EMAIL_ADDRESS, EntityType.CREDIT_CARD})
```

Wrap an LLM call with the decorator:

```python
from shieldprompt import mask_pii
from openai import OpenAI

client = OpenAI()

@mask_pii(entities=["EMAIL_ADDRESS", "PHONE_NUMBER", "PERSON"])
def ask_llm(prompt: str) -> str:
    reply = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": prompt}],
    )
    return reply.choices[0].message.content

answer = ask_llm("Draft a reply to alice@example.com about Friday.")
# `answer` still mentions alice@example.com — the model never saw it.
```

To see exactly what the decorator sends and returns without calling any API, use a local echo function instead:

```python
from shieldprompt import mask_pii

seen = []

@mask_pii(entities=["EMAIL_ADDRESS"], use_ner=False)
def echo(prompt: str) -> str:
    seen.append(prompt)  # what the wrapped function receives
    return prompt

result = echo("Send to alice@example.com")
print(seen)    # ['Send to [EMAIL_ADDRESS_1]']
print(result)  # Send to alice@example.com
assert seen == ["Send to [EMAIL_ADDRESS_1]"]
assert result == "Send to alice@example.com"

seen.clear()

@mask_pii(entities=["EMAIL_ADDRESS"], use_ner=False, unmask_response=False)
def echo_masked(prompt: str) -> str:
    seen.append(prompt)
    return prompt

result = echo_masked("Send to alice@example.com")
print(seen)    # ['Send to [EMAIL_ADDRESS_1]']
print(result)  # Send to [EMAIL_ADDRESS_1]
assert seen == ["Send to [EMAIL_ADDRESS_1]"]
assert result == "Send to [EMAIL_ADDRESS_1]"
```

In both cases the wrapped function receives the masked text. The default restores the original value in the reply returned to the caller; `unmask_response=False` disables that restoration, so the reply keeps the placeholder while the function still receives masked text.

Works with `async def` too — the decorator detects sync vs async
automatically.

---

## 5. FastAPI middleware

```bash
pip install --upgrade "shieldprompt[fastapi] @ git+https://github.com/modelpath-dev/ShieldPrompt"
```

```python
from fastapi import FastAPI
from shieldprompt.middleware import ShieldPromptMiddleware

app = FastAPI()
app.add_middleware(
    ShieldPromptMiddleware,
    sensitivity="high",          # low | medium | high
    exclude_paths=["/health"],
)

@app.post("/chat")
async def chat(payload: dict):
    # payload["prompt"] is already masked here
    reply = call_your_llm(payload["prompt"])
    return {"response": reply}
    # the JSON response is unmasked before the client sees it
```

Each request gets its own vault, so data never leaks across users.

---

## 6. What ShieldPrompt detects

**Masked by default, found by pattern:**

- `EMAIL_ADDRESS`
- `PHONE_NUMBER` (US and Canada, other countries with a leading `+`)
- `CREDIT_CARD` (Luhn-validated)
- `SSN`
- `PAN` (Indian income tax number)
- `AADHAAR` (check digit validated)
- `GSTIN` (Indian tax ID, check character validated)
- `CPF` (Brazilian tax number, written form, check digits validated)
- `UK_NI_NUMBER`
- `IP_ADDRESS` (IPv4 and IPv6)
- `AWS_KEY`
- `API_KEY` (OpenAI, GitHub, Stripe, Slack, Google, Hugging Face, Slack and Discord webhook URLs)
- `JWT` (JSON Web Tokens)
- `PRIVATE_KEY` (PEM blocks, from the BEGIN line to the END line)

**Masked by default, found from context (Presidio + spaCy):**

- `PERSON`
- `ORGANIZATION`
- `LOCATION`

**Only when you ask**, with `entities=`, `--entities` or the middleware's
`sensitivity="high"`:

- `IBAN`
- `URL`
- `DATE`
- `DATE_OF_BIRTH` (common numeric date forms; not contextual birth-date inference)
- `MONEY` (common currency-symbol/code numeric amounts)

---

## 7. FAQ & gotchas

**Q: Is the vault safe?**
The vault is plaintext JSON on your disk. ShieldPrompt writes it with
`0600` permissions, but anyone with file access can re-identify every
redaction. Never commit it to git, never send it to the LLM, clean it up
when you're done.

**Q: Do placeholder numbers stay consistent across runs?**
No. Every new vault starts counting from 1, and plain `Shield()` objects in the
same context share a vault unless you pass `vault=Vault()`. Always unmask with
the vault produced by the same masking run — don't stitch vaults from
different processes together.

**Q: Will the LLM get confused by placeholders?**
Modern models handle `[EMAIL_ADDRESS_1]`-style tokens well. For best
results add a system prompt hint: *"Placeholders like `[EMAIL_ADDRESS_1]`
refer to real values; keep them unchanged in your response."*

**Q: What if the model hallucinates a placeholder I never gave it?**
That placeholder isn't in the vault, so `unmask` leaves it as text.
Nothing crashes — but your user will see a literal `[EMAIL_ADDRESS_99]`.
Worth post-processing if it matters.

**Q: Does it slow things down?**
Regex is microseconds per KB. Presidio + spaCy loads once (a couple of
seconds) then runs fast. Network calls to the LLM dwarf both.


## Security behavior and compatibility

- NER initialization or inference failure raises an error instead of returning
  apparently protected text. `--no-ner` / `use_ner=False` explicitly selects
  regex-only protection; names and locations are not covered in that mode.
- Vault outputs are created owner-only and existing vault files are not silently
  overwritten. Choose a new vault path for each masking operation. In-place
  masking saves the recovery vault before replacing the source; repeated masking
  of tokenized files is refused. Keep the vault until restoration is verified.
- Never use the source path as the vault path. Vaults contain plaintext secrets:
  filesystem permissions do not replace encryption or appropriate file isolation.
- Streaming responses are forwarded with placeholders intact. Restore them in a
  trusted local client; automatic restoration applies only to bounded, complete, uncompressed JSON/text
  responses (default limit 1 MiB). Oversized and other response types retain tokens.
  Requests over the configurable 1 MiB default limit are rejected with HTTP 413. JSON responses are restored as structured values, then serialized.
- The decorator supports string arguments, including variadic wrappers, and
  recursively restores strings in list/dict responses. SDK-specific objects
  require a caller-owned adapter.
