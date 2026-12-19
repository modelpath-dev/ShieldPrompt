# ShieldPrompt

[![tests](https://github.com/modelpath-dev/ShieldPrompt/actions/workflows/tests.yml/badge.svg)](https://github.com/modelpath-dev/ShieldPrompt/actions/workflows/tests.yml)
[![pypi](https://img.shields.io/pypi/v/shieldprompt)](https://pypi.org/project/shieldprompt/)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Stop leaking personal data to LLMs.**

<p align="center">
  <a href="https://pypi.org/project/shieldprompt/">
    <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=26&duration=2500&pause=800&color=36BCF7&center=true&vCenter=true&width=520&height=60&lines=%24+pip+install+shieldprompt" alt="pip install shieldprompt" />
  </a>
</p>

ShieldPrompt sits between your app and any Large Language Model (ChatGPT,
Claude, Gemini, a local model — doesn't matter which). Before your text
leaves the machine, it swaps real emails, phone numbers, names, credit
cards, and other sensitive values for reversible placeholders. When the
model's answer comes back, the placeholders are swapped back so your users
still see the real values.

**Mask locally before sending data to a model. Review output: detection can miss PII.**

The MCP helper does not intercept prompts before the model sees them. Keep
originals and vaults outside model-accessible files and restore responses locally.
Streaming middleware responses retain placeholders for local-client restoration.

---

## How it works

```
  Your text:         "Email alice@example.com about the invoice."
                                ↓ ShieldPrompt masks
  Sent to the LLM:   "Email [EMAIL_ADDRESS_1] about the invoice."
                                ↓ LLM answers
  Model reply:       "I'll draft an email to [EMAIL_ADDRESS_1]."
                                ↓ ShieldPrompt unmasks
  User sees:         "I'll draft an email to alice@example.com."
```

Under the hood:

1. **Detection** — a hybrid engine combines deterministic regex patterns
   (emails, phones, credit cards with Luhn validation, SSNs, IPs, IBANs,
   URLs, AWS/API keys) with Microsoft Presidio + spaCy NER for
   contextual entities (people, organizations, locations). If Presidio
   can't load, it falls back to a HuggingFace transformer model
   (`pip install "shieldprompt[ner]"`).
2. **Masking** — each detected value is stored in an in-memory vault and
   replaced with a stable token like `[PERSON_1]` or `[EMAIL_ADDRESS_2]`.
3. **Unmasking** — after the LLM responds, tokens are mapped back to the
   real values using the same vault. The vault is scoped to the request
   (or session) so data never leaks between users.

ShieldPrompt ships as:

- a **Python library** (`Shield`, `@mask_pii` decorator),
- a **FastAPI middleware** for automatic protection of chat endpoints,
- a **CLI** (`pii`, `retrace`, `shieldprompt`) for one-off file masking,
- an **MCP server** for Claude Code, Cursor, and other MCP-aware tools.

---

## Getting started

### Try it without an API key

This example detects email addresses locally and restores them in a synthetic
reply. It uses no NER model, external service, or saved vault.

```bash
git clone https://github.com/modelpath-dev/ShieldPrompt
cd ShieldPrompt
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/python examples/roundtrip.py
```

```text
Original:       Send the receipt to alice@example.com.
Masked prompt:  Send the receipt to [EMAIL_ADDRESS_1].
Example reply:  I'll send the receipt to [EMAIL_ADDRESS_1].
Restored:       I'll send the receipt to alice@example.com.
```

The [complete example](examples/roundtrip.py) uses a separate in-memory vault
and only the email detector. Installation downloads Python dependencies; the
demo itself runs offline. It is not a test of name detection or a guarantee
that arbitrary text is free of sensitive data.

See **[SETUP.md](SETUP.md)** for installation, Claude Code integration, CLI
usage, the Python API, and troubleshooting.

## Contributing

See **[CONTRIBUTING.md](CONTRIBUTING.md)**. All changes land through pull
requests into `stage`, reviewed by the project owner. The
[good first issues](https://github.com/modelpath-dev/ShieldPrompt/labels/good%20first%20issue)
are a good place to start. Data it missed, or an integration you'd like, goes in
[Discussions](https://github.com/modelpath-dev/ShieldPrompt/discussions).

## License

MIT

