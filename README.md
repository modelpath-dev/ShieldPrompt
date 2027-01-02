# ShieldPrompt

[![tests](https://github.com/modelpath-dev/ShieldPrompt/actions/workflows/tests.yml/badge.svg)](https://github.com/modelpath-dev/ShieldPrompt/actions/workflows/tests.yml)
[![pypi](https://img.shields.io/pypi/v/shieldprompt)](https://pypi.org/project/shieldprompt/)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![good first issues](https://img.shields.io/github/issues/modelpath-dev/ShieldPrompt/good%20first%20issue?label=good%20first%20issues&color=7057ff)](https://github.com/modelpath-dev/ShieldPrompt/labels/good%20first%20issue)
[![GitHub stars for ShieldPrompt](https://img.shields.io/github/stars/modelpath-dev/ShieldPrompt?style=social)](https://github.com/modelpath-dev/ShieldPrompt)

**Mask personal data before a prompt reaches an LLM, then put the real values
back in the reply.**

```text
You write       Email alice@example.com about the invoice.
The model gets  Email [EMAIL_ADDRESS_1] about the invoice.
It replies      I'll draft an email to [EMAIL_ADDRESS_1].
You read        I'll draft an email to alice@example.com.
```

Detection, masking and restoring all happen on your machine, so it works with
ChatGPT, Claude, Gemini or a local model. Use it as a Python library, a FastAPI
middleware or a command line tool.

Detection is best effort and can miss things. Check the masked text before you
send anything sensitive.

> ⭐ **Found this project useful?** [Star ShieldPrompt on GitHub](https://github.com/modelpath-dev/ShieldPrompt) to help more developers discover it.

## Install

```bash
pip install --upgrade git+https://github.com/modelpath-dev/ShieldPrompt
python -m spacy download en_core_web_sm   # finds names, companies and places
```

Works on Python 3.9 to 3.14. Run both lines when you upgrade too, because the
spaCy model has to match the spaCy version.

To catch more names, install a larger model such as `en_core_web_md` and pass it with
`Shield(spacy_model="en_core_web_md")` or `--spacy-model en_core_web_md` on `mask`, `pii`
and `inspect`. `en_core_web_sm` stays the default.

`pip install shieldprompt` still gets 0.1.5, which is older and needs pip and
Python 3.12 or below.

## Use it in Python

```python
from shieldprompt import Shield, Vault

shield = Shield(vault=Vault())
prompt = shield.mask("Refund Alice Johnson, alice@example.com, card 4111 1111 1111 1111")
# Refund [PERSON_1], [EMAIL_ADDRESS_1], card [CREDIT_CARD_1]

reply = ask_your_model(prompt)  # your own OpenAI, Anthropic or local call
print(shield.unmask(reply))     # the real values are back
```

The vault holds the real values in memory. Give every user or request its own
`Vault()`. A plain `Shield()` reuses the vault of the current context, so
separate calls, and the async tasks they start, can end up sharing one. The
FastAPI middleware and the `@mask_pii` decorator use a new vault for each call.

The middleware sends streaming responses through with the placeholders still in
them. Restore those in your own client.

Skipping names? `Shield(use_ner=False, vault=Vault())` needs no spaCy model.

## Use it from the terminal

```console
$ pii "Refund Alice Johnson, alice@example.com" --save-vault vault.json
Refund [PERSON_1], [EMAIL_ADDRESS_1]
Vault saved to vault.json

$ retrace "I refunded [PERSON_1] and wrote to [EMAIL_ADDRESS_1]." --vault vault.json
I refunded Alice Johnson and wrote to alice@example.com.
```

The vault file is plain text with the real values in it. Keep it and the original
text out of git, and out of any folder or tool the model can read.

## What it finds

| | Masked by default | Only if you ask |
|---|---|---|
| Contact details | email, phone number, IP address | URL |
| Money | card number (Luhn checked) | IBAN, amount |
| National IDs | US SSN, Indian PAN, Aadhaar and GSTIN, Brazilian CPF, UK National Insurance | |
| Secrets | AWS, OpenAI, GitHub, GitLab, npm, Stripe, Slack, Google and Hugging Face keys, JSON Web Tokens, PEM private key blocks, passwords in URLs | |
| Webhook URLs | Slack and Discord | |
| From context | name, company, place | |
| Dates | | 3 March 2024, 04/12/1990 |

Run `shieldprompt entities` to list the names accepted by `mask --entities`, how each is detected and whether it is enabled by default.

To mask everything in the table:

```python
from shieldprompt.entities import ALL_ENTITIES

shield = Shield(entities=ALL_ENTITIES, vault=Vault())
```

Names, companies, places and written-out dates come from
[Presidio](https://github.com/microsoft/presidio) and spaCy, the rest from
patterns. Numeric dates are labelled `DATE_OF_BIRTH` whether they are one or not.
The version on PyPI (0.1.5) is older and finds only some of these.

## Try it without an API key

This example masks an email address and restores it in a made-up reply. It runs
offline once installed.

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

[SETUP.md](SETUP.md) covers the FastAPI middleware, every command line option,
the MCP server for Claude Code, and troubleshooting. The MCP server can't hide a
prompt from the model that calls it, so use it with made-up data only.

## Contributing

Bug reports and pull requests are welcome, first ones included.
[CONTRIBUTING.md](CONTRIBUTING.md) explains the setup, and the
[unassigned good first issues](https://github.com/modelpath-dev/ShieldPrompt/issues?q=is%3Aissue%20is%3Aopen%20no%3Aassignee%20label%3A%22good%20first%20issue%22)
say which file to change and what to test. Even when an issue is unassigned,
check recent comments and open PRs first, then leave a short note to claim it
before starting. Is there something it missed, or an
ID from your country it should know? Tell us in
[Discussions](https://github.com/modelpath-dev/ShieldPrompt/discussions).

From the same author: [Distill](https://github.com/modelpath-dev/Distill) trains
a small local model on the tasks you keep sending to Claude Code and Codex.

## License

MIT
