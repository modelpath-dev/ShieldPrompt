# Security

ShieldPrompt decides what personal data reaches a model. A vault that leaks
between sessions or users, a placeholder that unmasks to the wrong value, or
original values written somewhere they shouldn't be are security bugs.

A kind of data it doesn't detect, or a format it misses, is a normal bug: open
an issue with made-up data.

Please report vulnerabilities privately through
[GitHub's security advisories](https://github.com/modelpath-dev/ShieldPrompt/security/advisories/new),
not as a public issue. Include the version (`pip show shieldprompt`) and the
steps to reproduce. Use made-up data, never real personal data.

Fixes go into the latest release only.
