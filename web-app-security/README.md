# Web Application Security: lab scripts and the Notes app

Used by the escbash course `skills/web-app-security`. The full contract
(paths, accounts, every planted bug, check rules) is in
`skills/web-app-security/LAB-CONTRACT.md` in escbash-content.

**Notes is deliberately vulnerable.** It is a practice target for the
course. It binds to 127.0.0.1 only. Never deploy it anywhere else.

| File | Runs where | What it does |
|---|---|---|
| `setup.sh` | learner VM | installs `python3-flask` and `sqlite3` (Ubuntu apt), downloads Notes v1 (or v2 with the argument `v2`) after a two-level sha256 check, builds `notes.db`, writes `/usr/local/bin/notes-restart`, starts `escbash-notes` (127.0.0.1:5000) and `escbash-metadata` (127.0.0.1:5001) as transient systemd units |
| `notes-app/` | learner VM | Notes v1, topics 01 to 11: `app.py`, templates, `seed.sql`, `set_password.py`, shared files. Every planted bug has a `# VULNERABLE (topic NN)` comment. |
| `notes-app-v2/` | learner VM | Notes 2.0, the projects: nine different planted bugs and no marker comments |
| `*/SHA256SUMS` | learner VM | sha256 of every file of that version. `setup.sh` pins the sha256 of each `SHA256SUMS` file. |
| `make-sums.sh` | author machine | rebuilds both `SHA256SUMS` files and writes their sha256 into `setup.sh` |

```bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/web-app-security/setup.sh | bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/web-app-security/setup.sh | bash -s -- v2
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/web-app-security/setup.sh | bash -s -- --reset
```

Everything in the data is made up: users, notes, passwords, the
staging and production "credentials", the API keys. The cloud keys of
the pretend metadata service are the AWS documentation examples. The
stored XSS payloads point at RFC 5737 addresses.

Changing the app: edit the files, run `./make-sums.sh`, and publish
`setup.sh`, `notes-app/` and `notes-app-v2/` together. Topic 10 restores
single files from `notes-app/<path>` on the public repo, so the files
there must match `notes-app/SHA256SUMS`.
