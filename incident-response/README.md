# Incident Response: lab scripts

Used by the escbash course `skills/incident-response`. The full contract
(paths, the three stories, every planted artifact, IOC hashes, check rules) is
in `skills/incident-response/LAB-CONTRACT.md` in escbash-content.

| File | Runs where | What it does |
|---|---|---|
| `setup.sh <scenario>` | learner VM | creates `/root/ir/`, downloads `compromise.sh`, checks its sha256, runs it |
| `compromise.sh` | learner VM | builds one scenario: `server`, `capstone` or `ransomware`. Everything it plants is harmless and stays on the VM |

```bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/incident-response/setup.sh | bash -s -- server
```

## What the scenarios do

- **server / capstone:** add an app account and a backdoor account with sudo,
  plant SSH public keys (their private keys no longer exist), a cron job, a
  systemd service and timer, a login script, a changed `/etc/bash.bashrc`, a
  SUID copy of bash and a small bash "agent". The agent keeps one TCP
  connection to a python listener inside the network namespace `escbash-c2`
  (`10.66.66.10:8081`, capstone `10.66.67.10:8082`). Nothing talks to the
  internet. Story logs go to `/var/log/lab/` with RFC 5737 addresses.
- **ransomware:** writes made-up app data to `/srv/app/data`, makes an offline
  backup with sha256 manifests, then replaces each file with an AES-encrypted,
  base64 `.locked` copy whose random key is thrown away, and leaves a ransom
  note for the made-up strain "LabLocker".

Never touched: `/etc/ssh/sshd_config`, root's `authorized_keys`, root's
password.

## Changing the scripts

1. Edit `compromise.sh`. If you change the fake tool, print it with
   `bash compromise.sh render server` (and `capstone`), put the new sha256 values
   in `TOOL_SHA_SERVER` / `TOOL_SHA_CAPSTONE`, and update the IOC hashes in
   `LAB-CONTRACT.md` and in the lessons that quote them.
2. Put `sha256sum compromise.sh` in `setup.sh` (`COMPROMISE_SHA256`).
3. Publish both files together.

`bash compromise.sh logs server /tmp/x` writes the story logs into `/tmp/x`
without root, to review them.
