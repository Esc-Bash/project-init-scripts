# Cybersecurity Fundamentals: lab scripts

Used by the escbash course `skills/security-fundamentals`. The full contract
(paths, scenes, story facts, check rules) is in
`skills/security-fundamentals/LAB-CONTRACT.md` in escbash-content.

| File | Runs where | What it does |
|---|---|---|
| `setup.sh` | learner VM, as root | installs `yara` and `mpack` from Ubuntu apt, then writes the 7 mails of case 2412 (project 2) into `/root/secf/case-2412/mailbox/`. Everything in the mails is made up: RFC 2606 domains, RFC 5737 IPs, and harmless HTML "phishing" attachments. |

```bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/security-fundamentals/setup.sh | bash
```

The script downloads no data: all mail text and attachments are plain text inside
it, so a reviewer can read every byte that lands on the VM. It is safe to run
again; it rewrites the mailbox with the same bytes and leaves the learner's own
files alone.

Local test without root (no apt, writes into a folder of your choice):

```bash
SECF_SKIP_APT=1 SECF_CASE_DIR=/tmp/case-2412 bash setup.sh
```

All other scenes of the course are small `before:` hooks inside the task nodes.
