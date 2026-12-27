# Ethical Hacking Basics: lab scripts

Used by the escbash course `skills/ethical-hacking-basics`. The full contract
(machine, paths, services, flags, how every challenge is solved, safety notes)
is in `skills/ethical-hacking-basics/LAB-CONTRACT.md` in escbash-content.

Everything here is ours and runs inside the learner's one VM. No third-party
data is downloaded. The only network fetch is our own `advisories.txt`, which
`target.sh` checks by sha256.

| File | Runs where | What it does |
|---|---|---|
| `setup.sh` | learner VM | installs `john` (Ubuntu apt), downloads `target.sh` and runs it. Takes an optional variant: `main` (default) or `capstone`. |
| `target.sh` | learner VM | builds the whole lab: a target host in a network namespace (web app on 8080 with a command-injection bug and an exposed password-hash backup, and a fake version banner on 9000), plus local privilege-escalation set-ups for user `intern`, and the flags. Idempotent. |
| `advisories.txt` | learner VM | our small, made-up advisory feed (product, versions, CVSS). Downloaded once and checked by sha256. |

```bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/ethical-hacking-basics/setup.sh | bash
```

## Variants

- `main`: target `10.66.20.10` (VM side `10.66.20.1`), banner `AcmeFTP 2.3.1`.
- `capstone`: target `10.66.21.10` (VM side `10.66.21.1`), banner `AcmeFTP 2.4.2`.

## Changing the advisory feed

Edit `advisories.txt`, then put the new `sha256sum advisories.txt` value in
`target.sh` (`ADV_SHA256`) and publish both files together.

sha256 of `advisories.txt`: `f6165d50b17111a39124810ad1d2f14b929760aa5f7a069d2d86a84f3ad00e9a`
