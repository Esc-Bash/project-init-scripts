# AI for Security Operations: lab scripts

Used by the escbash course `skills/ai-for-security-operations`. The full
contract (machine, paths, scenes, stories, check rules, safety notes) is in
`skills/ai-for-security-operations/LAB-CONTRACT.md` in escbash-content.

| File | Runs where | What it does |
|---|---|---|
| `setup.sh <scene>` | learner VM (`linux-basic-ai`) | downloads `aisoc_lab.py`, checks its sha256, installs it as `/opt/aisoc-lab/aisoc_lab.py` with the commands `aisoc-lab`, `aisoc-ask`, `aisoc-validate`, `aisoc-scan` in `/usr/local/bin`, then runs `aisoc-lab scene <scene>` |
| `aisoc_lab.py` | learner VM | Python standard library only. Writes every lab file (logs, alerts, emails, saved model replies, schemas, eval runs, agent plans), calls the AI gateway (`aisoc-ask`, with an offline mode), validates JSON against a small JSON Schema subset, scans text for secrets, runs the pretend agent tools, and grades the course checks |
| `update-checksums.sh` | author only | writes the sha256 of `aisoc_lab.py` into `setup.sh` |

Scenes: `review`, `calls`, `redact`, `summary`, `triage`, `phish`, `rules`,
`ground`, `eval`, `agent`, `project-1`, `project-2`.

```bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/ai-for-security-operations/setup.sh | bash -s -- redact
```

No data is downloaded from anyone else: every log line, email, key and reply
is written by `aisoc_lab.py`. Keys are obviously fake (`sk-test-FAKE...`,
`AKIAFAKE...`), IPs come from RFC 5737 and 10.66.0.0/16, domains from RFC 2606.
No packages are installed.

Offline mode (no budget used): `AISOC_FAKE_MODEL=1 aisoc-ask ...` answers from
`$AISOC_FAKE_REPLY_DIR/<id>.json` (with `--id`), from the file in
`$AISOC_FAKE_REPLY`, or with a short built-in reply. `AISOC_RECORD_DIR` /
`AISOC_RECORD_PROMPT` save the exact prompt that would have been sent.

Changing `aisoc_lab.py`: run `./update-checksums.sh`, put the new value in the
lab contract, and publish both files together.
