# Security Monitoring and Detection: lab scripts

Used by the escbash course `skills/security-monitoring`. The full contract
(paths, data, the story, check rules) is in
`skills/security-monitoring/LAB-CONTRACT.md` in escbash-content.

| File | Runs where | What it does |
|---|---|---|
| `setup.sh` | learner VM | modes `logs` (default), `aide`, `suricata`, `project-1`, `project-2`; downloads the generator, checks its sha256, generates the lab data and checks the sha256 of every file |
| `generate_lab_data.py` | learner VM | deterministic generator (Python standard library only) of the made-up web-01 and shop-02 logs, the IOC feed, harmless text samples and rule test lines; `--check` asserts the story |
| `update-checksums.sh` | author machine | regenerates the data with `--check` and writes the new sha256 values into `setup.sh` |

```bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/security-monitoring/setup.sh | bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/security-monitoring/setup.sh | bash -s -- suricata
```

All addresses are from RFC 5737 and all domains from RFC 2606. Nothing is
downloaded from third parties; `aide` and `suricata` come from Ubuntu's apt.

Changing the data: edit `generate_lab_data.py`, run `./update-checksums.sh`,
update the checksum table in the lab contract, re-check every quoted log line
in the lessons, and publish `setup.sh` and `generate_lab_data.py` together.
For a local test of `setup.sh`, `SMON_LOCAL=<folder>` copies the generator from
a folder instead of downloading it.
