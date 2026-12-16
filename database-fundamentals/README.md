# Database Fundamentals for DevOps: lab scripts

Used by the escbash course `skills/database-fundamentals`. The full contract
(paths, data, the story, check rules) is in
`skills/database-fundamentals/LAB-CONTRACT.md` in escbash-content.

| File | Runs where | What it does |
|---|---|---|
| `setup.sh` | learner VM | installs `sqlite3` (Ubuntu apt), creates `/root/db/`, loads `ops-seed.sql` into `/root/db/ops.db` after a sha256 check |
| `ops-seed.sql` | learner VM | the sample data in plain SQL: teams, engineers, services, dependencies, deployments, incidents. Everything in it is made up. |
| `install-duckdb.sh` | learner VM | installs the official DuckDB CLI v2.0.1 after a sha256 check |
| `traffic.sh` | learner VM | adds a pretend shop to nginx on port 8080 and sends it ~20 s of traffic |
| `generate_seed.py` | author machine | rebuilds `ops-seed.sql` deterministically and checks the data story |

```bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/database-fundamentals/setup.sh | bash
```

Changing the data: edit `generate_seed.py`, run
`python3 generate_seed.py > ops-seed.sql`, put the new
`sha256sum ops-seed.sql` value in `setup.sh` (`SEED_SHA256`), and publish all
three files together.
