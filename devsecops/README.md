# DevSecOps: lab scripts

Used by the escbash course `skills/devsecops` ("DevSecOps: Secure Code,
Pipelines and Cloud"). The full contract (paths, tool versions, the story,
check rules) is in `skills/devsecops/LAB-CONTRACT.md` in escbash-content.

| File | Runs where | What it does |
|---|---|---|
| `setup.sh` | learner VM | writes `/root/dso/orders-service` (a small Flask service as a git repo with six commits and planted problems), `/root/dso/cloud/policies/` (eight IAM policy files), `/root/dso/agent-workspace/` (a folder to prepare for an AI agent) and `/root/dso/reports/`. Installs `python3-yaml` from Ubuntu apt if missing. `--reset` rebuilds the three sample folders. `--with-gate` also installs `security-gate.sh` after a sha256 check. |
| `install-tools.sh` | learner VM | installs Gitleaks v8.30.1 and Trivy v0.77.0 from their official GitHub releases (sha256 checked before unpacking, amd64 and arm64), bandit from Ubuntu apt, and with `trivy-db` the Trivy vulnerability database (about 2 GB) |
| `security-gate.sh` | learner VM | the reference security gate: gitleaks, bandit, trivy fs and trivy config, one count per scan, `RESULT: PASS` (exit 0), `FAIL` (exit 1), or exit 2 when it cannot run |

Every sample file is written by `setup.sh` itself. Nothing in it comes from a
third party. The fake secrets are vendor documentation examples (Stripe's
sample `sk_test_` key, a Slack webhook made of zeros and
X's, AWS's `AKIAIOSFODNN7EXAMPLE`), and the SSH key in the agent workspace is
generated on the VM with `openssl genpkey`. Domains are from RFC 2606, IP
ranges from RFC 5737.

```bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/devsecops/setup.sh | bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/devsecops/install-tools.sh | bash -s -- gitleaks bandit trivy
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/devsecops/install-tools.sh | bash -s -- trivy-db
```

Changing a file:

- `security-gate.sh`: put the new `sha256sum security-gate.sh` value in
  `setup.sh` (`GATE_SHA256`) and publish both files together.
- A new Gitleaks or Trivy version: copy both sha256 values (amd64 and arm64)
  from the release's own checksums file into `install-tools.sh`. Never compute
  them from a file you downloaded yourself.
- `setup.sh` builds the repository with fixed dates and authors, so the commit
  SHAs stay the same. The course quotes them (`c8404f1`, `0cab5ff`, and the
  `.gitleaksignore` fingerprints). If you change any file in `build_repo`,
  update the SHAs in `LAB-CONTRACT.md` and in every node that names them.
