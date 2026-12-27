# Security Architecture and Operations: lab scripts

Used by the escbash course `skills/security-architecture-ops`. The full
contract (lab network, paths, scenes, stories, check rules) is in
`skills/security-architecture-ops/LAB-CONTRACT.md` in escbash-content.

| File | Runs where | What it does |
|---|---|---|
| `setup.sh <scene>` | learner VM | installs the scene's tool from Ubuntu apt (tinyproxy, suricata or wpasupplicant, services kept stopped), downloads `lab.sh`, checks its sha256, installs it as `/usr/local/sbin/sao-lab` and runs `sao-lab scene <scene>` |
| `lab.sh` | learner VM | builds a company network of network namespaces in 10.66.40.0/21 behind a router namespace `rtr`, with small made-up services. `up`, `down`, `status`, `scene <name>`, `replay-logs [project-2]` |
| `update-checksums.sh` | author only | writes the sha256 of `lab.sh` into `setup.sh` |

Scenes: `zt`, `segmentation`, `proxy`, `ids`, `wifi`, `project-1`, `project-2`.

```bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/security-architecture-ops/setup.sh | bash -s -- segmentation
```

No data is downloaded: every config, log line, capture and survey is written
by `lab.sh` or recorded on the VM.

Changing `lab.sh`: run `./update-checksums.sh`, put the new value in the lab
contract, and publish both files together.

Current `lab.sh` sha256: `92bb1f5495b1231195ce60c1b15f0167eba856001dff1ac1070cd37ad3c680c6`
