# Network Security: lab scripts

Used by the escbash course `skills/network-security`. The full contract (lab
network, paths, scenes, the capstone story, check rules) is in
`skills/network-security/LAB-CONTRACT.md` in escbash-content.

| File | Runs where | What it does |
|---|---|---|
| `setup.sh [scene]` | learner VM | installs any missing tool from Ubuntu apt, downloads `lab.sh`, checks its sha256, installs it as `/usr/local/sbin/netsec-lab`, runs `netsec-lab up` and the optional scene (`arp-spoof`, `bastion`, `ratelimit`, `capstone`) |
| `lab.sh` | learner VM | builds a lab network of six network namespaces (router, client, attacker, ext, web, db) in 10.66.0.0/16 with small made-up services. `up`, `down`, `reset`, `status`, `scene <name>`. The VM's own eth0, firewall and sshd are never touched. |

```bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/network-security/setup.sh | bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/network-security/setup.sh | bash -s -- capstone
```

No data is downloaded: every account, password, customer row and capture is
made on the VM by `lab.sh`.

Changing `lab.sh`: put the new `sha256sum lab.sh` value in `setup.sh`
(`LAB_SHA256`) and in the lab contract, and publish both files together.

Current `lab.sh` sha256: `36bfd89d592b4d89da864e53dfb39a7707f39fa602b2aecff940293547caa601`
