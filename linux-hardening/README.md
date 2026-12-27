# Linux Server Hardening: lab scripts

Used by the escbash course `skills/linux-hardening`. The full contract
(paths, scenes, check rules, safety notes) is in
`skills/linux-hardening/LAB-CONTRACT.md` in escbash-content.

| File | Runs where | What it does |
|---|---|---|
| `setup.sh` | learner VM | creates `/root/hardening/`, installs the Ubuntu packages a topic needs, and for the projects builds the weak server "web-11" |

`setup.sh` takes one argument, the topic:

| Argument | Installs (Ubuntu apt) | Also |
|---|---|---|
| `patching` | `unattended-upgrades` | - |
| `firewall` | `ufw` | writes and runs `/usr/local/sbin/escbash-ufw-lab-safety` |
| `fail2ban` | `fail2ban` | - |
| `auditing` | `lynis` | - |
| `project-1`, `project-2` | `ufw`, `unattended-upgrades` | writes `/usr/local/sbin/escbash-ufw-lab-safety` and `/usr/local/sbin/escbash-weaken` and `/root/hardening/checklist.md`, then runs `escbash-weaken` |

```bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/linux-hardening/setup.sh | bash -s -- project-1
```

There are no data files: every file the labs use is written by `setup.sh`
itself or by the `before:` hooks of the lessons. All keys in it are the AWS
documentation examples (`AKIAIOSFODNN7EXAMPLE`), all IP addresses are from
RFC 5737.

Lab safety: nothing here touches `/etc/ssh/`, root's password or keys, or
port 22. `escbash-weaken` turns the host firewall off (`ufw --force reset`);
it never turns on a default deny.

`escbash-ufw-lab-safety` exists because the lab kernel has nftables but
lacks some legacy xtables modules (`LOG`, `limit`, `recent`, and the IPv6
`rt`/`hl` matches). ufw's stock rule files use them, and if a rules file
fails to load ufw still applies its DROP policy, which would cut the
platform off port 22. The script probes each feature in a throwaway
network namespace (`escbash-ufw-probe`) and then turns ufw logging off,
removes the `-m limit` line from `before.rules`, or sets `IPV6=no` in
`/etc/default/ufw` as needed. `escbash-weaken` runs it again after its
`ufw --force reset`, because the reset restores the stock files.
