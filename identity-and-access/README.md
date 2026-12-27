# identity-and-access

Lab scripts for the escbash skill **Identity and Access Management**
(`skills/identity-and-access/` in the content repo). The contract every
lesson is written against is `skills/identity-and-access/LAB-CONTRACT.md`.

| File | What it does |
|---|---|
| `setup.sh` | `setup.sh project-2` builds the capstone scene: the server pay-01 with seven planted account problems, the HR list and the service account list in `/root/iam/audit/`, and lab SSH keys in `/root/iam/laptop/`. |

Run on the learner's VM as root:

```bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/identity-and-access/setup.sh | bash -s project-2
```

## Safety

- It never touches `/etc/ssh/`, the main SSH service, root's
  `authorized_keys`, root's password or root's shell.
- The extra UID 0 account `toor` is appended after root's line and has its
  own home `/home/toor`, so lookups of root by name and by UID still find root.
- Every sudoers drop-in is checked with `visudo -cf` before it is installed,
  and the script ends with `visudo -c`.
- A marker file (`/root/iam/.scene-project-2`) makes a second run change
  nothing, so it never undoes the learner's fixes.
- No data is downloaded. All names are made up, SSH keys are generated on the
  VM, and the one password hash is made with `openssl passwd -6` from a lab
  string.

The topics 01 to 10 and project 1 do not use this script: their small scenes
are built by `before:` hooks inside the task nodes.
