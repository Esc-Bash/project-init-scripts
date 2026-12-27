# Cryptography Basics: lab scripts

Used by the escbash course `skills/cryptography-basics`. The full contract
(paths, scenes, check rules, safety notes) is in
`skills/cryptography-basics/LAB-CONTRACT.md` in escbash-content.

| File | Runs where | What it does |
|---|---|---|
| `setup.sh` | learner VM | puts back what earlier topics installed or built by hand: `gnupg` or `age` from Ubuntu apt, or the topic 08 PKI for `shop.lab.test` built with openssl |

The script downloads no data. Every key, certificate and file it makes is
created on the VM with openssl. Package installs come only from Ubuntu's
signed apt repository.

```bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/cryptography-basics/setup.sh | bash -s -- signatures
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/cryptography-basics/setup.sh | bash -s -- tls
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/cryptography-basics/setup.sh | bash -s -- secrets
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/cryptography-basics/setup.sh | bash -s -- project-1
```

| Argument | Topic | Does | Time |
|---|---|---|---|
| `signatures` | 07 Digital signatures | installs `gnupg` | ~15 s |
| `tls` | 09 TLS in practice | builds `/root/crypto/pki` (root CA, intermediate CA, `shop.lab.test` certificate and `fullchain.crt`), adds `shop.lab.test` to `/etc/hosts`, writes `/var/www/shop/index.html`. Add `--reset` to rebuild the PKI. | ~1 s |
| `secrets` | 10 Protecting secrets | installs `age` | ~10 s |
| `project-1` | Crypto Project #1 | installs `age` | ~10 s |

The script is safe to run again: it skips packages that are installed and
keeps a PKI that still verifies.

Testing on an author machine: `CRYPTO_WORK=/tmp/x` moves the working folder,
so the PKI step can be tried without root (the `/etc/hosts` and
`/var/www/shop` steps still need root).
