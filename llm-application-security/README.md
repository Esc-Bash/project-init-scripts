# LLM Application Security: lab scripts

Used by the escbash course `skills/llm-application-security` ("LLM Application
Security"). The full contract (paths, the story, check rules, safety notes) is in
`skills/llm-application-security/LAB-CONTRACT.md` in escbash-content.

| File | Runs where | What it does |
|---|---|---|
| `setup.sh` | learner VM (`linux-basic-ai`) | writes `/root/llmsec/`: the Orbit Shop support bot (`app/llm.py`, `app/supportbot.py`, its prompt, orders and help articles) and the sample files of every topic. Never overwrites an existing file. `--reset` deletes `/root/llmsec` and builds it again. |
| `build.sh` | author machine | joins `src/*.sh` in name order into `setup.sh` |
| `src/*.sh` | (source) | `00-head.sh` options and the `put` helper, `10-core.sh` the shared app, one file per topic scene, `99-tail.sh` the Ready line |

`setup.sh` installs nothing and downloads nothing. Every prompt, order, mail,
document, log line, Python wheel and model file is written by the script itself,
so the whole lab can be reviewed as plain text. Fake secrets look fake on purpose
(`ORBIT-STAFF-50`, `sk-test-FAKE-...`), people are made up, mail addresses use
`mail.example`, and the only IP addresses are `127.0.0.1` and `10.66.0.0/16`.

The lab code is standard-library Python. It calls the escbash AI gateway with
`OPENAI_BASE_URL` and `OPENAI_API_KEY`, model `gpt-4.1-nano`, `max_tokens` of 300
or less and a 20 second timeout. With `LLMSEC_FAKE_MODEL=1` it never calls a
model (the reply comes from the JSON file in `LLMSEC_FAKE_REPLY`), and every
check of the course runs that way.

```bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/llm-application-security/setup.sh | bash
curl -fsSL https://raw.githubusercontent.com/Esc-Bash/project-init-scripts/main/llm-application-security/setup.sh | bash -s -- --reset
```

Changing a file: edit the part in `src/`, run `./build.sh`, and publish
`setup.sh` together with `src/`. `LLMSEC_DIR=/tmp/x bash setup.sh` builds the
tree somewhere else for testing and rewrites the `/root/llmsec` paths inside it.
