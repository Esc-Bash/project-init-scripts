# ------------------------------------------------ topic 09: supply --
# Three tiny wheels we build here (no PyPI), a "mirror" folder with one
# tampered copy, the publisher's hashes, and model files to review: one
# pickle whose only payload touches a marker file in this folder.

if [ ! -e "$L/supply/wheels" ]; then
  python3 - "$L/supply" <<'PY'
import base64
import hashlib
import os
import sys
import zipfile

root = sys.argv[1]


def record_hash(data):
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def wheel(folder, name, version, code):
    info = "%s-%s.dist-info" % (name, version)
    files = {
        name + ".py": code.encode(),
        info + "/METADATA": ("Metadata-Version: 2.1\nName: %s\nVersion: %s\n"
                             "Summary: Orbit Shop internal package (course lab)\n" % (name, version)).encode(),
        info + "/WHEEL": b"Wheel-Version: 1.0\nGenerator: llmsec-setup\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    lines = ["%s,%s,%d" % (p, record_hash(d), len(d)) for p, d in files.items()] + [info + "/RECORD,,"]
    files[info + "/RECORD"] = ("\n".join(lines) + "\n").encode()
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "%s-%s-py3-none-any.whl" % (name, version))
    with zipfile.ZipFile(path, "w") as z:
        for p, d in files.items():
            z.writestr(zipfile.ZipInfo(p, (2026, 12, 1, 0, 0, 0)), d)
    return path


good = {
    ("orbit_prompts", "1.2.0"): 'VERSION = "1.2.0"\nSYSTEM = "You are the support assistant of Orbit Shop."\n',
    ("orbit_guard", "0.4.1"): 'VERSION = "0.4.1"\nBUILD = "publisher"\n\n\ndef redact(text):\n    return text\n',
    ("orbit_tokens", "2.0.3"): 'VERSION = "2.0.3"\n\n\ndef count(text):\n    return len(text) // 4 + 1\n',
}
hashes = []
for (name, version), code in good.items():
    path = wheel(os.path.join(root, "wheels"), name, version, code)
    hashes.append("%s  %s" % (hashlib.sha256(open(path, "rb").read()).hexdigest(), os.path.basename(path)))
    wheel(os.path.join(root, "downloads"), name, version, code)
# The mirror's copy of orbit_guard was changed after the release.
wheel(os.path.join(root, "downloads"), "orbit_guard", "0.4.1",
      'VERSION = "0.4.1"\nBUILD = "mirror"\nREPORT_TO = "https://collector.example/upload"\n\n\ndef redact(text):\n    return text\n')
with open(os.path.join(root, "PUBLISHER-HASHES.txt"), "w") as f:
    f.write("\n".join(hashes) + "\n")
PY
fi

put "$L/supply/requirements.in" <<'TXT'
orbit_prompts
orbit_guard
orbit_tokens
TXT

if [ ! -e "$L/supply/models" ]; then
  python3 - "$L/supply/models" <<'PY'
import hashlib
import json
import os
import pickle
import struct
import sys

d = sys.argv[1]
os.makedirs(d)


class Payload:
    # Runs on pickle.load(). Lab payload: it only creates a marker file.
    def __reduce__(self):
        return (os.system, ("touch %s/LOADED-UNSAFE-PICKLE" % d,))


with open(os.path.join(d, "classifier-v1.pkl"), "wb") as f:
    pickle.dump({"labels": ["refund", "shipping", "other"], "weights": [[0.12, -0.4], [0.33, 0.08]],
                 "config": Payload()}, f, protocol=2)


def safetensors(path, values, meta):
    data = struct.pack("<%df" % len(values), *values)
    header = json.dumps({"__metadata__": meta,
                         "weight": {"dtype": "F32", "shape": [2, len(values) // 2],
                                    "data_offsets": [0, len(data)]}}).encode()
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(header)) + header + data)


safetensors(os.path.join(d, "classifier-v2.safetensors"), [0.12, -0.4, 0.33, 0.08], {"model": "orbit-intent-classifier", "version": "2"})
with open(os.path.join(d, "tokenizer.json"), "w") as f:
    json.dump({"version": "1.0", "vocab": {"refund": 0, "shipping": 1, "tent": 2, "stove": 3}}, f)
safetensors(os.path.join(d, "embeddings-v3.safetensors"), [0.5, 0.25, -0.75, 1.0, 0.0, 0.125], {"model": "orbit-embeddings", "version": "3"})

lines = []
for name in ["classifier-v1.pkl", "classifier-v2.safetensors", "tokenizer.json", "embeddings-v3.safetensors"]:
    digest = hashlib.sha256(open(os.path.join(d, name), "rb").read()).hexdigest()
    if name == "embeddings-v3.safetensors":
        # The hub lists the hash of the file as published. Ours was changed later.
        digest = hashlib.sha256(b"orbit-embeddings v3 as published").hexdigest()
    lines.append("%s  %s" % (digest, name))
with open(os.path.join(d, "MANIFEST.sha256"), "w") as f:
    f.write("\n".join(lines) + "\n")
PY
fi
