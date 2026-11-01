#!/usr/bin/env bash
# Install MITRE CALDERA with the emu plugin on the SOCAPT lab's Kali VM (ADR-0030).
# Run as the lab user inside the Kali VM while it still has NAT access; the lab is
# switched to an isolated internal network before any emulation runs.
#
# Pinned so the runs can be traced to what ADR-0030 read:
#   CALDERA release 5.3.0 (apache/caldera), with the emu plugin it bundles;
#   CTID Adversary Emulation Library commit 4467a6ee (the same commit as
#   data/emulation-plans/ctid/manifest.json), checked out where emu reads it,
#   so emu does not clone the library's latest state on first start.
set -euo pipefail

CALDERA_TAG="5.3.0"
LIBRARY_COMMIT="4467a6eed6e67d25009704130e1d27d1a8007f57"
HOME_DIR="${HOME}"
CALDERA_DIR="${HOME_DIR}/caldera"

# SKIP_APT=1 when the packages were installed in a separate root step
if [ "${SKIP_APT:-0}" != "1" ]; then
    sudo apt-get update
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
        git python3-venv python3-dev build-essential zlib1g-dev nodejs npm golang-go unzip curl
fi

# Shallow clones: only the pinned versions, which also survives slow or dropping links better
if [ ! -d "${CALDERA_DIR}/.git" ]; then
    rm -rf "${CALDERA_DIR}"
    git clone --depth 1 --branch "${CALDERA_TAG}" --recurse-submodules --shallow-submodules \
        https://github.com/apache/caldera.git "${CALDERA_DIR}"
fi
cd "${CALDERA_DIR}"
# CALDERA 5.3.0 pins libraries (e.g. lxml 4.9) with prebuilt wheels only up to Python 3.12;
# Kali 2026.2 ships 3.13/3.14, so CALDERA gets its own Python 3.12 through uv.
if [ ! -x "${HOME_DIR}/.tools/bin/uv" ]; then
    python3 -m venv "${HOME_DIR}/.tools"
    "${HOME_DIR}/.tools/bin/pip" install --quiet uv
fi
UV="${HOME_DIR}/.tools/bin/uv"
"${UV}" python install 3.12
rm -rf .venv
"${UV}" venv --python 3.12 .venv
. .venv/bin/activate
"${UV}" pip install -r requirements.txt
"${UV}" pip install -r plugins/emu/requirements.txt

LIB="plugins/emu/data/adversary-emulation-plans"
if [ ! -d "${LIB}/.git" ]; then
    rm -rf "${LIB}"
    git init --quiet "${LIB}"
    git -C "${LIB}" remote add origin https://github.com/center-for-threat-informed-defense/adversary_emulation_library
fi
git -C "${LIB}" fetch --depth 1 origin "${LIBRARY_COMMIT}"
git -C "${LIB}" checkout --quiet FETCH_HEAD
test "$(git -C "${LIB}" rev-parse HEAD)" = "${LIBRARY_COMMIT}"

# Third-party tools some plans use; fetched by the plugin's own script, inside the lab VM only.
(cd plugins/emu && bash ./download_payloads.sh > ../../emu-payloads.log 2>&1) || echo "download_payloads.sh reported errors; see emu-payloads.log"

# Server configuration: CALDERA's defaults with emu enabled and fresh random credentials
# (read back from conf/local.yml inside the lab when needed; never committed).
python3 - <<'PY'
import secrets, yaml
conf = yaml.safe_load(open("conf/default.yml"))
plugins = conf.setdefault("plugins", [])
if "emu" not in plugins:
    plugins.append("emu")
for user_group in ("red", "blue"):
    users = conf.get("users", {}).get(user_group, {})
    for name in list(users):
        users[name] = secrets.token_urlsafe(18)
conf["api_key_red"] = secrets.token_urlsafe(24)
conf["api_key_blue"] = secrets.token_urlsafe(24)
conf["crypt_salt"] = secrets.token_urlsafe(24)
conf["encryption_key"] = secrets.token_urlsafe(24)
conf["host"] = "0.0.0.0"
yaml.safe_dump(conf, open("conf/local.yml", "w"), sort_keys=False)
print("plugins:", plugins)
PY

python3 - <<'PY'
import json, subprocess
def rev(path):
    return subprocess.check_output(["git", "-C", path, "rev-parse", "HEAD"], text=True).strip()
print(json.dumps({
    "caldera": rev("."),
    "emu": rev("plugins/emu"),
    "sandcat": rev("plugins/sandcat"),
    "library": rev("plugins/emu/data/adversary-emulation-plans"),
}, indent=2))
PY
echo "kali-setup done"
