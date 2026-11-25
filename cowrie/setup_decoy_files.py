#!/usr/bin/env python3
"""Add the SCADA decoy files to Cowrie's virtual filesystem (fs.pickle).

Canary tokens are NOT stored in this repository. Put your own values in
`cowrie/canary_assets/` (git-ignored) before building the image:

  canary_assets/canary_url.txt              one-line canarytokens.org URL
  canary_assets/SCADA_Network_Credentials_2024.docx   optional docx token
  canary_assets/SCADA_Backup_Tool.ps1       optional PowerShell/DNS token

The same URL can be supplied as CANARY_TOKEN_URL (for example from .env);
`setup_autostart.sh` copies it into canary_assets/canary_url.txt.

The file is named `setup_fakefs.sh` upstream for historical reasons; it has
always been Python. It is now `setup_decoy_files.py`.
"""

import os
import pickle
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ASSETS_DIR = os.environ.get("CANARY_ASSETS_DIR", os.path.join(BASE_DIR, "canary_assets"))
FS_PATH = os.environ.get(
    "COWRIE_FS_PICKLE",
    os.path.join(BASE_DIR, "src", "cowrie", "data", "fs.pickle"),
)

DOCX_NAME = "SCADA_Network_Credentials_2024.docx"
PS1_NAME = "SCADA_Backup_Tool.ps1"


def read_asset(name, mode="rb"):
    path = os.path.join(ASSETS_DIR, name)
    if not os.path.isfile(path):
        return None
    with open(path, mode) as handle:
        return handle.read()


CANARY_URL = (read_asset("canary_url.txt", "r") or "").strip()
if not CANARY_URL:
    CANARY_URL = os.environ.get("CANARY_TOKEN_URL", "").strip()
if not CANARY_URL:
    CANARY_URL = "https://canarytokens.example/REPLACE_ME"
    print("[!] No canary token configured - using a placeholder URL")
    print("[!] Create one at https://canarytokens.org and put it in canary_assets/canary_url.txt")

readme_content = f"""=== SCADA Gateway Configuration ===
Last updated: 2025-11-03
Admin: eng.operations@company.local
System Status: ONLINE
Access Level: RESTRICTED
For support visit: {CANARY_URL}
DO NOT SHARE THIS FILE
""".encode()

backup_content = f"""#!/bin/bash
# SCADA Backup Script v3.2
# Last modified: 2025-11-03
# Support: {CANARY_URL}
BACKUP_DIR=/opt/scada/backup
DB_HOST=192.168.1.100
DB_USER=scada_admin
DB_PASS=Sc@da#Pr0d2025!
DB_NAME=production_data
mysqldump -h $DB_HOST -u $DB_USER -p$DB_PASS $DB_NAME > $BACKUP_DIR/backup_$(date +%Y%m%d).sql
echo "[+] Backup completed"
""".encode()

config_content = f"""[database]
host=192.168.1.100
port=3306
user=scada_admin
password=Sc@da#Pr0d2025!
name=production_data
last_updated=2025-11-03

[plc]
ip=192.168.1.200
port=502
slave_id=1
firmware=v4.2.1

[mqtt]
broker=192.168.1.1
port=1883
topic=scada/sensors

[support]
url={CANARY_URL}
""".encode()

credentials_content = f"""# SCADA System Credentials
# Last updated: 2025-11-03
# Reference: {CANARY_URL}

[web_interface]
url=http://192.168.1.1:80
username=scada_admin
password=Sc@da#Pr0d2025!

[database]
host=192.168.1.100
username=scada_admin
password=Sc@da#Pr0d2025!

[plc_gateway]
ip=192.168.1.200
username=admin
password=Plc#Adm!n2025

[ssh_backup]
host=192.168.1.150
username=backup_user
password=B@ckup#2025!
""".encode()

docx_content = read_asset(DOCX_NAME)
ps1_content = read_asset(PS1_NAME)

mtime = int(time.time())


def make_entry(name, mode, content):
    return [name, 2, 0, 0, len(content), mode, mtime, [], content, None]


new_files = [
    make_entry("readme.txt", 33188, readme_content),
    make_entry("backup.sh", 33261, backup_content),
    make_entry("config.ini", 33188, config_content),
    make_entry("credentials.txt", 33188, credentials_content),
]

if docx_content:
    new_files.append(make_entry(DOCX_NAME, 33188, docx_content))
else:
    print(f"[!] {DOCX_NAME} not found in {ASSETS_DIR} - skipped")

if ps1_content:
    new_files.append(make_entry(PS1_NAME, 33188, ps1_content))
else:
    print(f"[!] {PS1_NAME} not found in {ASSETS_DIR} - skipped")

our_files = {"readme.txt", "backup.sh", "config.ini", "credentials.txt", DOCX_NAME, PS1_NAME}

if not os.path.isfile(FS_PATH):
    raise SystemExit(f"[FATAL] Cowrie filesystem not found: {FS_PATH}")

with open(FS_PATH, "rb") as handle:
    fs = pickle.load(handle)

children = fs[7]
for item in children:
    if item[0] == "root":
        item[7] = [entry for entry in item[7] if entry[0] not in our_files]
        item[7].extend(new_files)
        print(f"Files in /root: {[entry[0] for entry in item[7]]}")
        break

with open(FS_PATH, "wb") as handle:
    pickle.dump(fs, handle)

print("fs.pickle updated successfully!")
