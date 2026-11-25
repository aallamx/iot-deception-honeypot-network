# Canary assets (example)

The real directory is `cowrie/canary_assets/` and it is **git-ignored**.
Create it before building the Cowrie image:

```bash
mkdir -p cowrie/canary_assets
printf '%s\n' 'https://<your-token>.canarytokens.com/...' \
  > cowrie/canary_assets/canary_url.txt
```

Optional stronger tokens (both are referenced by
`cowrie/setup_decoy_files.py` if present):

| File | Token type | Notes |
|---|---|---|
| `SCADA_Network_Credentials_2024.docx` | MS Word / web bug | Attacker opening it triggers a canary alert |
| `SCADA_Backup_Tool.ps1` | DNS / PowerShell | Use a canarytokens DNS token; do not use a real domain |

Generate them at <https://canarytokens.org> (or your own Canarytokens server).
`CANARY_TOKEN_URL` in `.env` is copied to `canary_url.txt` by
`setup_autostart.sh`, so you can keep the URL out of the repository.

> Create your own token. The files in `cowrie/honeyfs/root/` contain
> `REPLACE_ME` until `credential_rotation.py` runs with your `CANARY_TOKEN_URL`.
