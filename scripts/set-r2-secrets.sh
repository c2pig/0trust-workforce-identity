#!/usr/bin/env bash
# Stores the Cloudflare R2 API token (S3 credentials) used by the WORM delete probe, without the values appearing
# on screen, in shell history, in a file or in chat.
#
#   scripts/set-r2-secrets.sh [gcp-project-id]
#
# Create the token in Cloudflare: R2 > Manage API tokens > Create. Permission "Object Read & Write", scoped to the bucket
# 0trust-workforce-worm-backups only (never Admin). Then set r2_credentials_enabled = true in the lab tfvars and apply.
# Rollback: set it back to false and apply; the labelled SIMULATED probe takes over.
set -euo pipefail

PROJECT="${1:-$(gcloud config get-value project 2>/dev/null)}"
[ -n "$PROJECT" ] || { echo "usage: $0 <gcp-project-id>" >&2; exit 2; }

read -r -s -p "R2 Access Key ID (hidden): " KEY_ID; echo
read -r -s -p "R2 Secret Access Key (hidden): " KEY_SECRET; echo
[ -n "$KEY_ID" ] && [ -n "$KEY_SECRET" ] || { echo "both values are required" >&2; exit 2; }

printf '%s' "$KEY_ID" | gcloud secrets versions add wi-r2-access-key-id --project "$PROJECT" --data-file=- >/dev/null
printf '%s' "$KEY_SECRET" | gcloud secrets versions add wi-r2-secret-access-key --project "$PROJECT" --data-file=- >/dev/null
unset KEY_ID KEY_SECRET
echo "Stored wi-r2-access-key-id and wi-r2-secret-access-key in ${PROJECT}. Next: r2_credentials_enabled = true, then apply."
