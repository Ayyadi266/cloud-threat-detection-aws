#!/usr/bin/env bash
# Start the playbook-01 responder with the lab context. Run from Git Bash.
cd "$(dirname "$0")"
export PFA_TOKEN="$(cat "$HOME/pfa-secrets/responder-token.txt")"
export LAB_WEB_IP="${LAB_WEB_IP:-16.171.234.132}"
export ADMIN_IP="${ADMIN_IP:-$(sed -n 's/.*allowed_admin_cidr *= *"\([0-9.]*\).*/\1/p' ../../infra/terraform/terraform.tfvars)}"
exec python responder.py
