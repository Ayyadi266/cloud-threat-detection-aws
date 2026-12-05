#!/usr/bin/env bash
# Reverse tunnel: lets Wazuh on the manager reach the local Shuffle webhook. Reconnects if it drops.
MANAGER_IP="${1:-13.51.156.74}"
while true; do
  ssh -N -i "$HOME/.ssh/Cloud-lab-key.pem" -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
      -o ExitOnForwardFailure=yes -R 5001:localhost:5001 "ubuntu@$MANAGER_IP"
  echo "$(date -u +%T) tunnel dropped, reconnecting in 5 s"
  sleep 5
done
