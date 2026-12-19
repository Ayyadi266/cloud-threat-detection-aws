#!/usr/bin/env bash
# Redeploy the whole lab for a demo. Run from Git Bash:  bash scripts/demo_up.sh
# Needs: AWS CLI configured, Terraform, WSL Ubuntu with Ansible, Docker Desktop running,
#        ~/.ssh/Cloud-lab-key.pem and ~/pfa-secrets (Shuffle setup).
# Safe to run again: it only updates what is missing (for example after your IP changes).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$PATH:/c/Program Files/Amazon/AWSCLIV2"
export AWS_PAGER=""
KEY="$HOME/.ssh/Cloud-lab-key.pem"
TF="$(command -v terraform || echo "$LOCALAPPDATA/Microsoft/WinGet/Packages/Hashicorp.Terraform_Microsoft.Winget.Source_8wekyb3d8bbwe/terraform.exe")"
SSH="ssh -n -i $KEY -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -o ServerAliveInterval=15"
step() { echo; echo "=== $(date +%T) $*"; }

step "1/6 allow your current IP and deploy AWS"
IP="$(curl -s -m 15 https://checkip.amazonaws.com | tr -d '\r\n')"
sed -i "s#^allowed_admin_cidr.*#allowed_admin_cidr = \"$IP/32\"#" infra/terraform/terraform.tfvars
"$TF" -chdir=infra/terraform apply -auto-approve -no-color -input=false | grep -E "Apply complete|Error" || true
out() { "$TF" -chdir=infra/terraform output -raw "$1"; }
MGR="$(out manager_public_ip)"; MGR_PRIV="$(out manager_private_ip)"
WEB="$(out web_public_ip)"; K8S="$(out k8s_public_ip)"; BUCKET="$(out cloudtrail_bucket)"
for h in "$MGR" "$WEB" "$K8S"; do
  until $SSH "ubuntu@$h" true 2>/dev/null; do sleep 5; done
  $SSH "ubuntu@$h" 'cloud-init status --wait >/dev/null 2>&1 || true'
done

step "2/6 install Wazuh on the manager (about 8 minutes)"
if ! $SSH "ubuntu@$MGR" 'test -d /var/ossec'; then
  $SSH "ubuntu@$MGR" 'curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && (sudo nohup bash wazuh-install.sh -a > install.log 2>&1 < /dev/null &)'
fi
until $SSH "ubuntu@$MGR" 'grep -q "Installation finished" install.log'; do
  if $SSH "ubuntu@$MGR" 'grep -q "ERROR" install.log'; then echo "Wazuh install failed:"; $SSH "ubuntu@$MGR" 'tail -n 15 install.log'; exit 1; fi
  sleep 20
done
PW="$($SSH "ubuntu@$MGR" 'sudo tar -axf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt -O' | grep -A1 "indexer_username: 'admin'" | grep password | sed "s/.*indexer_password: '//; s/'.*//")"
printf 'url=https://%s\nuser=admin\npassword=%s\n' "$MGR" "$PW" > "$HOME/pfa-secrets/wazuh-dashboard.txt"

step "3/6 agents and Falco on the lab hosts"
cat > infra/ansible/inventory.ini <<EOF
[lab_hosts]
web ansible_host=$WEB
k8s ansible_host=$K8S

[lab_hosts:vars]
ansible_user=ubuntu
ansible_ssh_private_key_file=/root/.ssh/pfa-lab.pem
EOF
WSLROOT="/mnt/$(echo "$ROOT" | sed 's#^/##')"
WSLKEY="/mnt/$(echo "$KEY" | sed 's#^/##')"
MSYS_NO_PATHCONV=1 wsl -d Ubuntu -u root -- bash -c "mkdir -p /root/.ssh && cp '$WSLKEY' /root/.ssh/pfa-lab.pem && chmod 600 /root/.ssh/pfa-lab.pem && cd '$WSLROOT/infra/ansible' && ANSIBLE_HOST_KEY_CHECKING=False ansible-playbook -i inventory.ini site.yml -e wazuh_manager=$MGR_PRIV; rc=\$?; rm -f /root/.ssh/pfa-lab.pem; exit \$rc" | tr -d '\0' | grep -A4 "PLAY RECAP"

step "4/6 CloudTrail ingestion, detection rules, Shuffle integration"
TMP="$(mktemp -d)"
python platform/wazuh/gen_rules.py "$WEB" > "$TMP/pfa_rules.xml"
cp platform/wazuh/shuffle-integration.xml platform/wazuh/test_rules.py "$TMP/"
sed -i "s/16\.171\.234\.132/$WEB/g" "$TMP/test_rules.py"
cat > "$TMP/aws.xml" <<EOF
<!-- PFA aws -->
<ossec_config>
  <wodle name="aws-s3">
    <disabled>no</disabled>
    <interval>1m</interval>
    <run_on_start>yes</run_on_start>
    <skip_on_error>yes</skip_on_error>
    <bucket type="cloudtrail">
      <name>$BUCKET</name>
      <only_logs_after>$(date -u +%Y-%b-%d | tr '[:lower:]' '[:upper:]')</only_logs_after>
    </bucket>
  </wodle>
</ossec_config>
EOF
scp -q -i "$KEY" "$TMP"/* "ubuntu@$MGR:/tmp/"
$SSH "ubuntu@$MGR" 'sudo install -o wazuh -g wazuh -m 660 /tmp/pfa_rules.xml /var/ossec/etc/rules/pfa_rules.xml
  sudo grep -q "PFA aws" /var/ossec/etc/ossec.conf || sudo sh -c "cat /tmp/aws.xml >> /var/ossec/etc/ossec.conf"
  sudo grep -q "PFA shuffle" /var/ossec/etc/ossec.conf || sudo sh -c "cat /tmp/shuffle-integration.xml >> /var/ossec/etc/ossec.conf"
  sudo systemctl restart wazuh-manager && sleep 30 && sudo python3 /tmp/test_rules.py | tail -n 1; sudo /var/ossec/bin/agent_control -l | grep ID'

step "5/6 start Shuffle"
docker compose --project-directory "$HOME/pfa-shuffle/Shuffle" up -d frontend backend orborus opensearch 2>&1 | tail -n 2
MSYS_NO_PATHCONV=1 wsl -d docker-desktop sysctl -w vm.max_map_count=262144 | tr -d '\0'

step "6/6 done"
echo "Wazuh:   https://$MGR   (password in ~/pfa-secrets/wazuh-dashboard.txt)"
echo "Shuffle: http://localhost:3005"
echo "LAB_WEB_IP=$WEB MANAGER_IP=$MGR"
echo
echo "Now open two Git Bash windows and keep them open during the demo:"
echo "  LAB_WEB_IP=$WEB bash playbooks/scripts/start_responder.sh"
echo "  bash playbooks/scripts/start_tunnel.sh $MGR"
