# IR-Brute-Force-Attack---Project
IR Brute Force Attack Detection using Microsoft Sentinel, IDS DFE, Honeypot, Kali Linux
# Incident Response – Brute Force Attack (Azure)  
## Detection & Response using Microsoft Sentinel + Microsoft Defender for Endpoint (MDE) + Honeypot (SSH) + Kali (Authorized Lab)

> **CyberNova Academy – SOC / IR / Threat Hunting Portfolio Project**  
This project demonstrates an end-to-end **SOC detection + incident response workflow** in **Microsoft Sentinel** using:
- **Microsoft Defender for Endpoint (MDE)** for endpoint detection & response (EDR/XDR)
- **Microsoft Sentinel** for SIEM correlation, incident management, hunting, and automation
- **Honeypot (SSH)** hosted in **Azure** to attract brute-force attempts and generate high-signal telemetry  
- **Kali Linux (Azure-hosted)** to simulate an **authorized brute-force** pattern in a controlled environment

✅ This README is written as a portfolio artifact with **repeatable steps**, **technical evidence**, **KQL**, and **screenshots placeholders**.

---

## What This Project Proves (SOC + IR Capability)
- Azure security lab engineering (networking, NSGs, logging, hardening)
- Honeypot deployment and telemetry generation (SSH honeypot + auth logs)
- Microsoft Sentinel onboarding and connector configuration
- MDE onboarding for Linux/Windows endpoints and EDR response actions
- KQL detection engineering (analytics rule + tuning)
- Incident response workflow (triage → containment → eradication → recovery)
- Threat hunting (pivoting, timelines, correlation, IoCs)

---

## Architecture (High-Level)

| Component | Azure Service / Tool | Purpose |
|---|---|---|
| **Sentinel Workspace** | Log Analytics + Microsoft Sentinel | SIEM, correlation, incidents, hunting |
| **Honeypot VM (Linux)** | Ubuntu VM + SSH Honeypot (Cowrie) | Capture brute-force attempts + logs |
| **EDR/IDS** | Microsoft Defender for Endpoint (MDE) | Endpoint telemetry + response actions |
| **Attacker VM** | Kali Linux VM in Azure | Authorized attack simulation |
| **Network Controls** | VNet + NSGs | Restrict/allow traffic for lab |
| **Logging** | AMA/Syslog + Sentinel connectors | Collect auth logs and correlate |

**Traffic Flow**
Kali (Azure) → SSH Honeypot (Azure) → logs (Syslog/Cowrie) → Sentinel (Log Analytics)  
MDE agent on Honeypot VM → MDE telemetry → Sentinel (MDE connector) → Incidents + Automation

---

## Prerequisites
- Azure subscription with permissions to create:
  - Resource Groups, VMs, VNet/NSGs
  - Log Analytics Workspace, Microsoft Sentinel
- Microsoft Defender for Endpoint tenant enabled (or Defender for Cloud Defender for Servers Plan 2 if using it for onboarding)
- GitHub repo for portfolio artifacts:
  - `/images` folder for screenshots
  - `/docs` folder for reports

---

# 1) Build the Azure Lab (Resource Group, VNet, NSGs)

## 1.1 Create Resource Group
```bash
az group create --name rg-soc-ir-bruteforce --location australiaeast
1.2 Create VNet + Subnet
az network vnet create \
  --resource-group rg-soc-ir-bruteforce \
  --name vnet-soclab \
  --address-prefix 10.10.0.0/16 \
  --subnet-name snet-soclab \
  --subnet-prefix 10.10.1.0/24
1.3 Create NSG (Honeypot)
For a honeypot, we intentionally allow SSH from the attacker VM public IP or lab subnet only.

az network nsg create \
  --resource-group rg-soc-ir-bruteforce \
  --name nsg-honeypot
Allow SSH inbound (restrict scope for safety):

az network nsg rule create \
  --resource-group rg-soc-ir-bruteforce \
  --nsg-name nsg-honeypot \
  --name Allow-SSH-Lab \
  --priority 100 \
  --direction Inbound \
  --access Allow \
  --protocol Tcp \
  --source-address-prefixes 10.10.1.0/24 \
  --source-port-ranges "*" \
  --destination-address-prefixes "*" \
  --destination-port-ranges 22
✅ Screenshots to capture:

images/azure-rg-vnet-nsg.png

images/nsg-rule-allow-ssh-lab.png

2) Deploy Microsoft Sentinel (Log Analytics + Sentinel)
2.1 Create Log Analytics Workspace
az monitor log-analytics workspace create \
  --resource-group rg-soc-ir-bruteforce \
  --workspace-name law-soc-ir-lab \
  --location australiaeast
2.2 Enable Microsoft Sentinel on Workspace
Sentinel enablement is typically done in portal. (If using ARM/Bicep, add it as code below.)

// sentinel.bicep (optional)
param workspaceName string = 'law-soc-ir-lab'

resource law 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspaceName
}

resource sentinel 'Microsoft.SecurityInsights/onboardingStates@2022-12-01-preview' = {
  name: 'default'
  scope: law
  properties: {}
}
✅ Screenshots:

images/sentinel-enabled.png

images/sentinel-workspace-overview.png

3) Deploy Honeypot VM (Ubuntu) + Install Cowrie SSH Honeypot
3.1 Create Honeypot VM
az vm create \
  --resource-group rg-soc-ir-bruteforce \
  --name vm-honeypot-ssh \
  --image Ubuntu2204 \
  --size Standard_B2s \
  --vnet-name vnet-soclab \
  --subnet snet-soclab \
  --nsg nsg-honeypot \
  --admin-username socadmin \
  --generate-ssh-keys
Get public IP:

az vm show -d -g rg-soc-ir-bruteforce -n vm-honeypot-ssh --query publicIps -o tsv
✅ Screenshots:

images/azure-vm-honeypot-created.png

3.2 Install Cowrie (SSH Honeypot)
Cowrie is a widely used SSH honeypot that logs login attempts and attacker commands.

SSH into the honeypot:

ssh socadmin@<HONEYPOT_PUBLIC_IP>
Install dependencies:

sudo apt update && sudo apt -y upgrade
sudo apt -y install git python3-venv python3-pip libssl-dev libffi-dev build-essential
Create cowrie user:

sudo adduser --disabled-password --gecos "" cowrie
sudo su - cowrie
Install Cowrie:

git clone https://github.com/cowrie/cowrie.git
cd cowrie
python3 -m venv cowrie-env
source cowrie-env/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
cp etc/cowrie.cfg.dist etc/cowrie.cfg
Configure Cowrie ports (listen on 2222 internally, forward 22 externally):

nano etc/cowrie.cfg
Set/confirm:

[ssh]
listen_endpoints = tcp:2222:interface=0.0.0.0
Start Cowrie:

bin/cowrie start
bin/cowrie status
Verify logs:

ls -la var/log/cowrie
tail -f var/log/cowrie/cowrie.log
✅ Screenshots:

images/cowrie-running-status.png

images/cowrie-log-tail.png

3.3 Forward Port 22 → 2222 (Honeypot)
Install authbind OR use iptables redirect (lab only):

sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-ports 2222
sudo iptables -t nat -L -n -v
Persist iptables:

sudo apt -y install iptables-persistent
sudo netfilter-persistent save
✅ Screenshot:

images/iptables-redirect-22-2222.png

4) Onboard Honeypot VM to Microsoft Defender for Endpoint (MDE)
Onboarding steps depend on your tenant method (Defender portal script vs Defender for Cloud).
This section documents a repeatable approach and shows evidence in Sentinel + MDE.

4.1 Install MDE for Linux (Ubuntu)
sudo apt-get install -y curl
curl -o microsoft.list https://packages.microsoft.com/config/ubuntu/22.04/prod.list
sudo mv ./microsoft.list /etc/apt/sources.list.d/microsoft-prod.list
curl https://packages.microsoft.com/keys/microsoft.asc | sudo apt-key add -
sudo apt-get update
sudo apt-get install -y mdatp
Check health:

mdatp health
Onboard (use your org’s onboarding package from Defender portal):

sudo python3 MicrosoftDefenderATPOnboardingLinuxServer.py
Verify:

mdatp health | egrep "healthy|org_id|licensed|onboarding"
✅ Screenshots:

images/mde-linux-onboarded.png

images/mde-device-in-portal.png

5) Connect Data Sources to Microsoft Sentinel (MDE + Syslog)
5.1 Enable Microsoft Defender for Endpoint Connector
In Sentinel:

Data connectors → Microsoft Defender for Endpoint → Connect

✅ Screenshot:

images/sentinel-mde-connector.png

5.2 Ingest Syslog (Cowrie + Auth Logs)
Install Azure Monitor Agent (AMA) via portal or extension, then enable Syslog collection to your workspace.

Confirm syslog events arriving (Sentinel Logs):

Syslog
| take 20
If Cowrie logs are in files, forward them to syslog (recommended) using rsyslog:

sudo apt -y install rsyslog
sudo nano /etc/rsyslog.d/50-cowrie.conf
Add:

module(load="imfile")

input(type="imfile"
      File="/home/cowrie/cowrie/var/log/cowrie/cowrie.log"
      Tag="cowrie:"
      Severity="info"
      Facility="local7")

local7.*    /var/log/cowrie-syslog.log
Restart rsyslog:

sudo systemctl restart rsyslog
sudo systemctl status rsyslog --no-pager
✅ Screenshots:

images/sentinel-syslog-received.png

images/cowrie-syslog-forwarding.png

6) Deploy Kali in Azure (Authorized Attack Simulator)
6.1 Create Kali VM (Lab Only)
az vm create \
  --resource-group rg-soc-ir-bruteforce \
  --name vm-kali-attacker \
  --image Debian11 \
  --size Standard_B2s \
  --vnet-name vnet-soclab \
  --subnet snet-soclab \
  --admin-username kaliadmin \
  --generate-ssh-keys
Install Kali tools as needed (authorized lab).
✅ Screenshot:

images/kali-vm-created.png

7) Simulate Brute Force Attempts (Safe + Authorized)
Important: This portfolio uses a controlled lab.
To generate brute-force telemetry without providing weaponized instructions, we simulate repeated failed SSH logins in a safe loop.

From Kali (or any Linux box in the lab), run repeated failed SSH attempts:

for i in $(seq 1 50); do
  echo "Attempt $i"
  ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -o StrictHostKeyChecking=no testuser@<HONEYPOT_PRIVATE_IP> "exit" || true
done
This creates:

Cowrie login attempts + command activity logs

Syslog authentication failures

Correlated Sentinel detections

✅ Screenshots:

images/attack-simulation-loop.png

images/cowrie-login-attempts.png

8) Detection Engineering in Sentinel (KQL Analytics Rule)
8.1 Identify Cowrie Events in Syslog
Syslog
| where SyslogMessage has "cowrie"
| take 50
8.2 Brute Force Detection (Threshold-Based)
Detect repeated failed logins by source IP over a time window.

let timeframe = 30m;
let threshold = 10;
Syslog
| where TimeGenerated > ago(timeframe)
| where SyslogMessage has "cowrie" 
| where SyslogMessage has_any ("login attempt", "failed", "authentication failed", "Unknown user")
| extend SrcIP = extract(@'(\d{1,3}\.){3}\d{1,3}', 0, SyslogMessage)
| summarize FailedAttempts=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) by SrcIP, Computer
| where FailedAttempts >= threshold
| order by FailedAttempts desc
✅ Screenshot:

images/kql-bruteforce-results.png

8.3 Create Analytics Rule (Scheduled)
Name: IR - Brute Force Attempt (Cowrie/Syslog)

Query: use the KQL above

Run every: 5 minutes

Lookup period: 30 minutes

Entity mapping:

IP = SrcIP

Host = Computer

Severity: High

Tactics: Credential Access, Initial Access

✅ Screenshots:

images/sentinel-analytics-rule.png

images/sentinel-incident-created.png

9) Correlate with MDE (Defender for Endpoint Telemetry)
9.1 Confirm Device in MDE
Validate onboarding and look for relevant events.
In Sentinel, search MDE tables (availability depends on connector config):

DeviceNetworkEvents
| where TimeGenerated > ago(1h)
| where RemotePort == 22
| take 50
9.2 Hunt for SSH-Related Network Connections (MDE)
DeviceNetworkEvents
| where TimeGenerated > ago(1h)
| where RemotePort == 22
| summarize Connections=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) 
  by DeviceName, RemoteIP
| order by Connections desc
✅ Screenshots:

images/mde-network-events-ssh.png

images/mde-device-timeline.png

10) Incident Response (IR) – Triage → Containment → Eradication → Recovery
10.1 Triage (SOC Analyst Workflow)
Evidence checklist:

Source IP (attacker)

Target host (honeypot)

Attempt volume + time window

Usernames attempted (Cowrie logs)

Any post-auth command activity (Cowrie command logs)

Related MDE telemetry (network events, suspicious processes)

✅ Screenshots:

images/incident-evidence-summary.png

images/cowrie-command-activity.png

10.2 Containment (Demonstrate Real Response)
Option A: Block Source IP at NSG (Fast containment)
az network nsg rule create \
  --resource-group rg-soc-ir-bruteforce \
  --nsg-name nsg-honeypot \
  --name Deny-Attacker-IP \
  --priority 200 \
  --direction Inbound \
  --access Deny \
  --protocol Tcp \
  --source-address-prefixes <ATTACKER_PRIVATE_IP_OR_RANGE> \
  --source-port-ranges "*" \
  --destination-address-prefixes "*" \
  --destination-port-ranges 22
✅ Screenshot:

images/nsg-block-attacker.png

Option B: MDE Response Action (Isolate Device – Lab Demonstration)
In MDE portal: Device → Isolate device (used only in lab/testing)
✅ Screenshot:

images/mde-isolation-action.png

10.3 Eradication / Hardening
Disable password auth on SSH (if running real SSH; honeypot remains intentionally exposed)

Enforce NSG restrictions (only lab subnet)

Add alert tuning (exclude expected scanner IPs)

Add geo/IP reputation enrichment (optional)

Example hardening on a normal SSH server:

sudo nano /etc/ssh/sshd_config
Set:

PasswordAuthentication no
PermitRootLogin no
MaxAuthTries 3
LoginGraceTime 20
Restart:

sudo systemctl restart ssh
✅ Screenshot:

images/ssh-hardening.png

10.4 Recovery + Lessons Learned
Verify no further brute force hits after NSG block

Confirm analytics rule fires only when meaningful threshold is met

Document improvements in docs/Tuning-Log.md

✅ Screenshots:

images/post-containment-no-alerts.png

11) Threat Hunting Playbook (Repeatable Hunts)
11.1 Hunt: Top Offenders by IP (Last 24 Hours)
Syslog
| where TimeGenerated > ago(24h)
| where SyslogMessage has "cowrie"
| extend SrcIP = extract(@'(\d{1,3}\.){3}\d{1,3}', 0, SyslogMessage)
| summarize Attempts=count() by SrcIP
| order by Attempts desc
11.2 Hunt: Recon → Brute Force Chain (Timeline)
let attackerIp = "<ATTACKER_IP>";
Syslog
| where TimeGenerated > ago(6h)
| where SyslogMessage has attackerIp
| project TimeGenerated, Computer, SyslogMessage
| order by TimeGenerated asc
11.3 Hunt: Validate Containment (No New Events)
let attackerIp = "<ATTACKER_IP>";
Syslog
| where TimeGenerated > ago(1h)
| where SyslogMessage has attackerIp
| summarize Hits=count()
✅ Screenshots:

images/hunt-top-offenders.png

images/hunt-timeline.png

images/hunt-containment-validation.png

12) Evidence Pack (Screenshots You Must Add)
Create an /images folder and include:

images/azure-rg-vnet-nsg.png

images/sentinel-enabled.png

images/sentinel-mde-connector.png

images/cowrie-running-status.png

images/cowrie-log-tail.png

images/sentinel-syslog-received.png

images/attack-simulation-loop.png

images/kql-bruteforce-results.png

images/sentinel-incident-created.png

images/mde-network-events-ssh.png

images/nsg-block-attacker.png

images/mde-isolation-action.png

images/hunt-timeline.png

Repository Structure (Suggested)
.
├── README.md
├── docs
│   ├── IR-Report.md
│   ├── Hunt-Notes.md
│   ├── Detections.md
│   └── Tuning-Log.md
└── images
    ├── (your screenshots here)
Key Skills Demonstrated
Microsoft Sentinel SIEM engineering + KQL detection development

MDE onboarding, telemetry correlation, and response actions

Azure lab architecture: NSGs, VNet isolation, secure exposure

Honeypot deployment and high-signal threat telemetry capture

Incident response lifecycle with containment and validation

Threat hunting with pivots, timelines, and evidence-driven decisions

Contact
LinkedIn: https://www.linkedin.com/company/109275899/admin/page-posts/published/

Email: training@cybernovaacademy.com.au

Portfolio: https://github.com/yourusername

