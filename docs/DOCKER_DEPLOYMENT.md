# Docker Deployment for Veeam Decoy

This document describes the Docker-based deployment added to the Veeam Decoy project.

The goal of this contribution is to allow the existing Veeam decoy services to run as a single containerized deployment while retaining the original service behavior and adding centralized logging, configurable service startup, and additional protocol simulation.

---

## What Was Dockerized

The following decoy components are started and managed inside the container:

- Veeam Backup & Replication (VBR)
- Veeam Hardened Repository (VHR)
- Veeam Windows Repository (VWR)
- Veeam Backup Enterprise Manager (VBEM)
- Remote Desktop Protocol (RDP)
- SSH
- NetBIOS
- SMB

The Docker image uses:

```text
Rocky Linux 9.8
Python 3
rsyslog
Paramiko
Scapy
aiohttp
cryptography
psutil
netifaces
PyYAML
prettytable
```

---

## Files Added for Docker Deployment

The Docker deployment introduces:

```text
Dockerfile
docker-compose.yml
.env.example
config.template
entrypoint.sh
log_collector.py
```

Additional SMB implementation:

```text
SMB/smb_honeypot.py
```

VBEM web interface:

```text
VBEM/templates/login.html
VBEM/templates/dashboard.html
VBEM/templates/style.css
VBEM/templates/dashboard.css
```

---

## Architecture

```text
                    External Network
                           |
          +----------------+----------------+
          |                |                |
       SSH/RDP          SMB/NetBIOS      Veeam Ports
          |                |                |
          +----------------+----------------+
                           |
                    Docker Published
                         Ports
                           |
                 +-------------------+
                 |   Veeam Decoy     |
                 | Rocky Linux 9.8   |
                 +-------------------+
                           |
        +------------------+------------------+
        |        |        |        |          |
       VBR      VHR      VWR      VBEM     Access
                                            Decoys
                                             |
                                      SSH/RDP/SMB/
                                         NetBIOS
                           |
                     Service Output
                           |
                       raw.log
                           |
                   log_collector.py
                           |
                     events.jsonl
                           |
                   Host ./logs volume
```

---

# Docker Configuration

## Environment File

Create the deployment environment:

```bash
cp .env.example .env
```

Edit `.env` before starting the container.

The real `.env` file is ignored by Git and must never be committed.

Example:

```env
DECOY_INTERFACE=eth0
NETBIOS_MAC=00:15:5D:4A:7C:21

SSH_DECOY_USERNAME=administrator
SSH_DECOY_PASSWORD=ChangeMe-SSH

RDP_DECOY_USERNAME=administrator
RDP_DECOY_PASSWORD=ChangeMe-RDP

VBEM_DECOY_USERNAME=administrator
VBEM_DECOY_PASSWORD=ChangeMe-VBEM

SMTP_ENABLED=no
```

These must be decoy/test credentials.

Do not reuse production credentials.

---

## Runtime Configuration

`config.template` contains the common decoy configuration.

During startup, `entrypoint.sh` performs environment-variable substitution and generates:

```text
/opt/veeam-decoy/etc/hnp/config
```

A compatibility link is provided at:

```text
/etc/hnp/config
```

This allows services originally designed for host installation to use the generated container configuration.

---

# Build and Deployment

## Build

```bash
docker compose build
```

Or:

```bash
docker compose up -d --build
```

## Start

```bash
docker compose up -d
```

## Check Status

```bash
docker compose ps
```

## View Logs

```bash
docker compose logs -f veeam
```

## Stop

```bash
docker compose down
```

---

# Feature Switches

Individual decoys can be enabled or disabled.

```yaml
ENABLE_RDP: "true"
ENABLE_VBR: "true"
ENABLE_VHR: "true"
ENABLE_VWR: "true"
ENABLE_VBEM: "true"
ENABLE_SSH: "true"
ENABLE_NETBIOS: "true"
ENABLE_SMB: "true"
```

This allows a deployment to expose only the required deception services.

---

# Published Ports

| Host Port | Protocol | Component |
|---:|:---:|---|
| 2222 | TCP | SSH -> container 22 |
| 135 | TCP | VWR / RPC |
| 137 | UDP | NetBIOS Name Service |
| 139 | TCP | SMB / NetBIOS Session |
| 445 | TCP | SMB |
| 3389 | TCP | RDP |
| 5985 | TCP | VWR / WinRM |
| 6160 | TCP | VHR |
| 6190 | TCP | VWR |
| 6290 | TCP | VWR |
| 6443 | TCP | VBEM HTTPS |
| 9080 | TCP | VBEM HTTP |
| 9393 | TCP | VBEM |
| 9394 | TCP | VBEM |
| 9397 | TCP | VBEM |
| 9398 | TCP | VBEM HTTPS |
| 9399 | TCP | VBEM HTTP |
| 9443 | TCP | VBEM HTTPS |
| 11731 | TCP | VWR |

TCP/137 is intentionally not published.

The previous `6180` mapping was removed because the current VWR implementation does not bind that port.

Some VBR, VHR and VWR components create additional dynamic listeners internally. These remain inside the container network unless explicitly published.

---

# Work Completed

## Container Runtime

The original host-oriented decoys were adapted to run together inside a Rocky Linux 9.8 container.

The Docker runtime provides:

- automatic configuration generation
- environment-based configuration
- independent service feature switches
- centralized service startup
- persistent logging
- Docker-compatible process logging
- Docker Compose orchestration
- controlled container shutdown

The deployment does not require systemd to operate as PID 1.

---

# Logging Architecture

Some original components expected:

```text
/dev/log
```

which is normally available on a traditional Linux host but may not exist in a standard Docker container.

The affected services were adapted to use process-stream logging.

The resulting pipeline is:

```text
Decoy Python Processes
        |
        v
    stdout/stderr
        |
        v
     raw.log
        |
        v
 log_collector.py
        |
        v
  events.jsonl
        |
        v
   ./logs volume
```

Raw output:

```text
/var/log/veeam/raw.log
```

Structured telemetry:

```text
/var/log/veeam/events.jsonl
```

Host files:

```text
./logs/raw.log
./logs/events.jsonl
```

The JSONL output can be consumed by SIEM, analytics, detection and centralized log-processing systems.

---

# SSH Decoy Improvements

The SSH service uses Paramiko to provide an interactive simulated SSH environment.

Changes include:

- configurable SSH banner
- configurable decoy credentials
- authentication-attempt telemetry
- successful authentication telemetry
- failed authentication telemetry
- simulated interactive shell
- simulated filesystem commands
- simulated hostname
- simulated user identity
- command telemetry
- controlled sudo interaction
- blank-command suppression
- clean disconnect handling

Example prompt:

```text
administrator@VEEAM-SERVER:~$
```

Example:

```text
administrator@VEEAM-SERVER:~$ whoami
administrator

administrator@VEEAM-SERVER:~$ hostname
VEEAM-SERVER
```

Submitted commands are simulated.

They are not passed to the host operating system for arbitrary execution.

---

# RDP Decoy Improvements

The RDP implementation was hardened for actual scanner and client behavior.

Changes include:

- X.224 connection validation
- improved initial negotiation
- TLS transition handling
- safer socket reads
- safer socket writes
- transport disconnect propagation
- session-level disconnect handling
- duplicate disconnect suppression
- termination of later RDP phases after transport closure
- improved Nmap probe handling

Previously, one disconnected connection could continue through later protocol phases and create repeated events such as:

```text
CLIENT_DISCONNECTED
LICENSE_INFO_MISSING
CLIENT_DISCONNECTED
CONFIRM_ACTIVE_MISSING
```

The session now terminates after the underlying transport disconnects.

This produces cleaner and more accurate telemetry.

---

# NetBIOS Improvements

The NetBIOS decoy provides a consistent Windows/Veeam-style identity.

Example:

```text
NetBIOS Name : VEEAM-SERVER
Workgroup    : 24XSIEMPRE
MAC Address  : 00:15:5D:4A:7C:21
```

NetBIOS Name Service operates on:

```text
UDP/137
```

Example telemetry:

```text
NETBIOS_QUERY
NETBIOS_RESPONSE_SENT
```

Telemetry can contain:

- source IP
- source port
- destination
- transaction ID
- query type
- query name

TCP/137 is intentionally not exposed.

---

# SMB Decoy

An SMB decoy was added to complement the simulated Windows/Veeam environment.

Listeners:

```text
TCP/139
TCP/445
```

Implemented behavior includes:

- NetBIOS Session Service handling
- SMB2 negotiation
- SMB dialect 2.0.2
- SMB signing capability advertisement
- realistic FILETIME values
- SMB session setup
- NTLM Type 2 challenge simulation
- NTLM Type 3 session-attempt detection
- connection telemetry

The implementation intentionally does not:

- relay NTLM authentication
- provide genuine Windows file shares
- provide remote command execution
- expose host files

SMB1 is not intentionally implemented.

---

# Veeam Backup Enterprise Manager

VBEM was extended to provide both Veeam-related TCP behavior and web simulation.

HTTP:

```text
9080
9399
```

HTTPS:

```text
6443
9398
9443
```

Additional TCP listeners:

```text
9393
9394
9397
```

Features include:

- IIS-like server identity
- login interface
- dashboard interface
- configurable decoy credentials
- HTTP support
- HTTPS support
- generated TLS certificate
- controlled 404 responses
- controlled 405 responses
- HEAD support
- OPTIONS support
- reduced Python framework information leakage
- quiet behavior for unrelated raw TCP probes

Example identity:

```text
Microsoft-IIS/10.0
```

The generated TLS identity uses the configured VBEM server identity.

---

# VBEM Web Templates

The following templates were added:

```text
VBEM/templates/login.html
VBEM/templates/dashboard.html
VBEM/templates/style.css
VBEM/templates/dashboard.css
```

They provide a controlled decoy user interface rather than exposing framework-default pages.

---

# Veeam Hardened Repository

The VHR simulation was adjusted to avoid unnecessarily responding to unrelated scanner traffic.

Primary published listener:

```text
TCP/6160
```

Recognized protocol commands receive controlled simulated responses.

Unknown input can remain silent.

This allows the service to collect interaction telemetry without responding unrealistically to every arbitrary TCP probe.

Additional dynamic/internal listeners may be created by the VHR simulation.

---

# Veeam Windows Repository

The VWR service was aligned with the ports actually implemented by the decoy.

Published listeners:

```text
135
5985
6190
6290
11731
```

Behavior includes:

- DCE/RPC-like handling on TCP/135
- WinRM-style HTTP behavior on TCP/5985
- HTTP 401/Negotiate-style authentication simulation
- repository status simulation
- connection telemetry
- payload telemetry
- dynamic internal listeners

VWR no longer owns ports that belong to the VHR simulation.

The stale Docker `6180` mapping was removed.

---

# Veeam Backup & Replication

VBR remains part of the containerized deployment.

Implementation:

```text
/opt/veeam-decoy/VBR/vbr_server.py
```

VBR can create fixed and dynamically generated internal listeners.

Only ports explicitly published by Docker Compose become externally reachable.

This prevents internal dynamic simulation ports from automatically expanding the externally exposed host surface.

---

# Network Configuration

The network configuration logic was adapted for container deployment.

The default container interface is:

```text
eth0
```

It can be configured using:

```env
DECOY_INTERFACE=eth0
```

The runtime template applies the selected interface to the enabled decoys.

This avoids hardcoding physical host interface names inside the container deployment.

---

# Telemetry

The centralized pipeline records activity from the enabled services.

Examples of SSH event categories include:

```text
SSH_LOGIN_ATTEMPT
SSH_LOGIN_SUCCESS
SSH_LOGIN_FAILED
SSH_COMMAND
SSH_SUDO_ATTEMPT
```

RDP telemetry includes connection and protocol-stage events such as:

```text
SYN_SCAN
CLIENT_DISCONNECTED
```

NetBIOS telemetry includes:

```text
NETBIOS_QUERY
NETBIOS_RESPONSE_SENT
```

Other services similarly contribute connection and protocol interaction events.

---

# Credential Telemetry

Some decoy authentication interfaces can record credentials submitted to the honeypot.

This is useful deception telemetry but must be considered sensitive security data.

Recommended controls:

- restrict access to the log directory
- restrict log file permissions
- forward logs only to trusted collectors
- protect centralized SIEM storage
- define retention requirements
- never configure genuine production credentials as decoy credentials

---

# Log Permissions

For a deployment collecting credential attempts, restrictive permissions are recommended.

Example:

```bash
chmod 750 ./logs
chmod 640 ./logs/*
```

Ownership should be assigned according to the account or group responsible for managing the deception deployment.

---

# Log Rotation

Both:

```text
raw.log
events.jsonl
```

can grow continuously.

Production deployments should configure log rotation.

`copytruncate` can be used where appropriate so active writers can continue using the same files without requiring the container to restart.

Retention should follow organizational logging requirements.

---

# Network Validation

The Docker deployment was tested from a separate machine.

## TCP Validation

Example:

```bash
nmap -Pn -p 135,139,445,2222,3389,5985,6160,6190,6290,6443,9080,9393,9394,9397,9398,9399,9443,11731 <DECOY_IP>
```

The intended externally published TCP ports should appear reachable.

---

## NetBIOS Validation

```bash
nmap -Pn -sU -p 137 --script nbstat <DECOY_IP>
```

A configured deployment can return:

```text
137/udp open netbios-ns

NetBIOS name: VEEAM-SERVER
NetBIOS MAC: 00:15:5d:4a:7c:21
VEEAM-SERVER<20>
24XSIEMPRE<00>
```

---

## SSH Validation

```bash
nmap -Pn -sV -p 2222 <DECOY_IP>
```

Interactive test:

```bash
ssh -p 2222 administrator@<DECOY_IP>
```

Use only configured decoy credentials.

---

# Docker Validation

Check container status:

```bash
docker compose ps
```

Check processes:

```bash
docker exec veeam ps -ef
```

Check listeners inside the container:

```bash
docker exec veeam ss -lntup
```

Check published ports:

```bash
docker port veeam
```

Follow raw telemetry:

```bash
tail -f logs/raw.log
```

Follow structured telemetry:

```bash
tail -f logs/events.jsonl
```

Check for unexpected runtime failures:

```bash
docker compose logs veeam | grep -Ei 'traceback|exception|fatal|failed'
```

---

# Troubleshooting

## Container Does Not Start

Check:

```bash
docker compose logs veeam
```

Verify `.env`:

```bash
ls -la .env
```

Verify configuration template:

```bash
ls -l config.template
```

---

## Service Is Not Listening

Check the resolved Compose configuration:

```bash
docker compose config
```

Check processes:

```bash
docker exec veeam ps -ef
```

Check listeners:

```bash
docker exec veeam ss -lntup
```

---

## Listener Exists Internally but Not Externally

Check published ports:

```bash
docker port veeam
```

Then check the host:

```bash
sudo ss -lntup
```

The port must be explicitly published through Docker Compose to become externally reachable.

---

## No JSONL Events

Check raw output:

```bash
tail -f logs/raw.log
```

Check structured events:

```bash
tail -f logs/events.jsonl
```

Check collector:

```bash
docker exec veeam ps -ef | grep log_collector
```

---

# Container Security Boundaries

The containerized decoy is intended to observe interaction with deception services.

It should not become a general-purpose attacker execution environment.

The deployment should not:

- execute arbitrary submitted commands
- expose the Docker socket
- mount sensitive host directories
- relay NTLM authentication
- provide a real privileged shell
- expose real backup repositories
- expose production backup data
- reuse production credentials

Deploy the decoy in an isolated or appropriately segmented network according to the organization's deception architecture.

---

# Docker Capabilities

The current Compose configuration uses:

```yaml
cap_add:
  - NET_ADMIN
  - NET_RAW
```

These support network-oriented decoy functionality.

The deployment does not require:

```yaml
privileged: true
```

The Docker socket should not be mounted into the decoy container.

---

# External vs Internal Listeners

Docker exposes only ports explicitly listed in `docker-compose.yml`.

Some VBR, VHR and VWR simulations create additional listeners internally.

Those internal listeners do not automatically become reachable through the Docker host.

This keeps the externally exposed deception surface controlled by the Compose configuration.

---

# Files Added

```text
Dockerfile
docker-compose.yml
.env.example
config.template
entrypoint.sh
log_collector.py

SMB/smb_honeypot.py

VBEM/templates/login.html
VBEM/templates/dashboard.html
VBEM/templates/style.css
VBEM/templates/dashboard.css

docs/DOCKER_DEPLOYMENT.md
```

---

# Files Modified

```text
.gitignore

NETB/netbios_honeypot.py
NETW/network_config.py
RDP/rdp_honeypot.py
SSH/ssh_honeypot.py

VBEM/vbem_server.py
VBR/vbr_server.py
VHR/vhr_honeypot.py
VWR/vwr_honeypot.py
```

---

# Summary of Fixes

## Docker Runtime

- added Rocky Linux 9.8 container runtime
- added Docker Compose orchestration
- added explicit container entrypoint
- added environment-based runtime configuration
- added service enable/disable switches
- removed requirement for systemd as PID 1
- added persistent log volume
- added controlled shutdown behavior

## Logging

- adapted services away from dependency on `/dev/log`
- centralized process output
- added `raw.log`
- added JSONL event collection
- added `events.jsonl`
- preserved network interaction telemetry
- documented credential-log sensitivity
- documented log permissions
- documented rotation requirements

## Networking

- standardized Docker interface configuration
- aligned published ports with implemented listeners
- removed stale TCP/6180 publication
- removed unnecessary TCP/137 publication
- retained UDP/137
- kept dynamic service ports internal by default

## SSH

- added interactive simulated shell
- added configurable decoy credentials
- added authentication telemetry
- added command telemetry
- added controlled sudo simulation
- improved prompt identity
- suppressed blank command noise
- prevented arbitrary shell command execution

## RDP

- improved X.224 handling
- improved TLS transition
- improved socket failure handling
- propagated transport disconnects
- stopped later processing after disconnect
- removed duplicate disconnect events
- improved scanner compatibility

## NetBIOS

- improved server identity
- added configurable NetBIOS name
- added workgroup identity
- added configurable Microsoft-like MAC
- improved query telemetry

## SMB

- added SMB2 deception service
- added TCP/139
- added TCP/445
- added NBSS handling
- added SMB2 negotiation
- added NTLM challenge simulation
- avoided NTLM relay
- avoided remote file access
- avoided remote command execution

## VBEM

- added HTTP simulation
- added HTTPS simulation
- added IIS-style identity
- added login page
- added dashboard
- added web templates
- added configurable credentials
- added controlled HTTP errors
- reduced framework information leakage
- hardened raw TCP probe behavior

## VHR

- hardened responses to unrelated traffic
- maintained controlled protocol responses
- retained internal dynamic behavior

## VWR

- aligned published ports with implemented listeners
- separated VWR/VHR listener ownership
- added RPC-like behavior
- added WinRM-like behavior
- retained controlled repository simulation
- removed stale 6180 exposure

---

# Contribution Goal

The purpose of this contribution is to provide a container-oriented deployment option for Veeam Decoy.

It does not replace the existing:

- OVA deployment
- manual Rocky Linux installation
- existing administration workflows

Instead, Docker deployment provides an additional option for environments requiring:

- reproducible deployments
- portable deployments
- easier service packaging
- controlled external port exposure
- environment-based configuration
- centralized telemetry
- simplified lifecycle management

The original decoy project remains the foundation of the implementation, while the Docker layer provides an additional deployment and operational model.
