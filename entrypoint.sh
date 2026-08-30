#!/bin/bash

set -euo pipefail


echo "======================================"
echo "   Veeam Recovery Decoy"
echo "======================================"


# --------------------------------------------------
# Environment Defaults
# --------------------------------------------------

DECOY_INTERFACE="${DECOY_INTERFACE:-eth0}"

CONFIG_TEMPLATE="/opt/veeam-decoy/etc/hnp/config.template"
#CONFIG_TEMPLATE="/config"
CONFIG="/opt/veeam-decoy/etc/hnp/config"


LOG_DIR="/var/log/veeam"
RAW_LOG="${LOG_DIR}/raw.log"
EVENT_LOG="${LOG_DIR}/events.jsonl"



# --------------------------------------------------
# Prepare Logs
# --------------------------------------------------

mkdir -p "$LOG_DIR"

touch "$RAW_LOG"
touch "$EVENT_LOG"


echo "[+] Interface: ${DECOY_INTERFACE}"



# --------------------------------------------------
# Generate Runtime Config
# --------------------------------------------------

echo "[+] Generating runtime configuration"


if [ ! -f "$CONFIG_TEMPLATE" ]; then

    echo "[!] Missing config template:"
    echo "$CONFIG_TEMPLATE"

    exit 1

fi


export DECOY_INTERFACE


envsubst \
< "$CONFIG_TEMPLATE" \
> "$CONFIG"


echo "[+] Runtime config created"



# --------------------------------------------------
# Application Compatibility Path
# RDP/SSH/VBR expects /etc/hnp/config
# --------------------------------------------------

echo "[+] Preparing /etc/hnp/config"


mkdir -p /etc/hnp


ln -sf \
"$CONFIG" \
/etc/hnp/config


echo "[+] Config linked"


# --------------------------------------------------
# Start rsyslog
# --------------------------------------------------

echo "[+] Starting rsyslog"

rsyslogd || true

# --------------------------------------------------
# Start Log Collector
# --------------------------------------------------

echo "[+] Starting log collector"

# python3 /opt/log_collector.py &
# Change: feed raw.log continuously into the JSONL collector.
# Reason: log_collector.py reads from stdin and otherwise receives no events.
tail -F /var/log/veeam/raw.log | python3 /opt/log_collector.py &


LOGGER_PID=$!


echo "[+] Log collector PID ${LOGGER_PID}"



# --------------------------------------------------
# Service Starter
# --------------------------------------------------

start_service()
{

    NAME="$1"
    FILE="$2"
    ENABLE="$3"


    if [ "${ENABLE}" = "true" ]; then


        if [ -f "${FILE}" ]; then


            echo "[+] Starting ${NAME}"


            python3 "${FILE}" \
            >> "${RAW_LOG}" 2>&1 &


            PID=$!


            echo "${NAME} PID=${PID}"


            sleep 2


        else


            echo "[!] Missing ${FILE}"


        fi


    else


        echo "[-] Disabled ${NAME}"


    fi

}



# --------------------------------------------------
# Veeam Decoys
# --------------------------------------------------


start_service \
"Veeam Backup Server" \
"/opt/veeam-decoy/VBR/vbr_server.py" \
"${ENABLE_VBR:-false}"



start_service \
"Veeam Hardened Repository" \
"/opt/veeam-decoy/VHR/vhr_honeypot.py" \
"${ENABLE_VHR:-false}"



start_service \
"Veeam Windows Repository" \
"/opt/veeam-decoy/VWR/vwr_honeypot.py" \
"${ENABLE_VWR:-false}"



start_service \
"Veeam Enterprise Manager" \
"/opt/veeam-decoy/VBEM/vbem_server.py" \
"${ENABLE_VBEM:-false}"



# --------------------------------------------------
# Access Decoys
# --------------------------------------------------


start_service \
"RDP Honeypot" \
"/opt/veeam-decoy/RDP/rdp_honeypot.py" \
"${ENABLE_RDP:-false}"



start_service \
"SSH Honeypot" \
"/opt/veeam-decoy/SSH/ssh_honeypot.py" \
"${ENABLE_SSH:-false}"



start_service \
"NetBIOS Honeypot" \
"/opt/veeam-decoy/NETB/netbios_honeypot.py" \
"${ENABLE_NETBIOS:-false}"


start_service \
"SMB Honeypot" \
"/opt/veeam-decoy/SMB/smb_honeypot.py" \
"${ENABLE_SMB:-false}"




# --------------------------------------------------
# Status
# --------------------------------------------------

echo ""
echo "[+] Enabled decoys started"
echo "[+] Interface : ${DECOY_INTERFACE}"
echo "[+] Raw Logs  : ${RAW_LOG}"
echo "[+] Events     : ${EVENT_LOG}"
echo ""



# --------------------------------------------------
# Keep Container Alive
# --------------------------------------------------

# trap "
# echo '[+] Stopping Veeam Decoy'
# kill ${LOGGER_PID} 2>/dev/null || true
# exit 0
# " SIGTERM SIGINT

# Change: stop both the JSONL collector and raw.log tail processes on shutdown.
# Reason: the collector pipeline creates a separate tail process that is not
# represented by LOGGER_PID and could otherwise remain running until PID 1 exits.
trap "
echo '[+] Stopping Veeam Decoy'
kill ${LOGGER_PID} 2>/dev/null || true
pkill -TERM -f 'tail -F /var/log/veeam/raw.log' 2>/dev/null || true
exit 0
" SIGTERM SIGINT



# tail -F "${RAW_LOG}"
# Change: run the keep-alive tail in background and wait on its PID.
# Reason: this lets Bash receive SIGTERM immediately and execute the shutdown trap.
tail -F "${RAW_LOG}" &
KEEPALIVE_PID=$!

wait "${KEEPALIVE_PID}"
