#!/usr/bin/env python3

import ipaddress
import logging
import os
import subprocess
import sys
from pathlib import Path

LOG_DIR = Path("/var/log/hnp")
LOG_FILE = LOG_DIR / "netw_config.log"
RT_TABLES_FILE = Path("/etc/iproute2/rt_tables")
DISPATCHER_DIR = Path("/etc/NetworkManager/dispatcher.d")

TABLE_START = 200
RULE_PRIORITY_FROM = 100
RULE_PRIORITY_TO = 101


def setup_logging():
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        logging.basicConfig(
            filename=str(LOG_FILE),
            level=logging.INFO,
            format="%(asctime)s - %(levelname)s - %(message)s",
        )
    except PermissionError:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s - %(levelname)s - %(message)s",
        )


def log_message(message):
    print(message)
    logging.info(message)


def log_error(message):
    print(f"ERROR: {message}", file=sys.stderr)
    logging.error(message)


def run_command(command, check=True, capture_output=False):
    logging.info("Running command: %s", " ".join(command))

    try:
        result = subprocess.run(
            command,
            check=check,
            capture_output=capture_output,
            text=True,
        )
        return result

    except FileNotFoundError:
        raise RuntimeError(f"Required command not found: {command[0]}")

    except subprocess.CalledProcessError as exc:
        stderr = (exc.stderr or "").strip()
        stdout = (exc.stdout or "").strip()

        details = stderr or stdout or f"exit code {exc.returncode}"

        raise RuntimeError(
            f"Command failed: {' '.join(command)}: {details}"
        ) from exc


def check_root():
    if os.geteuid() != 0:
        log_error("This script must be run as root.")
        sys.exit(1)


def command_exists(command):
    try:
        subprocess.run(
            ["which", command],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
        )
        return True
    except subprocess.CalledProcessError:
        return False


def check_dependencies():
    missing = [
        command
        for command in ("ip", "nmcli")
        if not command_exists(command)
    ]

    if missing:
        log_error(
            "Missing required command(s): " + ", ".join(missing)
        )
        sys.exit(1)


def list_interfaces():
    log_message("Available network interfaces:")

    result = run_command(
        ["ip", "-o", "link", "show"],
        capture_output=True,
    )

    interfaces = []

    for line in result.stdout.splitlines():
        parts = line.split(":", 2)

        if len(parts) < 2:
            continue

        interface = parts[1].strip()

        # ip may display names such as eth0@if123.
        interface = interface.split("@", 1)[0]

        if interface == "lo":
            continue

        interfaces.append(interface)

    for interface in interfaces:
        print(f"  {interface}")

    return interfaces


def parse_ipv4_address(value):
    try:
        return ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        return None


def parse_ipv4_network(value):
    try:
        # Accept either:
        #   192.168.1.0/24
        # or:
        #   192.168.1.0
        #
        # A value without prefix defaults to /24 for compatibility
        # with the original script.
        if "/" not in value:
            value = f"{value}/24"

        return ipaddress.IPv4Network(value, strict=True)

    except ValueError:
        return None


def find_connection_for_interface(interface):
    result = run_command(
        [
            "nmcli",
            "-t",
            "-f",
            "NAME,DEVICE",
            "connection",
            "show",
        ],
        capture_output=True,
    )

    for line in result.stdout.splitlines():
        if ":" not in line:
            continue

        connection_name, device = line.rsplit(":", 1)

        if device == interface:
            return connection_name

    return None


def ensure_connection(interface):
    connection = find_connection_for_interface(interface)

    if connection:
        return connection

    connection = f"{interface}-con"

    log_message(
        f"No NetworkManager profile found for {interface}; "
        f"creating {connection}."
    )

    run_command(
        [
            "nmcli",
            "connection",
            "add",
            "type",
            "ethernet",
            "con-name",
            connection,
            "ifname",
            interface,
        ]
    )

    return connection


def read_rt_tables():
    tables = {}

    if not RT_TABLES_FILE.exists():
        return tables

    for raw_line in RT_TABLES_FILE.read_text().splitlines():
        line = raw_line.strip()

        if not line or line.startswith("#"):
            continue

        parts = line.split()

        if len(parts) < 2:
            continue

        try:
            number = int(parts[0])
        except ValueError:
            continue

        tables[parts[1]] = number

    return tables


def ensure_routing_table(table_name):
    tables = read_rt_tables()

    if table_name in tables:
        return tables[table_name]

    used_numbers = set(tables.values())

    table_number = TABLE_START

    while table_number in used_numbers:
        table_number += 1

    RT_TABLES_FILE.parent.mkdir(parents=True, exist_ok=True)

    with RT_TABLES_FILE.open("a") as handle:
        handle.write(f"{table_number} {table_name}\n")

    log_message(
        f"Created routing table {table_name} with ID {table_number}."
    )

    return table_number


def delete_rule_if_present(selector, value, table_name):
    # Deleting a non-existent rule is harmless here.
    subprocess.run(
        [
            "ip",
            "rule",
            "del",
            selector,
            value,
            "lookup",
            table_name,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def configure_policy_routes(
    interface,
    ip_address,
    gateway,
    network,
    table_name,
):
    # Replace is idempotent: rerunning the script does not create duplicate
    # routes.
    run_command(
        [
            "ip",
            "route",
            "replace",
            str(network),
            "dev",
            interface,
            "src",
            str(ip_address),
            "table",
            table_name,
        ]
    )

    run_command(
        [
            "ip",
            "route",
            "replace",
            "default",
            "via",
            str(gateway),
            "dev",
            interface,
            "table",
            table_name,
        ]
    )

    delete_rule_if_present(
        "from",
        f"{ip_address}/32",
        table_name,
    )
    delete_rule_if_present(
        "to",
        f"{ip_address}/32",
        table_name,
    )

    run_command(
        [
            "ip",
            "rule",
            "add",
            "priority",
            str(RULE_PRIORITY_FROM),
            "from",
            f"{ip_address}/32",
            "lookup",
            table_name,
        ]
    )

    run_command(
        [
            "ip",
            "rule",
            "add",
            "priority",
            str(RULE_PRIORITY_TO),
            "to",
            f"{ip_address}/32",
            "lookup",
            table_name,
        ]
    )


def write_dispatcher_script(
    interface,
    ip_address,
    gateway,
    network,
    table_name,
):
    DISPATCHER_DIR.mkdir(parents=True, exist_ok=True)

    dispatcher_file = (
        DISPATCHER_DIR / f"99-custom-routes-{interface}"
    )

    dispatcher_file.write_text(
        f"""#!/bin/bash
set -u

INTERFACE="{interface}"
IP_ADDRESS="{ip_address}"
GATEWAY="{gateway}"
NETWORK="{network}"
TABLE="{table_name}"

if [ "${{1:-}}" = "$INTERFACE" ] && [ "${{2:-}}" = "up" ]; then
    ip route replace "$NETWORK" dev "$INTERFACE" src "$IP_ADDRESS" table "$TABLE"
    ip route replace default via "$GATEWAY" dev "$INTERFACE" table "$TABLE"

    ip rule del from "$IP_ADDRESS/32" lookup "$TABLE" 2>/dev/null || true
    ip rule del to "$IP_ADDRESS/32" lookup "$TABLE" 2>/dev/null || true

    ip rule add priority {RULE_PRIORITY_FROM} from "$IP_ADDRESS/32" lookup "$TABLE"
    ip rule add priority {RULE_PRIORITY_TO} to "$IP_ADDRESS/32" lookup "$TABLE"
fi

exit 0
"""
    )

    dispatcher_file.chmod(0o755)

    log_message(
        f"Created dispatcher script: {dispatcher_file}"
    )


def configure_interface_and_routes(
    interface,
    ip_address,
    gateway,
    network,
):
    log_message(f"Configuring interface {interface}...")

    if gateway not in network:
        raise ValueError(
            f"Gateway {gateway} is not inside network {network}."
        )

    if ip_address not in network:
        raise ValueError(
            f"IP address {ip_address} is not inside network {network}."
        )

    table_name = f"{interface}_table"
    table_number = ensure_routing_table(table_name)
    connection = ensure_connection(interface)

    prefix_length = network.prefixlen

    log_message(
        f"Using NetworkManager connection: {connection}"
    )
    log_message(
        f"Using routing table: {table_name} ({table_number})"
    )

    # Configure the interface itself persistently through NetworkManager.
    #
    # We intentionally do NOT add the policy-routing table here using
    # nmcli's routing-rules syntax because those properties vary across
    # NetworkManager releases. The dispatcher script below handles the
    # policy-routing rules consistently.
    run_command(
        [
            "nmcli",
            "connection",
            "modify",
            connection,
            "ipv4.method",
            "manual",
            "ipv4.addresses",
            f"{ip_address}/{prefix_length}",
            "ipv4.gateway",
            str(gateway),
            "ipv4.never-default",
            "no",
        ]
    )

    run_command(
        [
            "nmcli",
            "connection",
            "up",
            connection,
        ]
    )

    configure_policy_routes(
        interface,
        ip_address,
        gateway,
        network,
        table_name,
    )

    write_dispatcher_script(
        interface,
        ip_address,
        gateway,
        network,
        table_name,
    )

    log_message(
        f"Configuration completed successfully for {interface}."
    )


def configure_interface():
    interfaces = list_interfaces()

    interface = input(
        "Which interface do you want to configure? Enter the name: "
    ).strip()

    if interface not in interfaces:
        log_error(f"The interface {interface} does not exist.")
        return

    while True:
        raw_ip = input(
            f"Enter IP address for {interface}: "
        ).strip()

        ip_address = parse_ipv4_address(raw_ip)

        if ip_address:
            break

        log_error(
            "Invalid IPv4 address. Please try again."
        )

    while True:
        raw_gateway = input(
            f"Enter gateway address for {interface}: "
        ).strip()

        gateway = parse_ipv4_address(raw_gateway)

        if gateway:
            break

        log_error(
            "Invalid IPv4 gateway. Please try again."
        )

    while True:
        raw_network = input(
            f"Enter network in CIDR format "
            f"(e.g. 192.168.1.0/24): "
        ).strip()

        network = parse_ipv4_network(raw_network)

        if not network:
            log_error(
                "Invalid network. Example: 192.168.1.0/24"
            )
            continue

        if ip_address not in network:
            log_error(
                f"IP address {ip_address} is not inside {network}."
            )
            continue

        if gateway not in network:
            log_error(
                f"Gateway {gateway} is not inside {network}."
            )
            continue

        break

    try:
        configure_interface_and_routes(
            interface,
            ip_address,
            gateway,
            network,
        )

    except (RuntimeError, ValueError) as exc:
        log_error(str(exc))


def show_network_status():
    log_message("Current network status:")
    print("-" * 60)

    log_message("Interfaces and IP addresses:")
    subprocess.run(["ip", "-br", "addr", "show"])
    print()

    log_message("Main routing table:")
    subprocess.run(["ip", "route", "show"])
    print()

    log_message("Routing rules:")
    subprocess.run(["ip", "rule", "show"])
    print()

    log_message("Custom routing tables:")

    tables = read_rt_tables()

    custom_tables = {
        name: number
        for name, number in tables.items()
        if name.endswith("_table")
    }

    if not custom_tables:
        print("No custom routing tables configured.")
        return

    for table_name, table_number in sorted(
        custom_tables.items(),
        key=lambda item: item[1],
    ):
        log_message(
            f"Table {table_name} ({table_number}):"
        )

        subprocess.run(
            [
                "ip",
                "route",
                "show",
                "table",
                table_name,
            ]
        )
        print()


def main_menu():
    while True:
        print("\nMain Menu:")
        print("1. List available interfaces")
        print("2. Configure an interface")
        print("3. Show current network status")
        print("4. Exit")

        choice = input(
            "Enter your choice (1-4): "
        ).strip()

        if choice == "1":
            try:
                list_interfaces()
            except RuntimeError as exc:
                log_error(str(exc))

        elif choice == "2":
            configure_interface()

        elif choice == "3":
            show_network_status()

        elif choice == "4":
            log_message("Exiting the script.")
            break

        else:
            log_error(
                "Invalid choice. Please enter a number between 1 and 4."
            )


def main():
    setup_logging()
    log_message("Starting network configuration script")

    check_root()
    check_dependencies()

    try:
        main_menu()
    except KeyboardInterrupt:
        print()
        log_message("Interrupted by user.")
    finally:
        log_message("Network configuration script completed")


if __name__ == "__main__":
    main()
