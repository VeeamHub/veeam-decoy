#!/usr/bin/env python3

import asyncio
import configparser
import datetime
import gzip
import logging
from logging.handlers import TimedRotatingFileHandler
import os
import shutil
import smtplib
import socket
import traceback
from collections import deque
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr

import netifaces
from prettytable import PrettyTable


HOSTNAME = socket.gethostname()
NETBIOS_PORT = 137

running = True
new_connections = deque(maxlen=1000)

LOG_DIR = "/var/log/hnp"
os.makedirs(LOG_DIR, exist_ok=True)


class CompressedTimedRotatingFileHandler(TimedRotatingFileHandler):
    def __init__(
        self,
        filename,
        when="midnight",
        interval=1,
        backupCount=30,
        encoding=None,
        delay=False,
        utc=False,
        atTime=None,
    ):
        super().__init__(
            filename,
            when,
            interval,
            backupCount,
            encoding,
            delay,
            utc,
            atTime,
        )

    def rotator(self, source, dest):
        with open(source, "rb") as f_in:
            with gzip.open(f"{dest}.gz", "wb") as f_out:
                shutil.copyfileobj(f_in, f_out)

        os.remove(source)


LOG_FILE = os.path.join(LOG_DIR, "netbios_honeypot.log")

file_handler = CompressedTimedRotatingFileHandler(
    LOG_FILE,
    when="midnight",
    interval=1,
    backupCount=30,
)


class RFC5424Formatter(logging.Formatter):
    def format(self, record):
        timestamp = self.formatTime(
            record,
            datefmt="%Y-%m-%dT%H:%M:%S",
        )

        return (
            f"<{record.levelno}>1 {timestamp} "
            f"{HOSTNAME} netbios_honeypot - - - "
            f"{record.getMessage()}"
        )


formatter = RFC5424Formatter()
file_handler.setFormatter(formatter)

logging.basicConfig(
    level=logging.INFO,
    handlers=[file_handler],
)

stream_handler = logging.StreamHandler()
stream_handler.setFormatter(formatter)
logging.getLogger().addHandler(stream_handler)


def log_event(
    event_type,
    source_ip,
    source_port,
    dest_ip,
    dest_port,
    additional_info=None,
):
    timestamp = datetime.datetime.now(
        datetime.timezone.utc
    ).isoformat()

    message = (
        f"{timestamp} {event_type} "
        f"source={source_ip}:{source_port} "
        f"destination={dest_ip}:{dest_port}"
    )

    if additional_info:
        message += f" {additional_info}"

    return message


def get_interface_ip(interface):
    try:
        addresses = netifaces.ifaddresses(interface)

        if netifaces.AF_INET not in addresses:
            return None

        for address in addresses[netifaces.AF_INET]:
            ip = address.get("addr")

            if ip and not ip.startswith("127."):
                return ip

    except (ValueError, KeyError) as exc:
        logging.error(
            f"Could not read interface {interface}: {exc}"
        )

    except Exception as exc:
        logging.error(
            f"Unexpected error reading interface "
            f"{interface}: {exc}"
        )

    return None


class NetBIOSHoneypot(asyncio.DatagramProtocol):
    def __init__(
        self,
        host,
        port,
        server_name,
        workgroup,
        mac_address=None,
    ):
        self.host = host
        self.port = port
        self.mac_address = mac_address
        self.server_name = (
            server_name.upper().strip()[:15]
            or "VEEAM-SERVER"
        )
        self.workgroup = (
            workgroup.upper().strip()[:15]
            or "WORKGROUP"
        )
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

        logging.info(
            f"NETBIOS_LISTENER_READY "
            f"address={self.host}:{self.port} "
            f"server_name={self.server_name} "
            f"workgroup={self.workgroup}"
        )

    def error_received(self, exc):
        logging.warning(
            f"NETBIOS_UDP_ERROR "
            f"address={self.host}:{self.port} "
            f"error={exc}"
        )

    def connection_lost(self, exc):
        if exc:
            logging.warning(
                f"NETBIOS_LISTENER_CLOSED "
                f"address={self.host}:{self.port} "
                f"error={exc}"
            )
        else:
            logging.info(
                f"NETBIOS_LISTENER_CLOSED "
                f"address={self.host}:{self.port}"
            )

    @staticmethod
    def _decode_netbios_name(encoded):
        """
        Decode a first-level encoded NetBIOS name when present.

        NetBIOS names are encoded as 32 ASCII bytes where each nibble is
        represented by the letters A-P.
        """
        if len(encoded) != 32:
            return None

        try:
            output = bytearray()

            for index in range(0, 32, 2):
                high = encoded[index] - ord("A")
                low = encoded[index + 1] - ord("A")

                if not (
                    0 <= high <= 15
                    and 0 <= low <= 15
                ):
                    return None

                output.append((high << 4) | low)

            # The final byte is the NetBIOS suffix/type.
            return output[:15].decode(
                "ascii",
                errors="ignore",
            ).rstrip()

        except Exception:
            return None

    def parse_query(self, data):
        result = {
            "transaction_id": None,
            "opcode": None,
            "question_count": None,
            "query_name": None,
            "query_type": None,
        }

        if len(data) < 12:
            return result

        result["transaction_id"] = data[0:2].hex()

        flags = int.from_bytes(data[2:4], "big")
        result["opcode"] = (flags >> 11) & 0x0F
        result["question_count"] = int.from_bytes(
            data[4:6],
            "big",
        )

        # Typical NBNS question:
        # 12-byte header
        # 0x20 followed by 32-byte encoded name
        # 0x00 terminator
        # 2-byte QTYPE
        # 2-byte QCLASS
        if len(data) >= 50 and data[12] == 0x20:
            encoded_name = data[13:45]
            result["query_name"] = (
                self._decode_netbios_name(encoded_name)
            )

            if data[45] == 0x00:
                result["query_type"] = int.from_bytes(
                    data[46:48],
                    "big",
                )

        return result

    def create_netbios_response(self, request):
        """
        Build a lightweight NBNS node-status style response.

        The original code used a static transaction ID. Real NBNS responses
        must echo the request transaction ID, otherwise clients can reject
        the packet immediately.
        """
        if len(request) < 2:
            return None

        transaction_id = request[:2]

        # Response flags: response + authoritative.
        flags = b"\x84\x00"

        question_count = b"\x00\x00"
        answer_count = b"\x00\x01"
        authority_count = b"\x00\x00"
        additional_count = b"\x00\x00"

        header = (
            transaction_id
            + flags
            + question_count
            + answer_count
            + authority_count
            + additional_count
        )

        # Node status name. Keep the payload deliberately small and safe.
        encoded_name = (
            b"\x20"
            + b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            + b"\x00"
        )

        rr_type = b"\x00\x21"      # NBSTAT
        rr_class = b"\x00\x01"     # IN
        ttl = b"\x00\x00\x00\x00"

        server_name = (
            self.server_name
            .ljust(15)
            .encode("ascii", errors="ignore")[:15]
        )

        workgroup = (
            self.workgroup
            .ljust(15)
            .encode("ascii", errors="ignore")[:15]
        )

        # Two names:
        # <server><20> = file server service
        # <workgroup><00> = workgroup/domain name
        # node_names = (
        #     b"\x02"
        #     + server_name
        #     + b"\x20"
        #     + b"\x00\x04"
        #     + workgroup
        #     + b"\x00"
        #     + b"\x00\x84"
        # )

        #For a normal Windows workgroup/domain-style NetBIOS name,
        # that entry should generally be group, not unique.

        node_names = (
            b"\x02"
            + server_name
            + b"\x20"
            + b"\x04\x00"
            + workgroup
            + b"\x00"
            + b"\x84\x00"
        )

        # Minimal statistics/MAC field.
        # statistics = (
        #     b"\x00\x00\x00\x00\x00\x00"
        #     + (b"\x00" * 46)
        # )

        # That corresponds to your container MAC:
        # statistics = (
        #     bytes.fromhex("0242ac140002")
        #     + (b"\x00" * 46)
        # )

        # Use the configurable decoy MAC in the NBSTAT response instead of
        # exposing the Docker container's real MAC address (02:42:xx:xx:xx:xx).
        # This makes the NetBIOS fingerprint consistent with the emulated host.

        mac_bytes = bytes.fromhex(
            self.mac_address.replace(":", "")
        )

        # statistics = (
            # mac_bytes
            # + (b"\x00" * 46)
        # )

        # NBSTAT node statistics.
        # Keep values small and plausible instead of returning an all-zero
        # statistics block, which can make the emulated host look synthetic.

        statistics = (
            mac_bytes                              # Unit ID / advertised MAC (6)
            + b"\x00"                              # Jumpers (1)
            + b"\x00"                              # Test result (1)
            + (0x0001).to_bytes(2, "big")          # Version number
            + (3600).to_bytes(2, "big")            # Period of statistics
            + (0).to_bytes(2, "big")               # CRC errors
            + (0).to_bytes(2, "big")               # Alignment errors
            + (0).to_bytes(2, "big")               # Collisions
            + (0).to_bytes(2, "big")               # Send aborts
            + (128).to_bytes(4, "big")             # Good sends
            + (142).to_bytes(4, "big")             # Good receives
            + (0).to_bytes(2, "big")               # Retransmits
            + (0).to_bytes(2, "big")               # No-resource conditions
            + (8).to_bytes(2, "big")               # Free command blocks
            + (16).to_bytes(2, "big")              # Total command blocks
            + (16).to_bytes(2, "big")              # Max command blocks
            + (0).to_bytes(2, "big")               # Pending sessions
            + (4).to_bytes(2, "big")               # Max pending sessions
            + (16).to_bytes(2, "big")              # Max sessions possible
            + (576).to_bytes(2, "big")             # Session packet size
        )

        rdata = node_names + statistics
        rdlength = len(rdata).to_bytes(2, "big")

        return (
            header
            + encoded_name
            + rr_type
            + rr_class
            + ttl
            + rdlength
            + rdata
        )

    def datagram_received(self, data, addr):
        source_ip, source_port = addr

        if source_ip == self.host:
            return

        parsed = self.parse_query(data)

        details = [
            f"bytes={len(data)}",
        ]

        if parsed["transaction_id"]:
            details.append(
                f"transaction_id={parsed['transaction_id']}"
            )

        if parsed["query_name"]:
            details.append(
                f"query_name={parsed['query_name']}"
            )

        if parsed["query_type"] is not None:
            details.append(
                f"query_type=0x{parsed['query_type']:04x}"
            )

        event = log_event(
            "NETBIOS_QUERY",
            source_ip,
            source_port,
            self.host,
            self.port,
            " ".join(details),
        )

        logging.info(event)
        new_connections.append(event)

        if len(data) < 12:
            logging.warning(
                log_event(
                    "NETBIOS_MALFORMED_QUERY",
                    source_ip,
                    source_port,
                    self.host,
                    self.port,
                    f"bytes={len(data)}",
                )
            )
            return

        response = self.create_netbios_response(data)

        if response is None:
            return

        try:
            self.transport.sendto(response, addr)

            logging.info(
                log_event(
                    "NETBIOS_RESPONSE_SENT",
                    self.host,
                    self.port,
                    source_ip,
                    source_port,
                    f"bytes={len(response)}",
                )
            )

        except Exception as exc:
            logging.error(
                log_event(
                    "NETBIOS_RESPONSE_ERROR",
                    self.host,
                    self.port,
                    source_ip,
                    source_port,
                    f"error={exc}",
                )
            )


class ConfigError(Exception):
    pass


def load_config():
    config = configparser.ConfigParser()

    config_file = "/etc/hnp/config"
    loaded = config.read(config_file)

    if not loaded:
        raise ConfigError(
            f"Could not read configuration file {config_file}"
        )

    if "NETBIOS" not in config:
        raise ConfigError(
            "The [NETBIOS] section is not present "
            "in the configuration file"
        )

    if "Email" not in config:
        raise ConfigError(
            "The [Email] section is not present "
            "in the configuration file"
        )

    netbios_config = config["NETBIOS"]

    server_name = netbios_config.get(
        "server_name",
        "VEEAM-SERVER",
    ).strip()

    workgroup = netbios_config.get(
        "workgroup",
        "WORKGROUP",
    ).strip()

    mac_address = netbios_config.get(
        "mac_address",
        "",
    ).strip()

    interfaces = [
        item.strip()
        for item in netbios_config.get(
            "interfaces",
            "",
        ).split(",")
        if item.strip()
    ]

    if not interfaces:
        raise ConfigError(
            "No interfaces specified in [NETBIOS]"
        )

    email_config = config["Email"]

    return (
        server_name,
        workgroup,
        mac_address,
        interfaces,
        email_config,
    )


def send_email(config, subject, body):
    if config.get(
        "Enabled",
        "No",
    ).lower() != "yes":
        return False

    required_keys = (
        "smtp_server",
        "smtp_port",
        "smtp_username",
        "smtp_password",
        "from_email",
        "to_email",
    )

    missing = [
        key
        for key in required_keys
        if not config.get(key)
    ]

    if missing:
        logging.error(
            "Email enabled but configuration is missing: "
            + ", ".join(missing)
        )
        return False

    msg = MIMEMultipart()

    msg["From"] = formataddr(
        (
            config.get(
                "from_name",
                "NETBIOS Honeypot",
            ),
            config["from_email"],
        )
    )

    msg["To"] = config["to_email"]
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain", "utf-8"))

    try:
        smtp_port = int(config["smtp_port"])

        with smtplib.SMTP(
            config["smtp_server"],
            smtp_port,
            timeout=15,
        ) as server:
            server.starttls()
            server.login(
                config["smtp_username"],
                config["smtp_password"],
            )
            server.send_message(msg)

        logging.info("Email sent successfully")
        return True

    except Exception as exc:
        logging.error(
            f"Error sending email: {exc}"
        )
        return False


async def email_summary(config):
    global new_connections

    while running:
        await asyncio.sleep(300)

        if not new_connections:
            logging.info(
                "No new NETBIOS connections to report"
            )
            continue

        count = len(new_connections)

        if config.get(
            "Enabled",
            "No",
        ).lower() != "yes":
            logging.info(
                f"Email disabled; {count} NETBIOS events logged."
            )
            new_connections.clear()
            continue

        subject = (
            "NETBIOS Honeypot Connection Summary - "
            f"{HOSTNAME}"
        )

        table = PrettyTable()
        table.field_names = [
            "Timestamp",
            "Event Type",
            "Source",
            "Destination",
        ]
        table.align = "l"
        table.max_width = 30

        for connection in list(new_connections):
            try:
                parts = connection.split(
                    maxsplit=4,
                )

                timestamp = parts[0]
                event_type = parts[1]
                source = parts[2].split(
                    "=",
                    1,
                )[1]
                destination = parts[3].split(
                    "=",
                    1,
                )[1]

                table.add_row(
                    [
                        timestamp,
                        event_type,
                        source,
                        destination,
                    ]
                )

            except Exception as exc:
                logging.error(
                    f"Error processing event: "
                    f"{connection}. Error: {exc}"
                )

        body = (
            "New NETBIOS events in the last 5 minutes:"
            f"\n\n{table}\n\n"
            f"Total events: {count}"
        )

        if send_email(
            config,
            subject,
            body,
        ):
            new_connections.clear()
        else:
            logging.error(
                "Failed to send NETBIOS email summary."
            )


async def main():
    global running

    try:
        # Fixed: load_config() returns (server_name, workgroup, mac_address,
        # interfaces, email_config), so unpack the tuple in the same order.
        (
            server_name,
            workgroup,
            mac_address,
            interfaces,
            email_config,
        ) = load_config()

    except ConfigError as exc:
        logging.error(str(exc))
        logging.error(
            "The NETBIOS honeypot cannot start due "
            "to configuration errors."
        )
        return

    logging.info(
        f"Starting NETBIOS honeypot "
        f"server_name={server_name} "
        f"workgroup={workgroup}"
    )

    logging.info(
        f"Configured interfaces: "
        f"{', '.join(interfaces)}"
    )

    loop = asyncio.get_running_loop()

    transports = []

    for interface in interfaces:
        ip = get_interface_ip(interface)

        if ip is None:
            logging.error(
                f"Could not get IPv4 address "
                f"for interface {interface}"
            )
            continue

        try:
            # Fixed: pass the configured MAC address into the protocol so the
            # constructed NetBIOSHoneypot matches the config and constructor.
            transport, protocol = (
                await loop.create_datagram_endpoint(
                    lambda ip=ip: NetBIOSHoneypot(
                        ip,
                        NETBIOS_PORT,
                        server_name,
                        workgroup,
                        mac_address,
                    ),
                    local_addr=(
                        ip,
                        NETBIOS_PORT,
                    ),
                )
            )

            transports.append(transport)

            logging.info(
                f"NETBIOS honeypot started "
                f"interface={interface} "
                f"address={ip}:{NETBIOS_PORT}"
            )

        except OSError as exc:
            logging.error(
                f"Could not bind NETBIOS honeypot "
                f"on {ip}:{NETBIOS_PORT}: {exc}"
            )

        except Exception as exc:
            logging.error(
                f"Could not start NETBIOS honeypot "
                f"on {ip}:{NETBIOS_PORT}: {exc}"
            )
            logging.error(
                traceback.format_exc()
            )

    if not transports:
        logging.error(
            "Could not start NETBIOS honeypot "
            "on any configured interface"
        )
        return

    email_task = asyncio.create_task(
        email_summary(email_config)
    )

    try:
        # Run until cancelled/terminated. The original version accidentally
        # mixed the infinite email task with one-hour sleep tasks.
        await asyncio.Event().wait()

    except asyncio.CancelledError:
        pass

    finally:
        running = False
        email_task.cancel()

        try:
            await email_task
        except asyncio.CancelledError:
            pass

        for transport in transports:
            transport.close()

        logging.info(
            "NETBIOS honeypot stopped."
        )


if __name__ == "__main__":
    try:
        asyncio.run(main())

    except KeyboardInterrupt:
        logging.info(
            "Stopping the NETBIOS honeypot..."
        )

    except Exception as exc:
        logging.error(
            f"Unexpected error: {exc}"
        )
        logging.error(
            traceback.format_exc()
        )
