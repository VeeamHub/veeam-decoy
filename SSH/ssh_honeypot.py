#!/usr/bin/env python3

import asyncio
import logging
from logging.handlers import TimedRotatingFileHandler
import configparser
import netifaces
import datetime
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.utils import formataddr
from collections import deque
import os
import psutil
from prettytable import PrettyTable
import traceback
import socket
import gzip
import shutil
from scapy.all import sniff, IP, TCP
import threading
import subprocess
import struct
import hashlib
import paramiko
import base64

logging.getLogger("paramiko").setLevel(logging.CRITICAL)
logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)

SSH_PORT = 22
MAX_CONNECTIONS = 100
RATE_LIMIT = 10
DEFAULT_SSH_BANNER = "SSH-2.0-OpenSSH_9.7"

SSH_DECOY_USERNAME = os.getenv(
    "SSH_DECOY_USERNAME"
)

SSH_DECOY_PASSWORD = os.getenv(
    "SSH_DECOY_PASSWORD"
)


running = True
new_connections = deque(maxlen=1000)
connection_semaphore = asyncio.Semaphore(MAX_CONNECTIONS)
rate_limiter = asyncio.Semaphore(RATE_LIMIT)


log_dir = '/var/log/hnp'
os.makedirs(log_dir, exist_ok=True)

class CompressedTimedRotatingFileHandler(TimedRotatingFileHandler):
    def __init__(self, filename, when='midnight', interval=1, backupCount=30, encoding=None, delay=False, utc=False, atTime=None):
        super().__init__(filename, when, interval, backupCount, encoding, delay, utc, atTime)

    def rotator(self, source, dest):
        with open(source, 'rb') as f_in:
            with gzip.open(f'{dest}.gz', 'wb') as f_out:
                shutil.copyfileobj(f_in, f_out)
        os.remove(source)

    def doRollover(self):
        super().doRollover()
        with open(self.baseFilename, 'w'):
            pass

log_file = os.path.join(log_dir, 'ssh_honeypot.log')
file_handler = CompressedTimedRotatingFileHandler(
    log_file,
    when="midnight",
    interval=1,
    backupCount=30
)

class RFC5424Formatter(logging.Formatter):
    def format(self, record):
        timestamp = self.formatTime(record, datefmt='%Y-%m-%dT%H:%M:%S')
        return f"<{record.levelno}>1 {timestamp} {socket.gethostname()} ssh_honeypot - - - {record.getMessage()}"

file_handler.setFormatter(RFC5424Formatter())
logging.basicConfig(level=logging.DEBUG, handlers=[file_handler])
syslog_handler = logging.StreamHandler()
syslog_handler.setFormatter(RFC5424Formatter())
logging.getLogger().addHandler(syslog_handler)

def log_event(event_type, source_ip, source_port, dest_ip, dest_port, additional_info=None):
    timestamp = datetime.datetime.now().isoformat()
    message = f"{timestamp} {event_type} source={source_ip}:{source_port} destination={dest_ip}:{dest_port}"
    if additional_info:
        message += f" {additional_info}"
    return message

def set_promiscuous_mode(interface):
    try:
        subprocess.run(['ip', 'link', 'set', interface, 'promisc', 'on'], check=True)
        logging.info(f"Set {interface} to promiscuous mode")
    except subprocess.CalledProcessError as e:
        logging.error(f"Failed to set {interface} to promiscuous mode: {e}")

class SYNScanner(threading.Thread):
    def __init__(self, honeypot_ips, interfaces):
        threading.Thread.__init__(self)
        self.honeypot_ips = honeypot_ips
        self.interfaces = interfaces
        self.stop_event = threading.Event()

    def run(self):
        filter_expression = f"tcp[tcpflags] & (tcp-syn) != 0 and dst port {SSH_PORT}"

        for interface in self.interfaces:
            set_promiscuous_mode(interface)

        try:
            sniff(filter=filter_expression, prn=self.detect_syn_scan, store=0, stop_filter=self.should_stop, iface=self.interfaces)
        except Exception as e:
            logging.error(f"Error in SYN scanner: {str(e)}")

    def should_stop(self, packet):
        return self.stop_event.is_set()

    def stop(self):
        self.stop_event.set()

    def detect_syn_scan(self, packet):
        if IP in packet and TCP in packet:
            dst_ip = packet[IP].dst
            dst_port = packet[TCP].dport

            if dst_ip in self.honeypot_ips and dst_port == SSH_PORT:
                src_ip = packet[IP].src
                event = log_event("SYN_SCAN", src_ip, packet[TCP].sport, dst_ip, dst_port)
                logging.warning(event)
                new_connections.append(event)

def generate_ssh_key(random_rsa):
    key_file = '/etc/hnp/ssh_host_key'
    if random_rsa.lower() == 'yes' or not os.path.exists(key_file):
        key = paramiko.RSAKey.generate(2048)
        if random_rsa.lower() == 'no':
            key.write_private_key_file(key_file)
        logging.info("Generated new RSA key")
    else:
        key = paramiko.RSAKey(filename=key_file)
        logging.info("Loaded existing RSA key")
    return key

class SSHHoneypot(paramiko.ServerInterface):
    def __init__(self, host, port, banner, random_rsa):
        self.host = host
        self.port = port
        self.banner = banner
        self.new_connections = new_connections
        self.event = threading.Event()
        self.random_rsa = random_rsa
        self.host_key = generate_ssh_key(self.random_rsa)
        self.authenticated_username = None

    def check_channel_request(self, kind, chanid):
        if kind == 'session':
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    # def check_auth_password(self, username, password):
        # logging.info(f"Auth attempt - Username: {username}, Password: {password}")
        # return paramiko.AUTH_FAILED

    # def check_auth_password(self, username, password):
    #     # Honeypot telemetry: capture the credentials presented to this decoy.
    #     # Protect these logs carefully because they contain plaintext passwords.
    #     logging.info(
    #         f"SSH_LOGIN_ATTEMPT username={username} password={password}"
    #     )

    #     expected_username = SSH_DECOY_USERNAME
    #     expected_password = SSH_DECOY_PASSWORD

    #     # Keep the submitted username for the simulated shell.
    #     self.authenticated_username = username

    #     if (
    #         expected_username is not None
    #         and expected_password is not None
    #         and username == expected_username
    #         and password == expected_password
    #     ):
    #         logging.info(
    #             f"SSH_LOGIN_SUCCESS username={username} password={password}"
    #         )
    #         return paramiko.AUTH_SUCCESSFUL

    #     logging.warning(
    #         f"SSH_LOGIN_FAILED username={username} password={password}"
    #     )
    #     return paramiko.AUTH_FAILED


    def check_auth_password(self, username, password):
        # Change: never write submitted passwords into centralized logs.
        # Reason: retain useful authentication telemetry without storing
        # plaintext credentials collected by the SSH decoy.
        # Change: record the exact credentials submitted to the SSH decoy.
        # Reason: honeypot telemetry requires visibility into attacker credential guesses.
        logging.info(
            f"SSH_LOGIN_ATTEMPT username={username} password={password}"
        )

        expected_username = SSH_DECOY_USERNAME
        expected_password = SSH_DECOY_PASSWORD

        # Keep the submitted username for the simulated shell.
        self.authenticated_username = username

        if (
            expected_username is not None
            and expected_password is not None
            and username == expected_username
            and password == expected_password
        ):
            logging.info(
                f"SSH_LOGIN_SUCCESS username={username} password={password}"
            )
            return paramiko.AUTH_SUCCESSFUL

        logging.warning(
            f"SSH_LOGIN_FAILED username={username} password={password}"
        )
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return 'password'

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    async def start_server(self):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.host, self.port))
            sock.listen(100)
            logging.info(f'SSH honeypot started on {self.host}:{self.port}')

            while True:
                client, addr = await asyncio.to_thread(sock.accept)
                asyncio.create_task(self.handle_client(client, addr))
        except Exception as e:
            logging.error(f"Error starting SSH server: {str(e)}")

    async def handle_client(self, client, addr):
        async with connection_semaphore:
            async with rate_limiter:
                transport = None
                channel = None

                try:
                    event = log_event(
                        "SSH_CONNECTION",
                        addr[0],
                        addr[1],
                        self.host,
                        self.port
                    )
                    logging.info(event)
                    self.new_connections.append(event)

                    transport = paramiko.Transport(client)
                    transport.local_version = self.banner
                    transport.banner_timeout = 5

                    if self.random_rsa.lower() == "yes":
                        self.host_key = generate_ssh_key(self.random_rsa)

                    transport.add_server_key(self.host_key)

                    # A separate ServerInterface instance is used for this connection.
                    client_server = SSHHoneypot(
                        self.host,
                        self.port,
                        self.banner,
                        self.random_rsa
                    )
                    client_server.host_key = self.host_key

                    try:
                        await asyncio.wait_for(
                            asyncio.to_thread(
                                transport.start_server,
                                server=client_server
                            ),
                            timeout=10
                        )
                    except asyncio.TimeoutError:
                        logging.warning(
                            f"SSH_HANDSHAKE_TIMEOUT "
                            f"source={addr[0]}:{addr[1]}"
                        )
                        return
                    except (paramiko.SSHException, EOFError, ConnectionResetError) as e:
                        logging.warning(
                            f"SSH_HANDSHAKE_FAILED "
                            f"source={addr[0]}:{addr[1]} error={e}"
                        )
                        return
                    except Exception as e:
                        logging.error(
                            f"SSH_ERROR source={addr[0]}:{addr[1]} error={e}"
                        )
                        return

                    if transport.remote_version:
                        logging.info(
                            f"SSH_CLIENT_VERSION source={addr[0]}:{addr[1]} "
                            f"version={transport.remote_version}"
                        )
                    else:
                        logging.warning(
                            f"SSH_INVALID_CLIENT source={addr[0]}:{addr[1]} "
                            f"reason=no_valid_ssh_banner"
                        )
                        return

                    try:
                        channel = await asyncio.wait_for(
                            asyncio.to_thread(transport.accept),
                            timeout=120
                        )
                    except asyncio.TimeoutError:
                        logging.warning(
                            f"SSH_CHANNEL_TIMEOUT source={addr[0]}:{addr[1]}"
                        )
                        return

                    if channel is None:
                        logging.warning(
                            f"SSH_NO_CHANNEL source={addr[0]}:{addr[1]}"
                        )
                        return

                    try:
                        shell_requested = await asyncio.wait_for(
                            asyncio.to_thread(client_server.event.wait),
                            timeout=60
                        )
                    except asyncio.TimeoutError:
                        logging.warning(
                            f"SSH_SHELL_TIMEOUT source={addr[0]}:{addr[1]}"
                        )
                        return

                    if not shell_requested:
                        logging.warning(
                            f"SSH_NO_SHELL_REQUEST source={addr[0]}:{addr[1]}"
                        )
                        return

                    username = client_server.authenticated_username or "administrator"
                    prompt_user = username
                    prompt_host = "VEEAM-SERVER"

                    channel.send("\r\nWelcome to the Server\r\n")
                    channel.send("Veeam Recovery Server\r\n\r\n")

                    while True:
                        channel.send(f"{prompt_user}@{prompt_host}:~$ ")

                        command = await self._read_shell_command(channel)

                        if command is None:
                            break

                        # logging.info(
                            # f"SSH_COMMAND source={addr[0]}:{addr[1]} "
                            # f"username={username} command={command}"
                        # )

                        # Change: ignore blank shell input before writing SSH command telemetry.
                        # Reason: pressing Enter with no command should not create noisy log events.
                        if not command.strip():
                            continue

                        logging.info(
                            f"SSH_COMMAND source={addr[0]}:{addr[1]} "
                            f"username={username} command={command}"
                        )

                        # Session controls.
                        if command in ("exit", "logout", "quit"):
                            channel.send("logout\r\n")
                            break

                        if command == "":
                            continue

                        # A few safe, simulated Linux commands.
                        if command == "whoami":
                            channel.send(f"{username}\r\n")

                        elif command == "hostname":
                            channel.send("VEEAM-SERVER\r\n")

                        elif command == "pwd":
                            channel.send(f"/home/{username}\r\n")

                        elif command in ("ls", "ls --color=auto"):
                            channel.send(
                                "backup  logs  repository  scripts\r\n"
                            )

                        elif command in ("ls -l", "ls -la", "ls -al"):
                            channel.send(
                                "total 16\r\n"
                                "drwxr-xr-x 2 administrator administrator 4096 Aug 28 06:10 backup\r\n"
                                "drwxr-xr-x 2 administrator administrator 4096 Aug 28 06:20 logs\r\n"
                                "drwxr-xr-x 2 administrator administrator 4096 Aug 28 06:15 repository\r\n"
                                "drwxr-xr-x 2 administrator administrator 4096 Aug 28 06:25 scripts\r\n"
                            )

                        elif command == "id":
                            channel.send(
                                f"uid=1000({username}) gid=1000({username}) "
                                f"groups=1000({username}),27(sudo)\r\n"
                            )

                        elif command in ("uname", "uname -s"):
                            channel.send("Linux\r\n")

                        elif command == "uname -a":
                            channel.send(
                                "Linux VEEAM-SERVER 5.14.0-427.el9.x86_64 "
                                "#1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux\r\n"
                            )

                        elif command == "cat /etc/os-release":
                            channel.send(
                                'NAME="Rocky Linux"\r\n'
                                'VERSION="9.4 (Blue Onyx)"\r\n'
                                'ID="rocky"\r\n'
                                'VERSION_ID="9.4"\r\n'
                                'PRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"\r\n'
                            )

                        elif command == "clear":
                            channel.send("\033[2J\033[H")

                        elif command == "help":
                            channel.send(
                                "bash: help: no help topics match. "
                                "Try 'help help' or 'man -k help'.\r\n"
                            )

                        # elif command == "sudo -l":

                        # Change: handle any sudo-prefixed command inside the simulated shell.
                        # Reason: sudo attempts should trigger controlled decoy behavior instead
                        # of falling through to the generic "command not found" response.
                        elif command == "sudo" or command.startswith("sudo "):
                            channel.send(
                                f"[sudo] password for {username}: "
                            )
                            # Deliberately do not invoke sudo or the host OS.
                            sudo_password = await self._read_shell_command(
                                channel,
                                show_input=False,
                                send_newline=True
                            )
                            # logging.info(
                            #     f"SSH_SUDO_ATTEMPT source={addr[0]}:{addr[1]} "
                            #     f"username={username} password={sudo_password}"
                            # )
                             # Change: record the sudo attempt without storing
                            # the submitted password in plaintext.
                            # logging.info(
                                # f"SSH_SUDO_ATTEMPT source={addr[0]}:{addr[1]} "
                                # f"username={username} "
                                # f"password_present={bool(sudo_password)}"
                            # )
                            # Change: record the exact password submitted to the simulated sudo prompt.
                            # Reason: honeypot telemetry should retain attacker credential guesses.
                            logging.info(
                                f"SSH_SUDO_ATTEMPT source={addr[0]}:{addr[1]} "
                                f"username={username} password={sudo_password}"
                            )
                            channel.send(
                                f"Sorry, user {username} may not run sudo "
                                "on VEEAM-SERVER.\r\n"
                            )

                        elif command.startswith("cd "):
                            target = command[3:].strip()
                            if target in ("~", f"/home/{username}", "/home/administrator"):
                                # Prompt stays intentionally simple.
                                pass
                            else:
                                channel.send(
                                    f"bash: cd: {target}: "
                                    "No such file or directory\r\n"
                                )

                        elif command.startswith("cat "):
                            target = command[4:].strip()
                            channel.send(
                                f"cat: {target}: "
                                "No such file or directory\r\n"
                            )

                        elif command.startswith("./"):
                            channel.send(
                                f"bash: {command}: "
                                "No such file or directory\r\n"
                            )

                        elif command.startswith("/"):
                            channel.send(
                                f"bash: {command}: "
                                "No such file or directory\r\n"
                            )

                        else:
                            # Genuine-looking bash error while remaining fully simulated.
                            program = command.split()[0]
                            channel.send(
                                f"bash: {program}: command not found\r\n"
                            )

                except (EOFError, ConnectionResetError, BrokenPipeError):
                    logging.info(
                        f"SSH_CLIENT_DISCONNECTED source={addr[0]}:{addr[1]}"
                    )
                except Exception as e:
                    logging.error(
                        f"Error handling SSH client "
                        f"{addr[0]}:{addr[1]}: {e}"
                    )
                    logging.error(traceback.format_exc())
                finally:
                    try:
                        if channel is not None:
                            channel.close()
                    except Exception:
                        pass

                    try:
                        if transport is not None:
                            transport.close()
                    except Exception:
                        pass

                    try:
                        client.close()
                    except Exception:
                        pass

                    logging.info(
                        f"Connection closed for {addr[0]}:{addr[1]}"
                    )

    async def _read_shell_command(
        self,
        channel,
        show_input=True,
        send_newline=True
    ):
        """
        Read one terminal command safely.

        SSH PTYs commonly deliver keystrokes in separate packets.  This method
        buffers characters until Enter, supports Backspace and Ctrl-C, and
        ignores common ANSI escape sequences instead of treating each byte as
        a command.
        """
        buffer = ""
        escape_sequence = False

        while True:
            data = await asyncio.to_thread(channel.recv, 1024)

            if not data:
                return None

            text = data.decode("utf-8", errors="ignore")
            index = 0

            while index < len(text):
                char = text[index]

                # Ignore ANSI escape sequences such as arrow keys.
                if char == "\x1b":
                    escape_sequence = True
                    index += 1
                    continue

                if escape_sequence:
                    # ANSI sequences generally terminate with an alphabetic
                    # character or '~'.
                    if char.isalpha() or char == "~":
                        escape_sequence = False
                    index += 1
                    continue

                # Ctrl-C: cancel the current command and return an empty line.
                if char == "\x03":
                    if show_input:
                        channel.send("^C")
                    if send_newline:
                        channel.send("\r\n")
                    return ""

                # Ctrl-D: close an empty shell, like a normal interactive shell.
                if char == "\x04":
                    if not buffer:
                        channel.send("logout\r\n")
                        return None
                    index += 1
                    continue

                # Backspace/Delete.
                if char in ("\x7f", "\b"):
                    if buffer:
                        buffer = buffer[:-1]
                        if show_input:
                            channel.send("\b \b")
                    index += 1
                    continue

                # Enter. Treat CRLF as one Enter.
                if char in ("\r", "\n"):
                    if char == "\r" and index + 1 < len(text) and text[index + 1] == "\n":
                        index += 1
                    if send_newline:
                        channel.send("\r\n")
                    return buffer.strip()

                # Ignore other control characters.
                if ord(char) < 32:
                    index += 1
                    continue

                buffer += char
                if show_input:
                    channel.send(char)

                index += 1


def get_interface_ip(interface):
    try:
        return netifaces.ifaddresses(interface)[netifaces.AF_INET][0]['addr']
    except (ValueError, KeyError, IndexError):
        return None

async def start_honeypot(interfaces, banner, random_rsa):
    tasks = []
    honeypot_ips = set()
    for interface in interfaces:
        ip = get_interface_ip(interface)
        if ip is None:
            logging.error(f"Could not get IP address for interface {interface}")
            continue
        honeypot_ips.add(ip)
        honeypot = SSHHoneypot(ip, SSH_PORT, banner, random_rsa)
        task = asyncio.create_task(honeypot.start_server())
        tasks.append(task)

    syn_scanner = SYNScanner(honeypot_ips, interfaces)
    syn_scanner.start()

    return tasks, syn_scanner

def send_email(config):
    if not config.get('Enabled', 'No').lower() == 'yes':
        logging.info("Email sending is disabled in the configuration.")
        return False

    msg = MIMEMultipart()
    from_name = config.get('from_name', 'SSH Honeypot')
    msg['From'] = formataddr((from_name, config['from_email']))
    msg['To'] = config['to_email']
    msg['Subject'] = f"SSH Honeypot Connection Summary - {socket.gethostname()}"

    table = PrettyTable()
    table.field_names = ["Timestamp", "Event Type", "Source", "Destination", "Additional Info"]
    table.align = "l"
    table.max_width = 30

    for connection in new_connections:
        try:
            parts = connection.split(maxsplit=4)
            timestamp = parts[0]
            event_type = parts[1]
            source = parts[2].split('=')[1]
            destination = parts[3].split('=')[1]
            additional_info = parts[4] if len(parts) > 4 else ""

            table.add_row([timestamp, event_type, source, destination, additional_info])
        except Exception as e:
            logging.error(f"Error processing connection: {str(e)}. Connection data: {connection[:50]}")
            table.add_row(["Error", "Processing Error", str(e), "", connection[:50]])

    body = f"New connections and events in the last 5 minutes:\n\n{table}\n\nTotal events: {len(new_connections)}"
    msg.attach(MIMEText(body, 'plain', 'utf-8'))

    try:
        server = smtplib.SMTP(config['smtp_server'], int(config['smtp_port']))
        server.starttls()
        server.login(config['smtp_username'], config['smtp_password'])
        server.send_message(msg)
        server.quit()
        logging.info("Email sent successfully")
        return True
    except Exception as e:
        logging.error(f"An error occurred while sending the email: {str(e)}. Please check your email configuration.")
        return False

async def email_summary(config):
    global new_connections
    while running:
        await asyncio.sleep(300)
        if new_connections:
            logging.info(f"Events received in the last 5 minutes: {len(new_connections)}")
            if config.get('Enabled', 'No').lower() == 'yes':
                if send_email(config):
                    new_connections.clear()
                else:
                    logging.error("Failed to send email summary. Please check your SMTP configuration in /etc/hnp/config.")
            else:
                logging.info("Email sending is disabled. Skipping email summary.")
                new_connections.clear()
        else:
            logging.info("No new events to report")

async def monitor_resources():
    while running:
        cpu_percent = psutil.cpu_percent(interval=1)
        mem_percent = psutil.virtual_memory().percent
        if cpu_percent > 80 or mem_percent > 80:
            logging.warning(f"High resource usage: CPU {cpu_percent}%, RAM {mem_percent}%")
        await asyncio.sleep(60)

def verify_config(config):
    required_sections = ['Email', 'SSH']
    required_email_keys = ['smtp_server', 'smtp_port', 'smtp_username', 'smtp_password', 'from_email', 'to_email', 'Enabled']
    required_ssh_keys = ['interfaces', 'banner', 'random_rsa']

    missing = []

    for section in required_sections:
        if section not in config:
            missing.append(f"Section [{section}]")
        elif section == 'Email':
            for key in required_email_keys:
                if key not in config[section]:
                    missing.append(f"Key '{key}' in section [Email]")
        elif section == 'SSH':
            for key in required_ssh_keys:
                if key not in config[section]:
                    missing.append(f"Key '{key}' in section [SSH]")

    return missing

def load_config():
    config = configparser.ConfigParser()
    config.read('/etc/hnp/config')

    missing = verify_config(config)
    if missing:
        error_msg = "The configuration file /etc/hnp/config is not properly configured. The following elements are missing:\n"
        error_msg += "\n".join(missing)
        raise ConfigError(error_msg)

    return config

class ConfigError(Exception):
    pass

async def main():
    global running
    try:
        config = load_config()
    except ConfigError as e:
        logging.error(str(e))
        logging.error("The SSH honeypot cannot start due to configuration errors.")
        return

    ssh_config = config['SSH']
    interfaces = ssh_config.get('interfaces').split(',')
    banner = ssh_config.get('banner', DEFAULT_SSH_BANNER)
    random_rsa = ssh_config.get('random_rsa', 'No')

    logging.info(f"Starting SSH honeypot on interfaces: {', '.join(interfaces)}")
    logging.info(f"Using SSH banner: {banner}")
    logging.info(f"Random RSA key generation: {random_rsa}")

    tasks, syn_scanner = await start_honeypot(interfaces, banner, random_rsa)

    email_task = asyncio.create_task(email_summary(config['Email']))
    monitor_task = asyncio.create_task(monitor_resources())

    try:
        await asyncio.gather(*tasks, email_task, monitor_task)
    except asyncio.CancelledError:
        pass
    except Exception as e:
        logging.error(f"Unexpected error in main task: {str(e)}")
        logging.error(traceback.format_exc())
    finally:
        running = False
        for task in tasks:
            task.cancel()
        email_task.cancel()
        monitor_task.cancel()
        syn_scanner.stop()
        syn_scanner.join()

    logging.info("SSH honeypot stopped.")

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logging.info("Stopping the SSH honeypot due to keyboard interrupt...")
    except Exception as e:
        logging.error(f"Unexpected error: {str(e)}")
        logging.error(traceback.format_exc())
