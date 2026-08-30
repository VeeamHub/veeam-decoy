#!/usr/bin/env python3

import asyncio
import logging
import signal
import time

# SMB_PORT = 445
# Listen on both direct-hosted SMB (445) and NetBIOS Session Service (139).
# Keeping both ports active makes the SMB/NetBIOS fingerprint consistent
# with a Windows-style host that already advertises NetBIOS name service.
SMB_PORTS = (139,445)

# Record the SMB service start time once when the process starts.
# Reusing this value makes the advertised SMB uptime increase naturally
# instead of appearing to restart exactly one hour before every connection.


# Keep SMB authentication identity aligned with the NetBIOS decoy identity.
# These values will be embedded in the NTLM challenge during SESSION_SETUP.
SMB_SERVER_NAME = "VEEAM-SERVER"
SMB_WORKGROUP = "24XSIEMPRE"

WINDOWS_EPOCH_OFFSET = 11644473600

SMB_SERVER_START_FILETIME = int(
    (time.time() + WINDOWS_EPOCH_OFFSET) * 10_000_000
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s SMB %(levelname)s %(message)s",
)


async def handle_client(reader, writer):
    peer = writer.get_extra_info("peername")
    local = writer.get_extra_info("sockname")

    client_ip, client_port = peer[:2]

    logging.info(
        "SMB_CONNECTION "
        f"source={client_ip}:{client_port} "
        f"destination={local[0]}:{local[1]}"
    )

    try:
        data = await asyncio.wait_for(
            reader.read(4096),
            timeout=5,
        )

        if data:
            # TCP/139 uses NetBIOS Session Service before SMB begins.
            # A valid Session Request starts with message type 0x81. Reply with
            # 0x82 (Positive Session Response), then read the SMB negotiate packet
            # from the same connection. Without this handshake, clients receive EOF
            # and identify port 139 as an incomplete or synthetic NetBIOS service.
            if local[1] == 139:
                if len(data) >= 4 and data[0] == 0x81:
                    writer.write(b"\x82\x00\x00\x00")
                    await writer.drain()

                    logging.info(
                        "NBSS_SESSION_ACCEPTED "
                        f"source={client_ip}:{client_port}"
                    )

                    try:
                        data = await asyncio.wait_for(
                            reader.read(4096),
                            timeout=5,
                        )

                    except asyncio.TimeoutError:
                        logging.info(
                            "NBSS_SESSION_TIMEOUT "
                            f"source={client_ip}:{client_port}"
                        )
                        return

                    if not data:
                        return

                else:
                    # Ignore unrelated service-detection probes on TCP/139 instead
                    # of responding to arbitrary data as though it were NetBIOS.
                    logging.info(
                        "NBSS_NON_SESSION_TRAFFIC "
                        f"source={client_ip}:{client_port}"
                    )
                    return
            # Identify genuine SMB traffic before attempting protocol handling.
            # Direct-hosted SMB uses a 4-byte NetBIOS framing header followed by
            # FF 53 4D 42 for SMB1 or FE 53 4D 42 for SMB2/SMB3. Ignoring unrelated
            # service probes prevents the decoy from responding like SMB to arbitrary data.
            smb_signature = data[4:8] if len(data) >= 8 else b""

            if smb_signature == b"\xffSMB":
                logging.info(
                    "SMB1_REQUEST "
                    f"source={client_ip}:{client_port} "
                    f"bytes={len(data)}"
                )

            elif smb_signature == b"\xfeSMB":
                logging.info(
                    "SMB2_REQUEST "
                    f"source={client_ip}:{client_port} "
                    f"bytes={len(data)}"
                )
                # Parse the SMB2 command field from the 64-byte SMB2 header.
                # Command 0x0000 is NEGOTIATE, which is the first request we need
                # to handle before supporting sessions, authentication, or shares.
                if len(data) >= 20:
                    smb2_command = int.from_bytes(
                        data[16:18],
                        "little",
                    )

                    logging.info(
                        "SMB2_COMMAND "
                        f"source={client_ip}:{client_port} "
                        f"command=0x{smb2_command:04x}"
                    )

                    # Respond only to SMB2 NEGOTIATE requests.
                    # This gives scanners and legitimate SMB clients a protocol-correct
                    # first-stage response instead of closing the connection as tcpwrapped.
                    if smb2_command == 0x0000:
                        message_id = data[28:36]

                        smb2_header = (
                            b"\xfeSMB"                  # Protocol ID
                            + b"\x40\x00"               # StructureSize = 64
                            + b"\x00\x00"               # CreditCharge
                            + b"\x00\x00\x00\x00"       # Status = STATUS_SUCCESS
                            + b"\x00\x00"               # Command = NEGOTIATE
                            + b"\x01\x00"               # CreditResponse
                            + b"\x01\x00\x00\x00"       # Flags = SERVER_TO_REDIR
                            + b"\x00\x00\x00\x00"       # NextCommand
                            + message_id                 # Echo request MessageId
                            + b"\x00\x00\x00\x00"       # Reserved
                            + b"\x00\x00\x00\x00"       # TreeId
                            + b"\x00" * 8                # SessionId
                            + b"\x00" * 16               # Signature
                        )

                        # SMB timestamps use Windows FILETIME: the number of 100-nanosecond
                        # intervals since 1601-01-01 UTC. This avoids advertising a zero timestamp.
                        # WINDOWS_EPOCH_OFFSET = 11644473600

                        # Calculate the current FILETIME for each response, but keep the service
                        # start time fixed from process startup so SMB uptime behaves consistently.
                        current_filetime = int(
                            (time.time() + WINDOWS_EPOCH_OFFSET) * 10_000_000
                        )

                        server_start_filetime = SMB_SERVER_START_FILETIME

                        negotiate_body = (
                            b"\x41\x00"                  # StructureSize = 65
                            + b"\x01\x00"                # SecurityMode: signing enabled
                            + b"\x02\x02"                # DialectRevision = SMB 2.0.2
                            + b"\x00\x00"                # NegotiateContextCount / Reserved
                            + b"\x00" * 16               # Server GUID
                            + b"\x00\x00\x00\x00"       # Capabilities
                            + (65536).to_bytes(4, "little")  # MaxTransactSize
                            + (65536).to_bytes(4, "little")  # MaxReadSize
                            + (65536).to_bytes(4, "little")  # MaxWriteSize
                            # + b"\x00" * 8                # SystemTime
                            # + b"\x00" * 8                # ServerStartTime
                            + current_filetime.to_bytes(8, "little")     # SystemTime
                            + server_start_filetime.to_bytes(8, "little")   # ServerStartTime
                            + b"\x00\x00"                # SecurityBufferOffset
                            + b"\x00\x00"                # SecurityBufferLength
                            + b"\x00\x00\x00\x00"       # NegotiateContextOffset / Reserved2
                        )

                        smb_payload = smb2_header + negotiate_body

                        # Direct-hosted SMB uses a 4-byte big-endian framing length.
                        response = len(smb_payload).to_bytes(4, "big") + smb_payload

                        writer.write(response)
                        await writer.drain()

                        logging.info(
                            "SMB2_NEGOTIATE_RESPONSE "
                            f"source={client_ip}:{client_port} "
                            "dialect=0x0202"
                        )

                        # Keep the SMB connection open after NEGOTIATE so scanners and SMB
                        # clients can proceed to the next protocol stage instead of seeing an
                        # immediate connection close, which can appear as "tcpwrapped".
                        try:
                            next_data = await asyncio.wait_for(
                                reader.read(4096),
                                timeout=5,
                            )

                            # if next_data:
                                # logging.info(
                                    # "SMB_NEXT_REQUEST "
                                    # f"source={client_ip}:{client_port} "
                                    # f"bytes={len(next_data)} "
                                    # f"hex={next_data.hex()}"
                                # )
                            if next_data:
                                # Parse the command of the SMB2 request that follows NEGOTIATE.
                                # SMB2 SESSION_SETUP uses command 0x0001 and normally carries
                                # SPNEGO/NTLM authentication data. Logging it separately makes
                                # the authentication stage easy to identify during decoy testing.
                                next_signature = (
                                    next_data[4:8]
                                    if len(next_data) >= 8
                                    else b""
                                )

                                if next_signature == b"\xfeSMB" and len(next_data) >= 20:
                                    next_command = int.from_bytes(
                                        next_data[16:18],
                                        "little",
                                    )

                                    logging.info(
                                        "SMB_NEXT_COMMAND "
                                        f"source={client_ip}:{client_port} "
                                        f"command=0x{next_command:04x}"
                                    )

                                logging.info(
                                    "SMB_NEXT_REQUEST "
                                    f"source={client_ip}:{client_port} "
                                    f"bytes={len(next_data)} "
                                    f"hex={next_data.hex()}"
                                )

                                if next_command == 0x0001:
                                    # Answer the first SMB2 SESSION_SETUP with
                                    # STATUS_MORE_PROCESSING_REQUIRED and an NTLM Type 2 challenge.
                                    # This allows the client to continue authentication instead of
                                    # receiving an immediate connection disconnect.
                                    message_id = next_data[28:36]

                                    session_id = b"\x01\x00\x00\x00\x00\x00\x00\x00"

                                    security_blob = build_spnego_challenge()

                                    smb2_session_header = (
                                        b"\xfeSMB"
                                        + b"\x40\x00"               # StructureSize = 64
                                        + b"\x00\x00"               # CreditCharge
                                        + b"\x16\x00\x00\xc0"       # STATUS_MORE_PROCESSING_REQUIRED
                                        + b"\x01\x00"               # Command = SESSION_SETUP
                                        + b"\x01\x00"               # CreditResponse
                                        + b"\x01\x00\x00\x00"       # SERVER_TO_REDIR
                                        + b"\x00\x00\x00\x00"       # NextCommand
                                        + message_id
                                        + b"\x00\x00\x00\x00"       # Reserved
                                        + b"\x00\x00\x00\x00"       # TreeId
                                        + session_id
                                        + b"\x00" * 16              # Signature
                                    )

                                    session_body = (
                                        b"\x09\x00"                 # StructureSize = 9
                                        + b"\x00\x00"               # SessionFlags
                                        + b"\x48\x00"               # SecurityBufferOffset = 72
                                        + len(security_blob).to_bytes(2, "little")
                                    )

                                    smb_payload = (
                                        smb2_session_header
                                        + session_body
                                        + security_blob
                                    )

                                    response = (
                                        len(smb_payload).to_bytes(4, "big")
                                        + smb_payload
                                    )

                                    writer.write(response)
                                    await writer.drain()

                                    logging.info(
                                        "SMB2_SESSION_SETUP_CHALLENGE "
                                        f"source={client_ip}:{client_port} "
                                        f"server={SMB_SERVER_NAME} "
                                        f"workgroup={SMB_WORKGROUP}"
                                    )

                                    # Keep the SMB session alive after the NTLM Type 2 challenge.
                                    # A normal client follows with another SESSION_SETUP containing
                                    # the NTLM Type 3 authentication message. Read and record that
                                    # packet instead of closing the connection immediately.
                                    try:
                                        auth_data = await asyncio.wait_for(
                                            reader.read(4096),
                                            timeout=5,
                                        )

                                        if auth_data:
                                            auth_signature = (
                                                auth_data[4:8]
                                                if len(auth_data) >= 8
                                                else b""
                                            )

                                            if auth_signature == b"\xfeSMB" and len(auth_data) >= 20:
                                                auth_command = int.from_bytes(
                                                    auth_data[16:18],
                                                    "little",
                                                )

                                                logging.info(
                                                    "SMB_AUTH_COMMAND "
                                                    f"source={client_ip}:{client_port} "
                                                    f"command=0x{auth_command:04x} "
                                                    f"bytes={len(auth_data)}"
                                                )

                                                # NTLMSSP message type 3 represents the client's
                                                # authentication response following our Type 2 challenge.
                                                ntlm_offset = auth_data.find(b"NTLMSSP\x00")

                                                if (
                                                    ntlm_offset != -1
                                                    and len(auth_data) >= ntlm_offset + 12
                                                ):
                                                    ntlm_type = int.from_bytes(
                                                        auth_data[
                                                            ntlm_offset + 8:
                                                            ntlm_offset + 12
                                                        ],
                                                        "little",
                                                    )

                                                    logging.info(
                                                        "SMB_NTLM_MESSAGE "
                                                        f"source={client_ip}:{client_port} "
                                                        f"type={ntlm_type}"
                                                    )

                                    except asyncio.TimeoutError:
                                        logging.info(
                                            "SMB_AUTH_TIMEOUT "
                                            f"source={client_ip}:{client_port}"
                                        )

                        except asyncio.TimeoutError:
                            logging.info(
                                "SMB_IDLE_AFTER_NEGOTIATE "
                                f"source={client_ip}:{client_port}"
                            )

            # logging.info(
                # "SMB_DATA "
                # f"source={client_ip}:{client_port} "
                # f"bytes={len(data)} "
                # f"hex={data[:64].hex()}"
                # Log the complete SMB request payload instead of only the first 64 bytes.
                # This is required while developing SMB negotiation handling so the full
                # SMB1/SMB2 dialect and negotiate fields can be inspected accurately.
                # f"hex={data.hex()}"
            # )

            # Include the local destination port in SMB telemetry so traffic for
            # NetBIOS Session Service (139) can be distinguished from direct SMB (445).
            logging.info(
                "SMB_DATA "
                f"source={client_ip}:{client_port} "
                f"destination={local[0]}:{local[1]} "
                f"bytes={len(data)} "
                f"hex={data.hex()}"
            )

    except asyncio.TimeoutError:
        logging.info(
            "SMB_TIMEOUT "
            f"source={client_ip}:{client_port}"
        )

    except Exception as exc:
        logging.warning(
            "SMB_ERROR "
            f"source={client_ip}:{client_port} "
            f"error={exc}"
        )

    finally:
        writer.close()

        try:
            await writer.wait_closed()
        except Exception:
            pass

def build_ntlm_challenge():
    # Build a minimal NTLM Type 2 challenge for SMB SESSION_SETUP.
    # The target name and AV pairs use the same hostname/workgroup as
    # the NetBIOS decoy so SMB identity stays internally consistent.
    target_name = SMB_WORKGROUP.encode("utf-16le")
    computer_name = SMB_SERVER_NAME.encode("utf-16le")
    domain_name = SMB_WORKGROUP.encode("utf-16le")

    # NTLM target-info AV pairs:
    #   0x0001 = NetBIOS computer name
    #   0x0002 = NetBIOS domain/workgroup name
    #   0x0000 = end of list
    target_info = (
        b"\x01\x00"
        + len(computer_name).to_bytes(2, "little")
        + computer_name
        + b"\x02\x00"
        + len(domain_name).to_bytes(2, "little")
        + domain_name
        + b"\x00\x00\x00\x00"
    )

    target_name_offset = 48
    target_info_offset = target_name_offset + len(target_name)

    # Fixed challenge is acceptable for protocol development only.
    # We can randomize it later once the SESSION_SETUP exchange is verified.
    server_challenge = b"\x11\x22\x33\x44\x55\x66\x77\x88"

    flags = 0x00828215

    ntlm = (
        b"NTLMSSP\x00"
        + b"\x02\x00\x00\x00"
        + len(target_name).to_bytes(2, "little")
        + len(target_name).to_bytes(2, "little")
        + target_name_offset.to_bytes(4, "little")
        + flags.to_bytes(4, "little")
        + server_challenge
        + b"\x00" * 8
        + len(target_info).to_bytes(2, "little")
        + len(target_info).to_bytes(2, "little")
        + target_info_offset.to_bytes(4, "little")
        + target_name
        + target_info
    )

    return ntlm

def der_length(length):
    # Encode ASN.1 DER lengths correctly for the SPNEGO security token.
    # NTLM target information can exceed 127 bytes, so one-byte DER
    # lengths are not sufficient for every SESSION_SETUP response.
    if length < 0x80:
        return bytes([length])

    encoded = length.to_bytes(
        (length.bit_length() + 7) // 8,
        "big",
    )

    return bytes([0x80 | len(encoded)]) + encoded


def build_spnego_challenge():
    # Wrap the NTLM Type 2 challenge in a SPNEGO NegTokenResp because
    # SMB2 SESSION_SETUP carries authentication tokens through GSS/SPNEGO.
    ntlm = build_ntlm_challenge()

    neg_state = b"\xa0\x03\x0a\x01\x01"

    ntlm_mechanism = (
        b"\xa1\x0c"
        b"\x06\x0a"
        b"\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"
    )

    response_token_inner = (
        b"\x04"
        + der_length(len(ntlm))
        + ntlm
    )

    response_token = (
        b"\xa2"
        + der_length(len(response_token_inner))
        + response_token_inner
    )

    sequence_body = (
        neg_state
        + ntlm_mechanism
        + response_token
    )

    sequence = (
        b"\x30"
        + der_length(len(sequence_body))
        + sequence_body
    )

    return (
        b"\xa1"
        + der_length(len(sequence))
        + sequence
    )

# async def main():
#     server = await asyncio.start_server(
#         handle_client,
#         host="0.0.0.0",
#         port=SMB_PORT,
#     )

#     addresses = ", ".join(
#         str(sock.getsockname())
#         for sock in server.sockets
#     )

#     logging.info(
#         f"SMB_LISTENER_READY address={addresses}"
#     )

#     async with server:
#         await server.serve_forever()

# Start one listener per SMB-related TCP port.
# Port 139 provides NetBIOS Session Service while port 445 provides
# direct-hosted SMB. Running both keeps the Windows network fingerprint
# consistent with the NetBIOS service already exposed on UDP/137.

async def main():
    servers = []

    for port in SMB_PORTS:
        server = await asyncio.start_server(
            handle_client,
            host="0.0.0.0",
            port=port,
        )

        servers.append(server)

        addresses = ", ".join(
            str(sock.getsockname())
            for sock in server.sockets
        )

        logging.info(
            f"SMB_LISTENER_READY port={port} address={addresses}"
        )

    await asyncio.gather(
        *(server.serve_forever() for server in servers)
    )


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass