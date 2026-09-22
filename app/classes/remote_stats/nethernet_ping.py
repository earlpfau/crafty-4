import binascii
from contextlib import redirect_stderr
import hashlib
import hmac
import io
import logging
import os
from pathlib import Path
import random
import socket
import struct
import sys
from typing import Any, Dict, Optional, Tuple

_project_root = str(Path(__file__).resolve().parents[3])
if _project_root not in sys.path:
    sys.path.insert(0, _project_root)

from app.classes.shared.null_writer import NullWriter

with redirect_stderr(NullWriter()):
    import psutil

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

logger = logging.getLogger(__name__)


class NethernetPing:
    """NetherNet Protocol Ping Client for Minecraft Bedrock Edition servers."""

    default_port: int = 7551
    app_id: int = 0xDEADBEEF
    # Key is the SHA-256 hash of the 64-bit little-endian application ID 0xdeadbeef
    key: bytes = hashlib.sha256(struct.pack("<Q", app_id)).digest()

    id_request_packet: int = 0x00
    id_response_packet: int = 0x01
    id_message_packet: int = 0x02

    game_types: Dict[int, str] = {
        0: "Survival",
        1: "Creative",
        2: "Adventure",
    }

    server_data_version: int = 7

    def __init__(
        self,
        server_addr: str,
        server_port: int = default_port,
        client_guid: int = 0,
        timeout: int = 5,
    ):
        self.addr = server_addr
        self.port = server_port
        self.timeout = timeout
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(timeout)
        try:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        except OSError:
            pass

        self.proc = psutil.Process(os.getpid())

        # NetherNet uses a 64-bit unsigned integer for the sender/client ID
        if client_guid == 0:
            self.guid = random.getrandbits(64)
        else:
            self.guid = client_guid & 0xFFFFFFFFFFFFFFFF

    @staticmethod
    def write_varuint32(buf: io.BytesIO, value: int) -> None:
        """Writes a 32-bit unsigned integer as a variable-length integer (LEB128)."""
        value &= 0xFFFFFFFF
        while value >= 0x80:
            buf.write(bytes([(value & 0x7F) | 0x80]))
            value >>= 7
        buf.write(bytes([value & 0x7F]))

    @staticmethod
    def read_varuint32(r: io.BytesIO) -> int:
        """Reads a variable-length unsigned 32-bit integer (LEB128)."""
        result = 0
        for shift in range(0, 35, 7):
            b = r.read(1)
            if not b:
                raise EOFError("Unexpected EOF while reading varuint32")
            byte_val = b[0]
            result |= (byte_val & 0x7F) << shift
            if (byte_val & 0x80) == 0:
                return result
        raise ValueError("varuint32 did not terminate after 5 bytes")

    @staticmethod
    def write_varint32(buf: io.BytesIO, value: int) -> None:
        """Writes a signed 32-bit integer with ZigZag encoding."""
        u = (value << 1) if value >= 0 else (~value << 1) | 1
        NethernetPing.write_varuint32(buf, u & 0xFFFFFFFF)

    @staticmethod
    def read_varint32(r: io.BytesIO) -> int:
        """Reads a signed 32-bit integer with ZigZag decoding."""
        u = NethernetPing.read_varuint32(r)
        return -((u >> 1) + 1) if (u & 1) else (u >> 1)

    @staticmethod
    def write_string(buf: io.BytesIO, s: str) -> None:
        """Writes a UTF-8 string prefixed by its varuint32 byte length."""
        data = s.encode("utf-8")
        NethernetPing.write_varuint32(buf, len(data))
        buf.write(data)

    @staticmethod
    def read_string(r: io.BytesIO) -> str:
        """Reads a UTF-8 string prefixed by its varuint32 byte length."""
        length = NethernetPing.read_varuint32(r)
        data = r.read(length)
        if len(data) < length:
            raise EOFError(f"Expected {length} string bytes, got {len(data)}")
        return data.decode("utf-8", errors="replace")

    @staticmethod
    def write_bool(buf: io.BytesIO, b: bool) -> None:
        """Writes a single boolean byte (1 or 0)."""
        buf.write(b"\x01" if b else b"\x00")

    @staticmethod
    def read_bool(r: io.BytesIO) -> bool:
        """Reads a single boolean byte."""
        b = r.read(1)
        if not b:
            raise EOFError("Unexpected EOF while reading bool")
        return b[0] != 0

    @classmethod
    def encrypt_discovery(cls, payload: bytes) -> bytes:
        """Encrypts plaintext bytes using AES-128/256-ECB with PKCS7 padding."""
        padder = padding.PKCS7(128).padder()
        padded_data = padder.update(payload) + padder.finalize()
        cipher = Cipher(algorithms.AES(cls.key), modes.ECB())
        encryptor = cipher.encryptor()
        return encryptor.update(padded_data) + encryptor.finalize()

    @classmethod
    def decrypt_discovery(cls, ciphertext: bytes) -> bytes:
        """Decrypts ciphertext bytes using AES-ECB and removes PKCS7 padding."""
        if not ciphertext or len(ciphertext) % 16 != 0:
            raise ValueError(f"Invalid ciphertext length: {len(ciphertext)}")
        cipher = Cipher(algorithms.AES(cls.key), modes.ECB())
        decryptor = cipher.decryptor()
        padded_data = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(padded_data) + unpadder.finalize()

    @classmethod
    def encode_discovery_packet(
        cls, packet_id: int, sender_id: int, body: bytes = b""
    ) -> bytes:
        """Encodes a NetherNet LAN discovery packet into wire format:
        Wire = HMAC-SHA256(unencrypted payload) [32 bytes] + AES-ECB(payload)
        where payload = uint16_le(total_payload_len) + Header(packet_id, sender_id, 8 zero bytes) + body.
        """
        buf = io.BytesIO()
        # Header: packet_id (uint16 LE), sender_id (uint64 LE), 8-byte padding
        buf.write(struct.pack("<HQ8s", packet_id, sender_id, b"\x00" * 8))
        buf.write(body)

        header_and_body = buf.getvalue()
        # Length prefix counts the total decrypted payload, including the 2-byte prefix itself
        payload = struct.pack("<H", len(header_and_body) + 2) + header_and_body

        ciphertext = cls.encrypt_discovery(payload)
        checksum = hmac.new(cls.key, payload, hashlib.sha256).digest()
        return checksum + ciphertext

    @classmethod
    def decode_discovery_packet(cls, wire_data: bytes) -> Tuple[int, int, bytes]:
        """Decodes a NetherNet LAN discovery packet from wire format.
        Returns (packet_id, sender_id, body_bytes).
        """
        if len(wire_data) < 32:
            raise ValueError(f"Packet too short: {len(wire_data)} bytes (minimum 32)")

        received_checksum = wire_data[:32]
        ciphertext = wire_data[32:]

        payload = cls.decrypt_discovery(ciphertext)
        calculated_checksum = hmac.new(cls.key, payload, hashlib.sha256).digest()
        if not hmac.compare_digest(received_checksum, calculated_checksum):
            raise ValueError("HMAC checksum mismatch on discovery packet")

        if len(payload) < 20:
            raise ValueError(f"Decrypted payload too short: {len(payload)} bytes")

        # Header: packet_id (uint16 LE), sender_id (uint64 LE), 8 bytes padding
        packet_id, sender_id = struct.unpack("<HQ", payload[2:12])
        # 12 to 20 is the 8-byte padding
        body = payload[20:]
        return packet_id, sender_id, body

    @classmethod
    def unpack_server_data(cls, app_data: bytes) -> Dict[str, Any]:
        """Decodes binary ServerData (version 7) into a dictionary."""
        r = io.BytesIO(app_data)
        v = r.read(1)
        if not v:
            raise EOFError("Empty ServerData buffer")
        version = v[0]

        server_name = cls.read_string(r)
        protocol = cls.read_varint32(r)
        version_name = cls.read_string(r)
        level_name = cls.read_string(r)
        player_count = cls.read_varint32(r)
        max_player_count = cls.read_varint32(r)
        game_type = cls.read_varint32(r)
        editor_world = cls.read_bool(r)
        hardcore = cls.read_bool(r)
        accepts_online_auth = cls.read_bool(r)
        accepts_self_signed_auth = cls.read_bool(r)
        nonce = cls.read_string(r)
        connection_type = cls.read_varint32(r)

        game_mode_str = cls.game_types.get(game_type, "Unknown")

        return {
            "version": version,
            "server_name": server_name,
            "server_motd": server_name,
            "protocol": protocol,
            "server_protocol_version": protocol,
            "version_name": version_name,
            "server_version_name": version_name,
            "level_name": level_name,
            "player_count": player_count,
            "server_player_count": player_count,
            "max_player_count": max_player_count,
            "server_player_max": max_player_count,
            "game_type": game_type,
            "server_game_mode_num": game_type,
            "server_game_mode": game_mode_str,
            "editor_world": editor_world,
            "hardcore": hardcore,
            "accepts_online_auth": accepts_online_auth,
            "accepts_self_signed_auth": accepts_self_signed_auth,
            "nonce": nonce,
            "connection_type": connection_type,
        }

    @classmethod
    def pack_server_data(cls, d: Dict[str, Any]) -> bytes:
        """Encodes a dictionary of ServerData into binary format."""
        buf = io.BytesIO()
        buf.write(bytes([d.get("version", cls.server_data_version)]))
        cls.write_string(buf, str(d.get("server_name") or d.get("server_motd") or ""))
        cls.write_varint32(
            buf, int(d.get("protocol") or d.get("server_protocol_version") or 0)
        )
        cls.write_string(
            buf, str(d.get("version_name") or d.get("server_version_name") or "")
        )
        cls.write_string(buf, str(d.get("level_name") or ""))
        cls.write_varint32(
            buf, int(d.get("player_count") or d.get("server_player_count") or 0)
        )
        cls.write_varint32(
            buf, int(d.get("max_player_count") or d.get("server_player_max") or 0)
        )
        cls.write_varint32(
            buf, int(d.get("game_type") or d.get("server_game_mode_num") or 0)
        )
        cls.write_bool(buf, bool(d.get("editor_world", False)))
        cls.write_bool(buf, bool(d.get("hardcore", False)))
        cls.write_bool(buf, bool(d.get("accepts_online_auth", True)))
        cls.write_bool(buf, bool(d.get("accepts_self_signed_auth", True)))
        cls.write_string(buf, str(d.get("nonce", "")))
        cls.write_varint32(buf, int(d.get("connection_type", 4)))
        return buf.getvalue()

    @classmethod
    def unpack_response_packet(cls, body: bytes) -> Dict[str, Any]:
        """Unpacks a DiscoveryResponsePacket body containing length-prefixed hex-encoded application data."""
        if len(body) < 4:
            raise ValueError(f"Response packet body too short: {len(body)} bytes")

        hex_len = struct.unpack("<I", body[:4])[0]
        hex_data = body[4 : 4 + hex_len]
        if len(hex_data) < hex_len:
            raise ValueError(
                f"Expected {hex_len} hex bytes in application data, got {len(hex_data)}"
            )

        try:
            app_data = binascii.unhexlify(hex_data)
        except binascii.Error as err:
            raise ValueError(f"Failed to decode hex application data: {err}") from err

        return cls.unpack_server_data(app_data)

    @classmethod
    def pack_response_packet(cls, server_data: Dict[str, Any]) -> bytes:
        """Packs ServerData into DiscoveryResponsePacket body bytes."""
        app_data = cls.pack_server_data(server_data)
        hex_data = binascii.hexlify(app_data)
        return struct.pack("<I", len(hex_data)) + hex_data

    def __sendping(self) -> None:
        packet = self.encode_discovery_packet(
            packet_id=self.id_request_packet,
            sender_id=self.guid,
            body=b"",
        )
        self.sock.sendto(packet, (self.addr, self.port))

    def __recvpong(self) -> dict:
        try:
            data, _ = self.sock.recvfrom(65535)
        except (TimeoutError, ConnectionResetError, socket.timeout):
            logger.warning(
                "Got timeout while issuing NetherNet ping to %s:%i",
                self.addr,
                self.port,
            )
            return {}

        packet_id, server_id, body = self.decode_discovery_packet(data)
        if packet_id != self.id_response_packet:
            raise ValueError(f"Unexpected NetherNet packet ID received: {packet_id}")

        result = self.unpack_response_packet(body)
        result["server_guid"] = server_id
        return result

    def ping(self, retries: int = 3) -> dict:
        """Pings the NetherNet server with retries.

        Args:
            retries (int): Number of ping attempts before giving up.

        Returns:
            dict: Parsed server status dictionary, or empty dict if unreachable.
        """
        rtr = retries
        while rtr > 0:
            try:
                self.__sendping()
                return self.__recvpong()
            except (
                ValueError,
                TimeoutError,
                ConnectionResetError,
                socket.timeout,
            ) as e:
                logger.debug(
                    "Error during NetherNet ping: %s. Retries remaining: %d/%d",
                    e,
                    rtr - 1,
                    retries,
                )
            rtr -= 1
        return {}

    def close(self) -> None:
        """Closes the underlying UDP socket."""
        try:
            self.sock.close()
        except Exception:
            pass

    def __enter__(self) -> "NethernetPing":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    @staticmethod
    def parse_ping_response(response: dict) -> dict:
        """Parses the NethernetPing response dictionary into Crafty's canonical stats structure."""
        if not response:
            return {}
        return {
            "online": response.get("server_player_count", 0),
            "max": response.get("server_player_max", 0),
            "players": [],
            "server_description": response.get("server_motd", ""),
            "server_version": response.get("server_version_name", ""),
            "server_icon": False,
        }


# Module-level aliases for class attributes and methods
DEFAULT_PORT = NethernetPing.default_port
APP_ID = NethernetPing.app_id
KEY = NethernetPing.key
ID_REQUEST_PACKET = NethernetPing.id_request_packet
ID_RESPONSE_PACKET = NethernetPing.id_response_packet
ID_MESSAGE_PACKET = NethernetPing.id_message_packet
GAME_TYPES = NethernetPing.game_types
SERVER_DATA_VERSION = NethernetPing.server_data_version

write_varuint32 = NethernetPing.write_varuint32
read_varuint32 = NethernetPing.read_varuint32
write_varint32 = NethernetPing.write_varint32
read_varint32 = NethernetPing.read_varint32
write_string = NethernetPing.write_string
read_string = NethernetPing.read_string
write_bool = NethernetPing.write_bool
read_bool = NethernetPing.read_bool
encrypt_discovery = NethernetPing.encrypt_discovery
decrypt_discovery = NethernetPing.decrypt_discovery
encode_discovery_packet = NethernetPing.encode_discovery_packet
decode_discovery_packet = NethernetPing.decode_discovery_packet
unpack_server_data = NethernetPing.unpack_server_data
pack_server_data = NethernetPing.pack_server_data
unpack_response_packet = NethernetPing.unpack_response_packet
pack_response_packet = NethernetPing.pack_response_packet


def main() -> None:
    target_ip = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    target_port = int(sys.argv[2]) if len(sys.argv) > 2 else NethernetPing.default_port

    print(f"Pinging NetherNet server at {target_ip}:{target_port}...")
    with NethernetPing(target_ip, target_port) as client:
        response = client.ping(retries=3)
        if response:
            print("Received NetherNet response:")
            for key_name, item_value in response.items():
                print(f"  {key_name}: {item_value}")
            print("\nCanonical Crafty stats:")
            canonical_stats = NethernetPing.parse_ping_response(response)
            for key_name, item_value in canonical_stats.items():
                print(f"  {key_name}: {item_value}")
        else:
            print("No response received from server.")


if __name__ == "__main__":
    main()
