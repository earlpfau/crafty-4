import io
import socket
import threading
import time
import unittest

from app.classes.remote_stats.nethernet_ping import (
    DEFAULT_PORT,
    KEY,
    ID_REQUEST_PACKET,
    ID_RESPONSE_PACKET,
    NethernetPing,
    decode_discovery_packet,
    decrypt_discovery,
    encode_discovery_packet,
    encrypt_discovery,
    pack_response_packet,
    pack_server_data,
    read_bool,
    read_string,
    read_varint32,
    read_varuint32,
    unpack_response_packet,
    unpack_server_data,
    write_bool,
    write_string,
    write_varint32,
    write_varuint32,
)
from app.classes.remote_stats.ping import ping_nethernet
from app.classes.remote_stats.stats import Stats


class TestNethernetPing(unittest.TestCase):

    def test_varuint32_roundtrip(self):
        test_values = [0, 1, 127, 128, 255, 256, 16384, 65535, 1000000, 0xFFFFFFFF]
        for val in test_values:
            buf = io.BytesIO()
            write_varuint32(buf, val)
            buf.seek(0)
            res = read_varuint32(buf)
            self.assertEqual(res, val, f"Varuint32 mismatch for {val}")

    def test_varint32_zigzag_roundtrip(self):
        test_values = [
            0,
            1,
            -1,
            2,
            -2,
            100,
            -100,
            65535,
            -65535,
            2147483647,
            -2147483648,
        ]
        for val in test_values:
            buf = io.BytesIO()
            write_varint32(buf, val)
            buf.seek(0)
            res = read_varint32(buf)
            self.assertEqual(res, val, f"Varint32 ZigZag mismatch for {val}")

    def test_string_roundtrip(self):
        test_strings = [
            "",
            "Minecraft Server",
            "Crafty Controller 4.0",
            "UTF-8 测试 🎮 🚀",
        ]
        for s in test_strings:
            buf = io.BytesIO()
            write_string(buf, s)
            buf.seek(0)
            res = read_string(buf)
            self.assertEqual(res, s)

    def test_bool_roundtrip(self):
        for b in [True, False]:
            buf = io.BytesIO()
            write_bool(buf, b)
            buf.seek(0)
            res = read_bool(buf)
            self.assertEqual(res, b)

    def test_crypto_key_derivation(self):
        # Key must be 32 bytes derived from sha256(uint64_le(0xdeadbeef))
        self.assertEqual(len(KEY), 32)
        # Expected SHA256 of b'\xef\xbe\xad\xde\x00\x00\x00\x00'
        expected_hex = (
            "eed4c37861936c6ebb91ab9d195c1b489de46362d3bb8e30d8aab08bf217e6f3"
        )
        self.assertEqual(KEY.hex(), expected_hex)

    def test_encrypt_decrypt_roundtrip(self):
        test_data = b"Hello NetherNet WebRTC World!"
        ciphertext = encrypt_discovery(test_data)
        self.assertEqual(len(ciphertext) % 16, 0)
        decrypted = decrypt_discovery(ciphertext)
        self.assertEqual(decrypted, test_data)

    def test_packet_encode_decode(self):
        sender_id = 9876543210123456
        packet_id = ID_REQUEST_PACKET
        body = b""

        wire_bytes = encode_discovery_packet(packet_id, sender_id, body)
        self.assertGreaterEqual(len(wire_bytes), 32)

        dec_id, dec_sender, dec_body = decode_discovery_packet(wire_bytes)
        self.assertEqual(dec_id, packet_id)
        self.assertEqual(dec_sender, sender_id)
        self.assertEqual(dec_body, body)

    def test_packet_tamper_detection(self):
        wire_bytes = encode_discovery_packet(ID_REQUEST_PACKET, 12345, b"")
        # Tamper with the ciphertext
        corrupt_bytes = bytearray(wire_bytes)
        corrupt_bytes[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            decode_discovery_packet(bytes(corrupt_bytes))

        # Tamper with the HMAC
        corrupt_bytes = bytearray(wire_bytes)
        corrupt_bytes[0] ^= 0xFF
        with self.assertRaises(ValueError):
            decode_discovery_packet(bytes(corrupt_bytes))

    def test_server_data_pack_unpack(self):
        sample_server = {
            "version": 7,
            "server_name": "Survival World",
            "protocol": 681,
            "version_name": "1.21.2",
            "level_name": "Overworld",
            "player_count": 3,
            "max_player_count": 20,
            "game_type": 0,
            "editor_world": False,
            "hardcore": False,
            "accepts_online_auth": True,
            "accepts_self_signed_auth": True,
            "nonce": "a1b2c3d4e5f6",
            "connection_type": 4,
        }

        packed = pack_server_data(sample_server)
        unpacked = unpack_server_data(packed)

        self.assertEqual(unpacked["server_name"], "Survival World")
        self.assertEqual(unpacked["server_motd"], "Survival World")
        self.assertEqual(unpacked["protocol"], 681)
        self.assertEqual(unpacked["server_protocol_version"], 681)
        self.assertEqual(unpacked["version_name"], "1.21.2")
        self.assertEqual(unpacked["server_version_name"], "1.21.2")
        self.assertEqual(unpacked["player_count"], 3)
        self.assertEqual(unpacked["server_player_count"], 3)
        self.assertEqual(unpacked["max_player_count"], 20)
        self.assertEqual(unpacked["server_player_max"], 20)
        self.assertEqual(unpacked["game_type"], 0)
        self.assertEqual(unpacked["server_game_mode"], "Survival")
        self.assertFalse(unpacked["editor_world"])
        self.assertFalse(unpacked["hardcore"])
        self.assertTrue(unpacked["accepts_online_auth"])
        self.assertTrue(unpacked["accepts_self_signed_auth"])
        self.assertEqual(unpacked["nonce"], "a1b2c3d4e5f6")
        self.assertEqual(unpacked["connection_type"], 4)

    def test_response_packet_pack_unpack(self):
        sample_server = {
            "version": 7,
            "server_name": "Bedrock Server",
            "protocol": 729,
            "version_name": "1.21.30",
            "level_name": "City Build",
            "player_count": 8,
            "max_player_count": 100,
            "game_type": 1,
            "editor_world": False,
            "hardcore": True,
            "accepts_online_auth": True,
            "accepts_self_signed_auth": False,
            "nonce": "fedcba9876543210",
            "connection_type": 4,
        }

        body = pack_response_packet(sample_server)
        unpacked = unpack_response_packet(body)
        self.assertEqual(unpacked["server_name"], "Bedrock Server")
        self.assertEqual(unpacked["server_game_mode"], "Creative")
        self.assertTrue(unpacked["hardcore"])

    def test_client_server_udp_ping_flow(self):
        # Set up a mock UDP NetherNet server on an ephemeral port
        server_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server_sock.bind(("127.0.0.1", 0))
        server_port = server_sock.getsockname()[1]

        mock_server_data = {
            "version": 7,
            "server_name": "Mock Crafty NetherNet",
            "protocol": 685,
            "version_name": "1.21.20",
            "level_name": "Test Realm",
            "player_count": 4,
            "max_player_count": 10,
            "game_type": 0,
            "editor_world": False,
            "hardcore": False,
            "accepts_online_auth": True,
            "accepts_self_signed_auth": True,
            "nonce": "testnonce123",
            "connection_type": 4,
        }
        mock_server_guid = 1122334455667788

        stop_event = threading.Event()

        def server_loop():
            server_sock.settimeout(1.0)
            while not stop_event.is_set():
                try:
                    data, addr = server_sock.recvfrom(4096)
                    req_id, sender_id, _ = decode_discovery_packet(data)
                    if req_id == ID_REQUEST_PACKET:
                        resp_body = pack_response_packet(mock_server_data)
                        wire_resp = encode_discovery_packet(
                            ID_RESPONSE_PACKET, mock_server_guid, resp_body
                        )
                        server_sock.sendto(wire_resp, addr)
                except TimeoutError:
                    continue
                except Exception:
                    break

        server_thread = threading.Thread(target=server_loop, daemon=True)
        server_thread.start()

        try:
            # Test NethernetPing client
            with NethernetPing("127.0.0.1", server_port, timeout=2) as client:
                res = client.ping(retries=2)
                self.assertIsNotNone(res)
                self.assertEqual(res["server_player_count"], 4)
                self.assertEqual(res["server_player_max"], 10)
                self.assertEqual(res["server_motd"], "Mock Crafty NetherNet")
                self.assertEqual(res["server_guid"], mock_server_guid)
                self.assertEqual(res["server_game_mode"], "Survival")

                # Test parsing via NethernetPing and Stats
                parsed_direct = NethernetPing.parse_ping_response(res)
                self.assertEqual(parsed_direct["online"], 4)
                self.assertEqual(parsed_direct["max"], 10)
                self.assertEqual(
                    parsed_direct["server_description"], "Mock Crafty NetherNet"
                )

                parsed_stats = Stats.parse_server_nethernet_ping(res)
                self.assertEqual(parsed_stats["online"], 4)
                self.assertEqual(parsed_stats["max"], 10)
                self.assertEqual(
                    parsed_stats["server_description"], "Mock Crafty NetherNet"
                )

            # Test helper function ping_nethernet
            res_helper = ping_nethernet("127.0.0.1", server_port)
            self.assertEqual(res_helper["server_player_count"], 4)

        finally:
            stop_event.set()
            server_thread.join(timeout=2.0)
            server_sock.close()

    def test_timeout_handling(self):
        # Open a port with no responder
        dummy_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dummy_sock.bind(("127.0.0.1", 0))
        dummy_port = dummy_sock.getsockname()[1]
        dummy_sock.close()

        with NethernetPing("127.0.0.1", dummy_port, timeout=0.2) as client:
            res = client.ping(retries=1)
            self.assertEqual(res, {})


if __name__ == "__main__":
    unittest.main()
