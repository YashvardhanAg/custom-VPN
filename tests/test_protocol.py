import unittest
from types import SimpleNamespace
from unittest.mock import call, patch
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization
from ipaddress import IPv4Address, IPv4Network, IPv4Interface
from pathlib import Path
import socket
import vpn
import json
import tempfile

class ConfigTests(unittest.TestCase):

    def test_parse_peer_configs_builds_peer_tuple(self):
        document = {
            "peers": [
                {
                    "public_key": "keys/a.pem",
                    "allowed_networks": ["10.8.0.2/32", "10.77.0.0/24"],
                    "routes": ["10.77.0.0/24"],
                    "remote_ip": "192.168.56.1",
                },
                {
                    "public_key": "/tmp/b.pem",
                    "allowed_networks": ["10.8.0.3/32"],
                },
            ]
        }

        peers = vpn.parse_peer_configs(document, Path("/etc/vpn"))

        self.assertEqual(len(peers), 2)
        self.assertEqual(
            peers[0].public_key_path,
            Path("/etc/vpn/keys/a.pem"),
        )
        self.assertEqual(
            peers[0].allowed_networks,
            (
                IPv4Network("10.8.0.2/32"),
                IPv4Network("10.77.0.0/24"),
            ),
        )
        self.assertEqual(
            peers[0].routes,
            (IPv4Network("10.77.0.0/24"),),
        )
        self.assertEqual(
            peers[0].remote_ip,
            IPv4Address("192.168.56.1"),
        )
        self.assertEqual(
            peers[1].public_key_path,
            Path("/tmp/b.pem"),
        )
        self.assertEqual(peers[1].routes, ())
        self.assertIsNone(peers[1].remote_ip)

    def test_parse_peer_configs_rejects_empty_peers(self):
        with self.assertRaisesRegex(ValueError, "non-empty list"):
            vpn.parse_peer_configs({"peers": []}, Path("/etc/vpn"))

    def test_parse_peer_configs_rejects_unknown_field(self):
        document = {
            "peers": [
                {
                    "public_key": "a.pem",
                    "allowed_networks": ["10.8.0.2/32"],
                    "route": ["10.77.0.0/24"],
                }
            ]
        }

        with self.assertRaisesRegex(ValueError, "unknown fields"):
            vpn.parse_peer_configs(document, Path("/etc/vpn"))

    def test_parse_peer_configs_rejects_route_outside_allowed(self):
        document = {
            "peers": [
                {
                    "public_key": "a.pem",
                    "allowed_networks": ["10.8.0.2/32"],
                    "routes": ["10.77.0.0/24"],
                }
            ]
        }

        with self.assertRaisesRegex(ValueError, "not covered"):
            vpn.parse_peer_configs(document, Path("/etc/vpn"))

    def test_parse_peer_configs_rejects_default_route(self):
        document = {
            "peers": [
                {
                    "public_key": "a.pem",
                    "allowed_networks": ["0.0.0.0/0"],
                    "routes": ["0.0.0.0/0"],
                }
            ]
        }

        with self.assertRaisesRegex(ValueError, "default route"):
            vpn.parse_peer_configs(document, Path("/etc/vpn"))

    def test_parse_peer_configs_rejects_overlapping_networks(self):
        document = {
            "peers": [
                {
                    "public_key": "a.pem",
                    "allowed_networks": ["10.8.0.0/24"],
                },
                {
                    "public_key": "b.pem",
                    "allowed_networks": ["10.8.0.128/25"],
                },
            ]
        }

        with self.assertRaisesRegex(ValueError, "overlaps"):
            vpn.parse_peer_configs(document, Path("/etc/vpn"))

    def test_parse_peer_configs_rejects_duplicate_public_key(self):
        document = {
            "peers": [
                {
                    "public_key": "a.pem",
                    "allowed_networks": ["10.8.0.2/32"],
                },
                {
                    "public_key": "a.pem",
                    "allowed_networks": ["10.8.0.3/32"],
                },
            ]
        }

        with self.assertRaisesRegex(ValueError, "reuses public_key"):
            vpn.parse_peer_configs(document, Path("/etc/vpn"))

    def test_load_peer_configs_reads_json_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            config_path = directory / "peers.json"
            config_path.write_text(
                json.dumps(
                    {
                        "peers": [
                            {
                                "public_key": "client-public.pem",
                                "allowed_networks": ["10.8.0.2/32"],
                            }
                        ]
                    }
                )
            )

            peers = vpn.load_peer_configs(config_path)

        self.assertEqual(
            peers[0].public_key_path,
            directory / "client-public.pem",
        )



    def test_server_config_groups_single_peer(self):
        args = SimpleNamespace(
            mode="server",
            bind_ip=IPv4Address("0.0.0.0"),
            local_port=5555,
            remote_ip=IPv4Address("192.168.56.1"),
            private_key=Path("/tmp/server-private.pem"),
            peer_public_key=Path("/tmp/client-public.pem"),
            tun_ip=IPv4Interface("10.8.0.1/24"),
            allowed_ip=[IPv4Network("10.8.0.2/32")],
            route=[IPv4Network("10.77.0.0/24")],
            dynamic_ip=False,
            enable_forwarding=False,
            nat_interface=None,
            remote_port=5555,
            full_tunnel=False,
            lease_file=Path("/tmp/vpn-leases.json"),
            peer_config=Path("/tmp/peers.json"),
        )

        config = vpn.make_config(args, "tun1", "192.168.56.1")

        self.assertIsInstance(config, vpn.ServerConfig)
        self.assertEqual(len(config.peers), 1)

        peer = config.peers[0]
        self.assertEqual(
            peer.public_key_path,
            Path("/tmp/client-public.pem"),
        )
        self.assertEqual(
            peer.allowed_networks,
            (IPv4Network("10.8.0.2/32"),),
        )
        self.assertEqual(
            peer.routes,
            (IPv4Network("10.77.0.0/24"),),
        )
        self.assertEqual(
            peer.remote_ip,
            IPv4Address("192.168.56.1"),
        )
        self.assertEqual(
            config.lease_file,
            Path("/tmp/vpn-leases.json"),
        )
        self.assertEqual(
            config.peer_config_path,
            Path("/tmp/peers.json"),
        )

class ServerPeerReloadTests(unittest.TestCase):
    @staticmethod
    def write_public_key(path, private_key):
        path.write_bytes(
            private_key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

    @staticmethod
    def make_config(peer_config_path):
        return SimpleNamespace(
            peer_config_path=peer_config_path,
            tun_ip=IPv4Interface("10.8.0.1/24"),
            dynamic_ip=False,
        )

    def test_load_server_peer_reload_loads_verified_peers(self):
        private_key = X25519PrivateKey.generate()

        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            self.write_public_key(directory / "client.pem", private_key)
            config_path = directory / "peers.json"
            config_path.write_text(
                json.dumps(
                    {
                        "peers": [
                            {
                                "public_key": "client.pem",
                                "allowed_networks": ["10.8.0.2/32"],
                            }
                        ]
                    }
                )
            )

            peers = vpn.load_server_peer_reload(
                self.make_config(config_path)
            )

        self.assertEqual(len(peers), 1)
        self.assertEqual(
            peers[0].config.public_key_path,
            directory / "client.pem",
        )
        self.assertEqual(
            peers[0].key_bytes,
            private_key.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            ),
        )

    def test_load_server_peer_reload_rejects_missing_public_key_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            config_path = directory / "peers.json"
            config_path.write_text(
                json.dumps(
                    {
                        "peers": [
                            {
                                "public_key": "missing.pem",
                                "allowed_networks": ["10.8.0.2/32"],
                            }
                        ]
                    }
                )
            )

            with self.assertRaisesRegex(
                ValueError,
                "Cannot load peer public key",
            ):
                vpn.load_server_peer_reload(
                    self.make_config(config_path)
                )

    def test_load_server_peer_reload_requires_peer_config_path(self):
        with self.assertRaisesRegex(
            ValueError,
            "not started with --peer-config",
        ):
            vpn.load_server_peer_reload(self.make_config(None))

class PeerReloadApplicationTests(unittest.TestCase):
    @staticmethod
    def make_entry(index):
        transport = SimpleNamespace(
            local_index=index,
            created_at=0.0,
            is_expired=lambda now: False,
        )
        return vpn.SessionEntry(
            transport=transport,
            allowed_sources=(),
            allowed_destinations=(),
        )

    @staticmethod
    def add_active(state, peer_key, entry):
        state.add_pending(
            peer_key,
            vpn.PendingHandshake(
                session=entry,
                init_body=b"init",
                reply_datagram=b"reply",
                reply_endpoint=("10.0.0.2", 5555),
                deadline=10.0,
            ),
        )
        state.activate_pending(entry, ("10.0.0.2", 5555), 0)

    def test_apply_reload_drops_removed_peer_state_and_lease(self):
        network = IPv4Network("10.9.0.0/24")
        pool = vpn.IPPool(network, IPv4Address("10.9.0.1"))
        peer_a = SimpleNamespace(key_bytes=b"a" * 32)
        peer_b = SimpleNamespace(key_bytes=b"b" * 32)
        peer_c = SimpleNamespace(key_bytes=b"c" * 32)

        pool.restore_leases(
            {
                b"a" * 32: IPv4Address("10.9.0.2"),
                b"b" * 32: IPv4Address("10.9.0.3"),
            }
        )
        state = vpn.ServerState()
        entry_a = self.make_entry(1)
        entry_b = self.make_entry(2)
        self.add_active(state, b"a" * 32, entry_a)
        self.add_active(state, b"b" * 32, entry_b)

        with tempfile.TemporaryDirectory() as tmp:
            config = SimpleNamespace(
                lease_file=Path(tmp) / "leases.json",
            )
            reloaded = vpn.apply_server_peer_reload(
                config,
                state,
                pool,
                (peer_a, peer_b),
                (peer_b, peer_c),
            )
            saved_leases = vpn.load_lease_file(
                config.lease_file,
                network,
            )

        self.assertEqual(reloaded, (peer_b, peer_c))
        self.assertIsNone(state.lookup_session(1))
        self.assertIs(state.lookup_session(2), entry_b)
        self.assertEqual(
            pool.export_leases(),
            {b"b" * 32: IPv4Address("10.9.0.3")},
        )
        self.assertEqual(saved_leases, pool.export_leases())

    def test_apply_reload_keeps_state_when_lease_save_fails(self):
        network = IPv4Network("10.9.0.0/24")
        pool = vpn.IPPool(network, IPv4Address("10.9.0.1"))
        peer_a = SimpleNamespace(key_bytes=b"a" * 32)
        peer_b = SimpleNamespace(key_bytes=b"b" * 32)
        original_leases = {b"a" * 32: IPv4Address("10.9.0.2")}
        pool.restore_leases(original_leases)

        state = vpn.ServerState()
        entry_a = self.make_entry(1)
        self.add_active(state, b"a" * 32, entry_a)
        config = SimpleNamespace(lease_file=Path("/tmp/leases.json"))

        with patch.object(
            vpn,
            "save_lease_file",
            side_effect=OSError("disk full"),
        ):
            with self.assertRaises(OSError):
                vpn.apply_server_peer_reload(
                    config,
                    state,
                    pool,
                    (peer_a,),
                    (peer_b,),
                )

        self.assertIs(state.lookup_session(1), entry_a)
        self.assertEqual(pool.export_leases(), original_leases)

class PeerRuntimeConfigTests(unittest.TestCase):
    def test_peer_allows_address_restricts_remote_ip(self):
        peer = vpn.PeerConfig(
            public_key_path=Path("/tmp/a.pem"),
            allowed_networks=(),
            routes=(),
            remote_ip=IPv4Address("192.168.56.1"),
        )

        self.assertTrue(
            vpn.peer_allows_address(peer, ("192.168.56.1", 5555))
        )
        self.assertFalse(
            vpn.peer_allows_address(peer, ("192.168.56.2", 5555))
        )

    def test_peer_without_remote_ip_accepts_any_address(self):
        peer = vpn.PeerConfig(
            public_key_path=Path("/tmp/a.pem"),
            allowed_networks=(),
            routes=(),
        )

        self.assertTrue(
            vpn.peer_allows_address(peer, ("203.0.113.9", 1234))
        )

    def test_validate_server_peer_requires_static_allowed_networks(self):
        peer = vpn.PeerConfig(
            public_key_path=Path("/tmp/a.pem"),
            allowed_networks=(),
            routes=(),
        )

        with self.assertRaisesRegex(ValueError, "require allowed_networks"):
            vpn.validate_server_peer(
                peer,
                IPv4Interface("10.8.0.1/24"),
                False,
            )

    def test_validate_server_peer_rejects_dynamic_pool_overlap(self):
        peer = vpn.PeerConfig(
            public_key_path=Path("/tmp/a.pem"),
            allowed_networks=(IPv4Network("10.9.0.0/24"),),
            routes=(),
        )

        with self.assertRaisesRegex(ValueError, "overlaps the IP pool"):
            vpn.validate_server_peer(
                peer,
                IPv4Interface("10.9.0.1/24"),
                True,
            )

class TimerAndIoTests(unittest.TestCase):
    def test_select_timeout_handles_empty_future_and_overdue(self):
        self.assertIsNone(vpn.select_timeout([], 100.0))
        self.assertEqual(
            vpn.select_timeout([101.0, 103.0], 100.0),
            1.0,
        )
        self.assertEqual(vpn.select_timeout([99.0], 100.0), 0.0)

    def test_read_ready_tun_packets_respects_limit(self):
        receiver, sender = socket.socketpair(
            socket.AF_UNIX,
            socket.SOCK_DGRAM,
        )
        self.addCleanup(receiver.close)
        self.addCleanup(sender.close)

        for packet in (b"one", b"two", b"three"):
            sender.send(packet)

        self.assertEqual(
            vpn.read_ready_tun_packets(receiver.fileno(), limit=2),
            [b"one", b"two"],
        )
        self.assertEqual(
            vpn.read_ready_tun_packets(receiver.fileno(), limit=2),
            [b"three"],
        )
        self.assertEqual(
            vpn.read_ready_tun_packets(receiver.fileno(), limit=2),
            [],
        )

    def test_read_ready_tun_packets_stops_on_eio(self):
        with (
            patch.object(
                vpn.select,
                "select",
                return_value=([3], [], []),
            ),
            patch.object(
                vpn.os,
                "read",
                side_effect=OSError(vpn.errno.EIO, "eio"),
            ),
        ):
            self.assertEqual(
                vpn.read_ready_tun_packets(3, limit=4),
                [b""],
            )

class ReplayWindowTests(unittest.TestCase):
    def test_rejects_duplicate_counter(self):
        window = vpn.ReplayWindow()
        window.mark_received(10)

        self.assertTrue(window.can_accept(11))
        self.assertFalse(window.can_accept(10))

    def test_accepts_reordered_packet_inside_window(self):
        window = vpn.ReplayWindow()
        window.mark_received(10)
        window.mark_received(12)

        self.assertTrue(window.can_accept(11))

    def test_rejects_packet_older_than_window(self):
        window = vpn.ReplayWindow()
        window.mark_received(vpn.REPLAY_WINDOW_SIZE * 2)

        self.assertFalse(window.can_accept(1))

class TransportSessionTests(unittest.TestCase):
    def test_session_stores_no_policy(self):
        key = b"\x00" * 32
        handshake = SimpleNamespace(
            handshake_finished=True,
            noise_protocol=SimpleNamespace(
                cipher_state_encrypt=SimpleNamespace(k=key),
                cipher_state_decrypt=SimpleNamespace(k=key),
            ),
        )

        session = vpn.TransportSession(
            handshake,
            local_index=1,
            peer_index=2,
        )

        self.assertFalse(hasattr(session, "allowed_networks"))

        with self.assertRaises(TypeError):
            vpn.TransportSession(
                handshake,
                local_index=1,
                peer_index=2,
                allowed_sources=(),
                allowed_destinations=(),
            )


class TransportTests(unittest.TestCase):
    def test_valid_datagram_opens_once(self):
        key = ChaCha20Poly1305.generate_key()
        sender_aead = ChaCha20Poly1305(key)
        receiver_aead = ChaCha20Poly1305(key)
        window = vpn.ReplayWindow()

        datagram = vpn.seal_transport(sender_aead, 7, 0, b"payload")
        result = vpn.open_transport(
            receiver_aead,
            datagram,
            expected_index=7,
            replay_window=window,
        )

        self.assertEqual(result, (7, 0, b"payload"))

        with self.assertRaises(ValueError):
            vpn.open_transport(
                receiver_aead,
                datagram,
                expected_index=7,
                replay_window=window,
            )

    def test_wrong_index_is_rejected_without_advancing_window(self):
        key = ChaCha20Poly1305.generate_key()
        sender_aead = ChaCha20Poly1305(key)
        receiver_aead = ChaCha20Poly1305(key)
        window = vpn.ReplayWindow()

        datagram = vpn.seal_transport(sender_aead, 7, 0, b"payload")

        with self.assertRaises(ValueError):
            vpn.open_transport(
                receiver_aead,
                datagram,
                expected_index=8,
                replay_window=window,
            )

        self.assertEqual(window.highest, -1)

    def test_failed_authentication_does_not_advance_window(self):
        key = ChaCha20Poly1305.generate_key()
        sender_aead = ChaCha20Poly1305(key)
        receiver_aead = ChaCha20Poly1305(key)
        window = vpn.ReplayWindow()

        datagram = bytearray(vpn.seal_transport(sender_aead, 7, 5, b"payload"))
        datagram[-1] ^= 1

        with self.assertRaises(InvalidTag):
            vpn.open_transport(
                receiver_aead,
                bytes(datagram),
                expected_index=7,
                replay_window=window,
            )

        self.assertEqual(window.highest, -1)

    def test_stale_counter_is_rejected(self):
        key = ChaCha20Poly1305.generate_key()
        sender_aead = ChaCha20Poly1305(key)
        receiver_aead = ChaCha20Poly1305(key)
        window = vpn.ReplayWindow()

        stale_datagram = vpn.seal_transport(sender_aead, 7, 10, b"stale")
        newer_datagram = vpn.seal_transport(sender_aead, 7, 100, b"newer")

        result = vpn.open_transport(
            receiver_aead,
            newer_datagram,
            expected_index=7,
            replay_window=window,
        )
        self.assertEqual(result, (7, 100, b"newer"))

        with self.assertRaises(ValueError):
            vpn.open_transport(
                receiver_aead,
                stale_datagram,
                expected_index=7,
                replay_window=window,
            )

        self.assertEqual(window.highest, 100)


    def test_reordered_transport_packets_are_accepted(self):
        key = ChaCha20Poly1305.generate_key()
        sender_aead = ChaCha20Poly1305(key)
        receiver_aead = ChaCha20Poly1305(key)
        window = vpn.ReplayWindow()

        later = vpn.seal_transport(sender_aead, 7, 10, b"later")
        earlier = vpn.seal_transport(sender_aead, 7, 7, b"earlier")

        self.assertEqual(
            vpn.open_transport(
                receiver_aead,
                later,
                expected_index=7,
                replay_window=window,
            ),
            (7, 10, b"later"),
        )
        self.assertEqual(
            vpn.open_transport(
                receiver_aead,
                earlier,
                expected_index=7,
                replay_window=window,
            ),
            (7, 7, b"earlier"),
        )

        with self.assertRaises(ValueError):
            vpn.open_transport(
                receiver_aead,
                later,
                expected_index=7,
                replay_window=window,
            )
    def test_seal_rejects_out_of_range_counters(self):
        key = ChaCha20Poly1305.generate_key()
        aead = ChaCha20Poly1305(key)

        for counter in (-1, vpn.REJECT_AFTER_PACKETS):
            with self.subTest(counter=counter):
                with self.assertRaises(ValueError):
                    vpn.seal_transport(aead, 7, counter, b"payload")



class IPPoolTests(unittest.TestCase):
    @staticmethod
    def make_pool():
        return vpn.IPPool(
            IPv4Network("10.9.0.0/29"),
            IPv4Address("10.9.0.1"),
        )
    def test_same_key_receives_same_address(self):
        pool =  self.make_pool()

        first = pool.allocate(b"key-a")
        second = pool.allocate(b"key-a")

        self.assertEqual(first, second)
        self.assertNotEqual(first, pool.server_ip)
    def test_distinct_keys_receive_distinct_addresses(self):
        pool = self.make_pool()

        addresses = [pool.allocate(bytes([i])) for i in range(5)]

        self.assertEqual(len(set(addresses)), 5)
        for address in addresses:
            self.assertNotEqual(address, pool.server_ip)
    def test_pool_exhaustion_raises_value_error(self):
        pool = self.make_pool()

        for i in range(5):
            pool.allocate(bytes([i]))

        with self.assertRaises(ValueError):
            pool.allocate(b"overflow")
    def test_release_allows_reallocation(self):
        pool = self.make_pool()
        address = pool.allocate(b"first")

        self.assertEqual(pool.release(b"first"), address)
        self.assertIsNone(pool.release(b"first"))

        replacement = pool.allocate(b"second")
        self.assertEqual(replacement, address)
        self.assertNotEqual(replacement, pool.server_ip)

class LeasePersistenceTests(unittest.TestCase):
    def make_pool(self):
        return vpn.IPPool(
            IPv4Network("10.9.0.0/24"),
            IPv4Address("10.9.0.1"),
        )

    def test_pool_restore_and_export_leases(self):
        pool = self.make_pool()
        leases = {
            b"a" * 32: IPv4Address("10.9.0.2"),
            b"b" * 32: IPv4Address("10.9.0.3"),
        }

        pool.restore_leases(leases)

        self.assertEqual(pool.export_leases(), leases)
        self.assertEqual(
            pool.allocate(b"a" * 32),
            IPv4Address("10.9.0.2"),
        )
        self.assertEqual(
            pool.allocate(b"c" * 32),
            IPv4Address("10.9.0.4"),
        )

    def test_pool_restore_rejects_duplicate_addresses(self):
        pool = self.make_pool()

        with self.assertRaisesRegex(ValueError, "Duplicate lease address"):
            pool.restore_leases(
                {
                    b"a" * 32: IPv4Address("10.9.0.2"),
                    b"b" * 32: IPv4Address("10.9.0.2"),
                }
            )

        self.assertEqual(pool.export_leases(), {})

    def test_pool_restore_rejects_server_and_outside_addresses(self):
        pool = self.make_pool()

        for address in (
            IPv4Address("10.9.0.1"),
            IPv4Address("10.8.0.2"),
        ):
            with self.subTest(address=address):
                with self.assertRaisesRegex(ValueError, "not assignable"):
                    pool.restore_leases({b"a" * 32: address})

    def test_save_and_load_lease_file_round_trip(self):
        network = IPv4Network("10.9.0.0/24")
        leases = {
            b"a" * 32: IPv4Address("10.9.0.2"),
            b"b" * 32: IPv4Address("10.9.0.3"),
        }

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "leases.json"
            vpn.save_lease_file(path, network, leases)

            loaded = vpn.load_lease_file(path, network)

        self.assertEqual(loaded, leases)

    def test_load_lease_file_prunes_unknown_peers(self):
        network = IPv4Network("10.9.0.0/24")
        leases = {
            b"a" * 32: IPv4Address("10.9.0.2"),
            b"b" * 32: IPv4Address("10.9.0.3"),
        }

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "leases.json"
            vpn.save_lease_file(path, network, leases)

            loaded = vpn.load_lease_file(
                path,
                network,
                allowed_peer_keys={b"a" * 32},
            )

        self.assertEqual(
            loaded,
            {b"a" * 32: IPv4Address("10.9.0.2")},
        )

    def test_load_lease_file_returns_empty_when_missing(self):
        network = IPv4Network("10.9.0.0/24")

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing.json"

            self.assertEqual(vpn.load_lease_file(path, network), {})

    def test_decode_lease_document_rejects_network_mismatch(self):
        document = {
            "version": vpn.LEASE_FILE_VERSION,
            "network": "10.8.0.0/24",
            "leases": {},
        }

        with self.assertRaisesRegex(ValueError, "does not match"):
            vpn.decode_lease_document(
                document,
                IPv4Network("10.9.0.0/24"),
            )

    def test_save_lease_file_failure_preserves_existing_file(self):
        network = IPv4Network("10.9.0.0/24")
        leases = {b"a" * 32: IPv4Address("10.9.0.2")}

        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            path = directory / "leases.json"
            path.write_text("original")

            with patch.object(
                vpn.os,
                "replace",
                side_effect=OSError("disk full"),
            ):
                with self.assertRaises(OSError):
                    vpn.save_lease_file(path, network, leases)

            self.assertEqual(path.read_text(), "original")
            self.assertEqual(list(directory.iterdir()), [path])

class HandshakeTests(unittest.TestCase):
    @staticmethod
    def make_keys():
        private_key = X25519PrivateKey.generate()
        return private_key, private_key.public_key()

    def test_valid_handshake_returns_authenticated_peer_values(self):
        client_private, client_public = self.make_keys()
        server_private, server_public = self.make_keys()

        client_handshake, initiation = vpn.start_client_handshake(
            client_private,
            server_public,
            111,
            10,
        )

        server_handshake, reply, peer_index, timestamp, lease = (
            vpn.respond_to_client_handshake(
                server_private,
                client_public,
                initiation,
                222,
                -1,
                ip_pool=None,
            )
        )

        self.assertEqual(peer_index, 111)
        self.assertEqual(timestamp, 10)
        self.assertIsNone(lease)

        payload = client_handshake.read_message(reply)
        self.assertEqual(vpn.decode_session_index(payload), 222)
        self.assertTrue(client_handshake.handshake_finished)
        self.assertTrue(server_handshake.handshake_finished)

    def test_wrong_pinned_client_key_is_rejected(self):
        client_private, _ = self.make_keys()
        _, other_client_public = self.make_keys()
        server_private, server_public = self.make_keys()

        _, initiation = vpn.start_client_handshake(
            client_private,
            server_public,
            111,
            10,
        )

        with self.assertRaises(ValueError):
            vpn.respond_to_client_handshake(
                server_private,
                other_client_public,
                initiation,
                222,
                -1,
                ip_pool=None,
            )

    def test_uncached_repeated_timestamp_is_rejected(self):
        client_private, client_public = self.make_keys()
        server_private, server_public = self.make_keys()

        _, initiation = vpn.start_client_handshake(
            client_private,
            server_public,
            111,
            100,
        )
    # The server loop handles an exact cached retransmission before calling
    # this helper. Reaching this helper means there is no usable cache entry,
    # so a repeated timestamp must not create new pending state.
        with self.assertRaises(ValueError):
            vpn.respond_to_client_handshake(
                server_private,
                client_public,
                initiation,
                222,
                100,
                ip_pool=None,
            )
    def test_dynamic_handshake_allocates_and_encodes_lease(self):
        client_private, client_public = self.make_keys()
        server_private, server_public = self.make_keys()
        pool = IPPoolTests.make_pool()

        client_handshake, initiation = vpn.start_client_handshake(
            client_private,
            server_public,
            111,
            10,
        )

        _, reply, peer_index, timestamp, lease = (
            vpn.respond_to_client_handshake(
                server_private,
                client_public,
                initiation,
                222,
                -1,
                ip_pool=pool,
            )
        )

        self.assertEqual(peer_index, 111)
        self.assertEqual(timestamp, 10)
        self.assertEqual(lease, IPv4Interface("10.9.0.2/29"))

        payload = client_handshake.read_message(reply)
        session_index, assigned_interface = vpn.decode_lease_reply(payload)

        self.assertEqual(session_index, 222)
        self.assertEqual(assigned_interface, IPv4Interface("10.9.0.2/29"))

class SessionThresholdTests(unittest.TestCase):
    def make_session(self):
        session = object.__new__(vpn.TransportSession)
        session.created_at = 100.0
        session.send_counter = 0
        session.recv_window = vpn.ReplayWindow()
        return session

    def test_rekey_precedes_expiry(self):
        session = self.make_session()
        rekey_time = 100.0 + vpn.REKEY_AFTER_TIME
        reject_time = 100.0 + vpn.REJECT_AFTER_TIME

        self.assertFalse(session.needs_rekey(rekey_time - 1.0))
        self.assertTrue(session.needs_rekey(rekey_time))
        self.assertFalse(session.is_expired(rekey_time))

        self.assertTrue(session.is_expired(reject_time))

    def test_packet_thresholds_differ(self):
        session = self.make_session()

        session.send_counter = vpn.REKEY_AFTER_PACKETS
        self.assertTrue(session.needs_rekey(100.0))
        self.assertFalse(session.is_expired(100.0))


class SessionEntryStateTests(unittest.TestCase):
    def make_entry(self):
        return vpn.SessionEntry(
            transport=object(),
            allowed_sources=(),
            allowed_destinations=(),
        )

    def test_new_entry_is_pending(self):
        entry = self.make_entry()

        self.assertIs(entry.state, vpn.SessionState.PENDING)

    def test_pending_entry_activates(self):
        entry = self.make_entry()

        entry.activate()

        self.assertIs(entry.state, vpn.SessionState.ACTIVE)

    def test_pending_entry_cannot_retire(self):
        entry = self.make_entry()

        with self.assertRaises(ValueError):
            entry.retire()

        self.assertIs(entry.state, vpn.SessionState.PENDING)

    def test_active_entry_retires(self):
        entry = self.make_entry()
        entry.activate()

        entry.retire()

        self.assertIs(entry.state, vpn.SessionState.RETIRING)

    def test_source_and_destination_policies_are_separate(self):
        sources = (IPv4Network("10.0.0.2/32"),)
        destinations = (IPv4Network("10.0.0.1/32"),)
        entry = vpn.SessionEntry(
            transport=object(),
            allowed_sources=sources,
            allowed_destinations=destinations,
        )

        self.assertEqual(entry.allowed_sources, sources)
        self.assertEqual(entry.allowed_destinations, destinations)


    def test_retiring_entry_cannot_be_activated(self):
        entry = self.make_entry()
        entry.activate()
        entry.retire()

        with self.assertRaises(ValueError):
            entry.activate()

        self.assertIs(entry.state, vpn.SessionState.RETIRING)

    def test_created_at_is_read_from_transport(self):
        transport = object.__new__(vpn.TransportSession)
        transport.created_at = 123.0
        entry = vpn.SessionEntry(
            transport=transport,
            allowed_sources=(),
            allowed_destinations=(),
        )

        self.assertEqual(entry.created_at, 123.0)

class PolicyTests(unittest.TestCase):
    def make_packet(self, source, destination):
        return (
            bytes([0x45, 0, 0, 20])
            + b"\x00" * 8
            + IPv4Address(source).packed
            + IPv4Address(destination).packed
        )

    def test_source_and_destination_use_different_addresses(self):
        packet = self.make_packet("10.0.0.2", "10.0.0.1")
        source_policy = (IPv4Network("10.0.0.2/32"),)
        destination_policy = (IPv4Network("10.0.0.1/32"),)

        self.assertTrue(vpn.ipv4_source_is_allowed(packet, source_policy))
        self.assertFalse(vpn.ipv4_source_is_allowed(packet, destination_policy))
        self.assertTrue(
            vpn.ipv4_destination_is_allowed(packet, destination_policy)
        )
        self.assertFalse(
            vpn.ipv4_destination_is_allowed(packet, source_policy)
        )

    def test_packet_address_extracts_source_and_destination(self):
        packet = self.make_packet("10.0.0.2", "10.0.0.1")

        self.assertEqual(
            vpn.ipv4_packet_address(packet, source=True),
            IPv4Address("10.0.0.2"),
        )
        self.assertEqual(
            vpn.ipv4_packet_address(packet, source=False),
            IPv4Address("10.0.0.1"),
        )
        self.assertIsNone(
            vpn.ipv4_packet_address(b"\x45", source=False)
        )
        self.assertIsNone(
            vpn.ipv4_packet_address(
                b"\x60" + b"\x00" * 19,
                source=False,
            )
        )

class KernelRouteSyncTests(unittest.TestCase):
    def test_sync_adds_new_routes_and_removes_stale_routes(self):
        network_a = IPv4Network("10.1.0.0/24")
        network_b = IPv4Network("10.2.0.0/24")
        network_c = IPv4Network("10.3.0.0/24")
        installed = [network_b, network_a]

        with patch.object(vpn.subprocess, "run") as run:
            vpn.sync_tunnel_routes(
                "tun1",
                (network_a, network_c),
                installed,
            )

        self.assertEqual(installed, [network_a, network_c])
        self.assertEqual(
            run.call_args_list,
            [
                call(
                    ["ip", "route", "del", str(network_b), "dev", "tun1"],
                    check=False,
                ),
                call(
                    ["ip", "route", "add", str(network_c), "dev", "tun1"],
                    check=True,
                ),
            ],
        )

    def test_sync_is_noop_when_routes_match(self):
        network = IPv4Network("10.1.0.0/24")
        installed = [network]

        with patch.object(vpn.subprocess, "run") as run:
            vpn.sync_tunnel_routes("tun1", (network,), installed)

        run.assert_not_called()
        self.assertEqual(installed, [network])

class ServerStateTests(unittest.TestCase):
    def make_entry(self,index,*,expires_at=float("inf"),created_at=0.0,destinations=(),routes=(),):
        transport = SimpleNamespace(
            local_index=index,
            created_at=created_at,
            is_expired=lambda now: now >= expires_at,
        )
        return vpn.SessionEntry(
            transport=transport,
            allowed_sources=(),
            allowed_destinations=destinations,
            kernel_routes=routes,
        )
    
    def add_pending(
        self,
        state,
        entry,
        *,
        peer_key=b"peer",
        init_body=b"init",
        endpoint=("10.0.0.2", 5555),
        deadline=10.0,
    ):
        state.add_pending(
            peer_key,
            vpn.PendingHandshake(
                session=entry,
                init_body=init_body,
                reply_datagram=b"reply",
                reply_endpoint=endpoint,
                deadline=deadline,
            ),
        )
   
    def test_pending_session_is_indexed_and_replaced(self):
        state = vpn.ServerState()
        self.add_pending(state, self.make_entry(1))
        second = self.make_entry(2)

        self.add_pending(state, second)

        self.assertIs(state.pending_for(b"peer").session, second)
        self.assertIs(state.lookup_session(2), second)
        self.assertIsNone(state.lookup_session(1))
        self.assertIsNone(state.active_for(b"peer"))

    def test_pending_retransmission_requires_init_and_endpoint(self):
        state = vpn.ServerState()
        self.add_pending(state, self.make_entry(1))
        pending = state.pending_for(b"peer")
        self.assertTrue(pending.matches(b"init"))
        self.assertFalse(pending.matches(b"other"))
        self.assertEqual(
            pending.cached_reply_for(("10.0.0.2", 5555)),
            b"reply",
        )
        self.assertIsNone(pending.cached_reply_for(("10.0.0.3", 5555)))
        self.assertFalse(pending.is_expired(9.999))
        self.assertTrue(pending.is_expired(10.0))

    def test_activation_sets_active_session_and_endpoint(self):
        state = vpn.ServerState()
        entry = self.make_entry(1)
        self.add_pending(state, entry)

        state.activate_pending(entry, ("10.0.0.2", 5555), 7)

        self.assertIs(state.active_for(b"peer"), entry)
        self.assertIs(entry.state, vpn.SessionState.ACTIVE)
        self.assertIsNone(state.pending_for(b"peer"))
        endpoint = state.endpoint_for(entry)
        self.assertEqual(endpoint.address, ("10.0.0.2", 5555))
        self.assertEqual(endpoint.last_counter, 7)

    def test_activation_retires_previous_active_session(self):
        state = vpn.ServerState()
        first = self.make_entry(1)
        self.add_pending(state, first)
        state.activate_pending(first, ("10.0.0.2", 5555), 0)
        state.mark_rx_for_session(first, 50.0)

        second = self.make_entry(2)
        self.add_pending(state, second)
        state.activate_pending(second, ("10.0.0.2", 5555), 0)

        self.assertIs(state.active_for(b"peer"), second)
        self.assertIs(first.state, vpn.SessionState.RETIRING)
        self.assertIs(state.lookup_session(1), first)
        self.assertIn(1, state.endpoints)
        self.assertIsNone(state.pending_for(b"peer"))
        self.assertIsNone(state.last_rx_for(b"peer"))

    def test_add_pending_rejects_active_index(self):
        state = vpn.ServerState()
        active = self.make_entry(1)
        self.add_pending(state, active)
        state.activate_pending(active, ("10.0.0.2", 5555), 0)

        with self.assertRaises(ValueError):
            self.add_pending(state, self.make_entry(1))

        self.assertIs(state.lookup_session(1), active)
        self.assertIs(state.active_for(b"peer"), active)
        self.assertIsNone(state.pending_for(b"peer"))

    def test_endpoint_moves_only_on_higher_counter(self):
        state = vpn.ServerState()
        entry = self.make_entry(1)
        self.add_pending(state, entry)
        state.activate_pending(entry, ("10.0.0.2", 5555), 0)
        endpoint = state.endpoint_for(entry)

        state.observe_endpoint(entry, ("10.0.0.3", 5555), 5)
        self.assertEqual(endpoint.address, ("10.0.0.3", 5555))
        self.assertEqual(endpoint.last_counter, 5)

        state.observe_endpoint(entry, ("10.0.0.4", 5555), 4)
        self.assertEqual(endpoint.address, ("10.0.0.3", 5555))

        state.observe_endpoint(entry, ("10.0.0.5", 5555), 6)
        self.assertEqual(endpoint.address, ("10.0.0.5", 5555))
        self.assertEqual(endpoint.last_counter, 6)

    def test_pending_expiration_removes_only_pending_session(self):
        state = vpn.ServerState()
        active = self.make_entry(1)
        self.add_pending(state, active)
        state.activate_pending(active, ("10.0.0.2", 5555), 0)
        self.add_pending(state, self.make_entry(2), deadline=10.0)

        self.assertFalse(state.discard_expired_pending(9.999))
        self.assertTrue(state.discard_expired_pending(10.0))
        self.assertIsNone(state.pending_for(b"peer"))
        self.assertIsNone(state.lookup_session(2))
        self.assertIs(state.active_for(b"peer"), active)

    def test_clear_active_sessions_removes_session_endpoint_and_activity(self):
        state = vpn.ServerState()
        entry = self.make_entry(1)
        self.add_pending(state, entry)
        state.activate_pending(entry, ("10.0.0.2", 5555), 0)
        state.mark_rx_for_session(entry, 123.0)

        state.clear_active_sessions(b"peer")

        self.assertIsNone(state.active_for(b"peer"))
        self.assertIsNone(state.lookup_session(1))
        self.assertNotIn(1, state.endpoints)
        self.assertIsNone(state.last_rx_for(b"peer"))

    def test_expired_active_is_discarded(self):
        state = vpn.ServerState()
        entry = self.make_entry(1, expires_at=100.0)
        self.add_pending(state, entry)
        state.activate_pending(entry, ("10.0.0.2", 5555), 0)
        state.mark_rx_for_session(entry, 50.0)

        self.assertFalse(state.discard_expired_sessions(99.999))
        self.assertTrue(state.discard_expired_sessions(100.0))
        self.assertIsNone(state.active_for(b"peer"))
        self.assertIsNone(state.lookup_session(1))
        self.assertNotIn(1, state.endpoints)
        self.assertIsNone(state.last_rx_for(b"peer"))

    def test_peers_have_independent_pending_handshakes(self):
        state = vpn.ServerState()
        first = self.make_entry(1)
        second = self.make_entry(2)

        self.add_pending(state, first, peer_key=b"peer-a")
        self.add_pending(state, second, peer_key=b"peer-b")

        self.assertIs(state.pending_for(b"peer-a").session, first)
        self.assertIs(state.pending_for(b"peer-b").session, second)
        self.assertTrue(state.has_pending_for(b"peer-a"))
        self.assertFalse(state.has_pending_for(b"peer-c"))

    def test_replacing_pending_is_scoped_to_peer(self):
        state = vpn.ServerState()
        first_a = self.make_entry(1)
        peer_b = self.make_entry(2)
        second_a = self.make_entry(3)

        self.add_pending(state, first_a, peer_key=b"peer-a")
        self.add_pending(state, peer_b, peer_key=b"peer-b")
        self.add_pending(state, second_a, peer_key=b"peer-a")

        self.assertIs(state.pending_for(b"peer-a").session, second_a)
        self.assertIs(state.pending_for(b"peer-b").session, peer_b)
        self.assertIsNone(state.lookup_session(1))
        self.assertIs(state.lookup_session(2), peer_b)
        self.assertIs(state.lookup_session(3), second_a)

    def test_pending_lookup_and_deadlines_span_peers(self):
        state = vpn.ServerState()
        first = self.make_entry(1)
        second = self.make_entry(2)

        self.add_pending(
            state,
            first,
            peer_key=b"peer-a",
            init_body=b"init-a",
            deadline=20.0,
        )
        self.add_pending(
            state,
            second,
            peer_key=b"peer-b",
            init_body=b"init-b",
            deadline=30.0,
        )

        self.assertIs(state.pending_by_init(b"init-b").session, second)
        self.assertIsNone(state.pending_by_init(b"missing"))
        self.assertEqual(sorted(state.pending_deadlines()), [20.0, 30.0])
        
    def test_last_client_timestamp_is_per_peer(self):
        state = vpn.ServerState()

        self.assertEqual(
            state.peer_for(b"peer-a").last_client_timestamp,
            -1,
        )
        self.assertEqual(
            state.peer_for(b"peer-b").last_client_timestamp,
            -1,
        )

        state.peer_for(b"peer-a").last_client_timestamp = 100
        state.peer_for(b"peer-b").last_client_timestamp = 50

        self.assertEqual(
            state.peer_for(b"peer-a").last_client_timestamp,
            100,
        )
        self.assertEqual(
            state.peer_for(b"peer-b").last_client_timestamp,
            50,
        )

    def test_active_sessions_are_independent_per_peer(self):
        state = vpn.ServerState()
        first = self.make_entry(1)
        second = self.make_entry(2)

        self.add_pending(state, first, peer_key=b"peer-a")
        self.add_pending(state, second, peer_key=b"peer-b")
        state.activate_pending(first, ("10.0.0.2", 5555), 0)
        state.activate_pending(second, ("10.0.0.3", 5556), 0)

        self.assertIs(state.active_for(b"peer-a"), first)
        self.assertIs(state.active_for(b"peer-b"), second)
        self.assertIs(first.state, vpn.SessionState.ACTIVE)
        self.assertIs(second.state, vpn.SessionState.ACTIVE)

    def test_clearing_one_peer_keeps_other_peer_and_pending(self):
        state = vpn.ServerState()
        old_a = self.make_entry(1)
        new_a = self.make_entry(2)
        peer_b = self.make_entry(3)
        pending_a = self.make_entry(4)

        self.add_pending(state, old_a, peer_key=b"peer-a")
        state.activate_pending(old_a, ("10.0.0.2", 5555), 0)
        self.add_pending(state, new_a, peer_key=b"peer-a")
        state.activate_pending(new_a, ("10.0.0.2", 5555), 0)
        self.add_pending(state, peer_b, peer_key=b"peer-b")
        state.activate_pending(peer_b, ("10.0.0.3", 5556), 0)
        self.add_pending(state, pending_a, peer_key=b"peer-a", deadline=99.0)
        state.mark_rx_for_session(new_a, 10.0)

        state.clear_active_sessions(b"peer-a")

        self.assertIsNone(state.active_for(b"peer-a"))
        self.assertIsNone(state.lookup_session(1))
        self.assertIsNone(state.lookup_session(2))
        self.assertNotIn(1, state.endpoints)
        self.assertNotIn(2, state.endpoints)
        self.assertIsNone(state.last_rx_for(b"peer-a"))
        self.assertIs(state.pending_for(b"peer-a").session, pending_a)
        self.assertIs(state.lookup_session(4), pending_a)
        self.assertIs(state.active_for(b"peer-b"), peer_b)
        self.assertIs(state.lookup_session(3), peer_b)

    def test_expired_retiring_session_is_removed_without_clearing_active(self):
        state = vpn.ServerState()
        old = self.make_entry(1, expires_at=50.0)
        current = self.make_entry(2, expires_at=100.0)

        self.add_pending(state, old)
        state.activate_pending(old, ("10.0.0.2", 5555), 0)
        self.add_pending(state, current)
        state.activate_pending(current, ("10.0.0.2", 5555), 0)
        state.mark_rx_for_session(current, 10.0)

        self.assertFalse(state.discard_expired_sessions(49.999))
        self.assertTrue(state.discard_expired_sessions(50.0))

        self.assertIsNone(state.lookup_session(1))
        self.assertNotIn(1, state.endpoints)
        self.assertIs(state.active_for(b"peer"), current)
        self.assertIs(current.state, vpn.SessionState.ACTIVE)
        self.assertEqual(state.last_rx_for(b"peer"), 10.0)

    def test_mark_rx_for_session_updates_owner_peer(self):
        state = vpn.ServerState()
        first = self.make_entry(1)
        second = self.make_entry(2)

        self.add_pending(state, first, peer_key=b"peer-a")
        self.add_pending(state, second, peer_key=b"peer-b")
        state.activate_pending(first, ("10.0.0.2", 5555), 0)
        state.activate_pending(second, ("10.0.0.3", 5556), 0)

        state.mark_rx_for_session(first, 25.0)

        self.assertEqual(state.last_rx_for(b"peer-a"), 25.0)
        self.assertIsNone(state.last_rx_for(b"peer-b"))

        with self.assertRaises(ValueError):
            state.mark_rx_for_session(self.make_entry(9), 30.0)

    def test_session_deadlines_cover_active_and_retiring(self):
        state = vpn.ServerState()
        first = self.make_entry(1, created_at=10.0)
        second = self.make_entry(2, created_at=20.0)
        third = self.make_entry(3, created_at=30.0)

        self.add_pending(state, first)
        state.activate_pending(first, ("10.0.0.2", 5555), 0)
        self.add_pending(state, second)
        state.activate_pending(second, ("10.0.0.2", 5555), 0)
        self.add_pending(state, third)

        self.assertEqual(
            sorted(state.session_deadlines()),
            [
                10.0 + vpn.REJECT_AFTER_TIME,
                20.0 + vpn.REJECT_AFTER_TIME,
            ],)

    def test_replacing_pending_keeps_active_session(self):
        state = vpn.ServerState()
        active = self.make_entry(1)
        first_pending = self.make_entry(2)
        second_pending = self.make_entry(3)

        self.add_pending(state, active)
        state.activate_pending(active, ("10.0.0.2", 5555), 0)
        state.mark_rx_for_session(active, 5.0)
        self.add_pending(state, first_pending)
        self.add_pending(state, second_pending)

        self.assertIs(state.active_for(b"peer"), active)
        self.assertIs(active.state, vpn.SessionState.ACTIVE)
        self.assertEqual(state.last_rx_for(b"peer"), 5.0)
        self.assertIs(state.pending_for(b"peer").session, second_pending)
        self.assertIsNone(state.lookup_session(2))
        self.assertIs(state.lookup_session(3), second_pending)

    def test_return_route_requires_active_session(self):
        state = vpn.ServerState()
        entry = self.make_entry(
            1,
            destinations=(IPv4Network("10.1.0.0/24"),),
        )

        self.add_pending(state, entry)

        self.assertFalse(state.has_active_sessions())
        self.assertIsNone(
            state.active_session_for_destination(
                IPv4Address("10.1.0.5")
            )
        )

        state.activate_pending(entry, ("10.0.0.2", 5555), 0)

        self.assertTrue(state.has_active_sessions())
        self.assertIs(
            state.active_session_for_destination(
                IPv4Address("10.1.0.5")
            ),
            entry,
        )
        self.assertIsNone(
            state.active_session_for_destination(
                IPv4Address("10.2.0.5")
            )
        )

    def test_retiring_session_is_not_a_return_route(self):
        state = vpn.ServerState()
        old = self.make_entry(
            1,
            destinations=(IPv4Network("10.1.0.0/24"),),
        )
        current = self.make_entry(
            2,
            destinations=(IPv4Network("10.2.0.0/24"),),
        )

        self.add_pending(state, old)
        state.activate_pending(old, ("10.0.0.2", 5555), 0)
        self.add_pending(state, current)
        state.activate_pending(current, ("10.0.0.2", 5555), 0)

        self.assertIs(old.state, vpn.SessionState.RETIRING)
        self.assertIs(
            state.active_session_for_destination(
                IPv4Address("10.2.0.5")
            ),
            current,
        )
        self.assertIsNone(
            state.active_session_for_destination(
                IPv4Address("10.1.0.5")
            )
        )
    def test_return_route_selects_active_peer_by_destination(self):
        state = vpn.ServerState()
        first = self.make_entry(
            1,
            destinations=(IPv4Network("10.1.0.0/24"),),
        )
        second = self.make_entry(
            2,
            destinations=(IPv4Network("10.2.0.0/24"),),
        )

        self.add_pending(state, first, peer_key=b"peer-a")
        self.add_pending(state, second, peer_key=b"peer-b")
        state.activate_pending(first, ("10.0.0.2", 5555), 0)
        state.activate_pending(second, ("10.0.0.3", 5556), 0)

        self.assertIs(
            state.active_session_for_destination(
                IPv4Address("10.1.0.9")
            ),
            first,
        )
        self.assertIs(
            state.active_session_for_destination(
                IPv4Address("10.2.0.9")
            ),
            second,
        )
        self.assertIsNone(
            state.active_session_for_destination(
                IPv4Address("10.3.0.9")
            )
        )

    def test_return_route_uses_longest_matching_prefix(self):
        state = vpn.ServerState()
        broad = self.make_entry(
            1,
            destinations=(IPv4Network("10.0.0.0/8"),),
        )
        specific = self.make_entry(
            2,
            destinations=(IPv4Network("10.1.0.0/16"),),
        )

        self.add_pending(state, broad, peer_key=b"peer-a")
        self.add_pending(state, specific, peer_key=b"peer-b")
        state.activate_pending(broad, ("10.0.0.2", 5555), 0)
        state.activate_pending(specific, ("10.0.0.3", 5556), 0)

        self.assertIs(
            state.active_session_for_destination(
                IPv4Address("10.1.2.3")
            ),
            specific,
        )
        self.assertIs(
            state.active_session_for_destination(
                IPv4Address("10.2.3.4")
            ),
            broad,
        )

    def test_return_route_is_none_when_best_prefix_is_ambiguous(self):
        state = vpn.ServerState()
        first = self.make_entry(
            1,
            destinations=(IPv4Network("10.9.0.0/24"),),
        )
        second = self.make_entry(
            2,
            destinations=(IPv4Network("10.9.0.0/24"),),
        )

        self.add_pending(state, first, peer_key=b"peer-a")
        self.add_pending(state, second, peer_key=b"peer-b")
        state.activate_pending(first, ("10.0.0.2", 5555), 0)
        state.activate_pending(second, ("10.0.0.3", 5556), 0)

        self.assertIsNone(
            state.active_session_for_destination(
                IPv4Address("10.9.0.5")
            )
        )

    def test_active_kernel_routes_use_active_sessions(self):
        state = vpn.ServerState()
        old = self.make_entry(
            1,
            routes=(IPv4Network("10.9.0.0/24"),),
        )
        current = self.make_entry(
            2,
            routes=(
                IPv4Network("10.1.0.0/24"),
                IPv4Network("10.3.0.0/24"),
            ),
        )
        peer_b = self.make_entry(
            3,
            routes=(
                IPv4Network("10.2.0.0/24"),
                IPv4Network("10.1.0.0/24"),
            ),
        )
        pending = self.make_entry(
            4,
            routes=(IPv4Network("10.8.0.0/24"),),
        )

        self.add_pending(state, old, peer_key=b"peer-a")
        state.activate_pending(old, ("10.0.0.2", 5555), 0)
        self.add_pending(state, current, peer_key=b"peer-a")
        state.activate_pending(current, ("10.0.0.2", 5555), 0)
        self.add_pending(state, peer_b, peer_key=b"peer-b")
        state.activate_pending(peer_b, ("10.0.0.3", 5556), 0)
        self.add_pending(state, pending, peer_key=b"peer-c")

        self.assertEqual(
            state.active_kernel_routes(),
            (
                IPv4Network("10.1.0.0/24"),
                IPv4Network("10.3.0.0/24"),
                IPv4Network("10.2.0.0/24"),
            ),
        )

    def test_discard_sessions_for_peers_removes_all_states_for_removed_peer(self):
        state = vpn.ServerState()
        old_active = self.make_entry(1)
        self.add_pending(state, old_active, peer_key=b"peer-a")
        state.activate_pending(old_active, ("10.0.0.2", 5555), 0)

        active = self.make_entry(2)
        self.add_pending(state, active, peer_key=b"peer-a")
        state.activate_pending(active, ("10.0.0.2", 5555), 0)

        pending = self.make_entry(3)
        self.add_pending(
            state,
            pending,
            peer_key=b"peer-a",
            init_body=b"pending",
        )

        other = self.make_entry(4)
        self.add_pending(state, other, peer_key=b"peer-b")
        state.activate_pending(other, ("10.0.0.3", 5555), 0)
        state.peer_for(b"peer-a").last_client_timestamp = 99

        state.discard_sessions_for_peers({b"peer-a"})

        self.assertIsNone(state.lookup_session(1))
        self.assertIsNone(state.lookup_session(2))
        self.assertIsNone(state.lookup_session(3))
        self.assertIs(state.lookup_session(4), other)
        self.assertNotIn(1, state.endpoints)
        self.assertNotIn(2, state.endpoints)
        self.assertNotIn(3, state.endpoints)
        self.assertIn(4, state.endpoints)
        self.assertIsNone(state.pending_for(b"peer-a"))
        self.assertIsNone(state.active_for(b"peer-a"))
        self.assertIsNone(state.last_rx_for(b"peer-a"))
        self.assertEqual(state.peer_for(b"peer-a").last_client_timestamp, 99)
        self.assertIs(state.active_for(b"peer-b"), other)

class FirewallRuleTests(unittest.TestCase):
    def test_configure_nat_adds_tcp_mss_clamp_and_cleanup_removes_it(self):
        installed_rules = []
        with patch.object(vpn.subprocess, "run") as run:
            vpn.configure_nat(
                "tun0",
                IPv4Network("10.8.0.0/24"),
                "eth0",
                installed_rules,
            )
            vpn.remove_firewall_rules(installed_rules)

        self.assertEqual(len(installed_rules), 4)

        binary, table, chain, rule = installed_rules[-1]
        self.assertEqual(
            (binary, table, chain),
            ("iptables", "mangle", "FORWARD"),
        )
        self.assertEqual(
            rule[4:],
            [
                "-p", "tcp",
                "--tcp-flags", "SYN,RST", "SYN",
                "-j", "TCPMSS",
                "--clamp-mss-to-pmtu",
            ],
        )

        self.assertEqual(run.call_count, 8)
        run.assert_any_call(
            ["iptables", "-w", "-t", "mangle", "-D", "FORWARD", *rule],
            check=False,
        )

if __name__ == "__main__":
    unittest.main()