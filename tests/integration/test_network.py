"""Unit and loopback integration tests for network communication primitives."""

import os
import socket
import threading
import unittest
from io import BytesIO, StringIO
from unittest.mock import MagicMock, patch

from network.client import connect_tcp, connect_udp
from network.errors import (
    ConnectionTimeout,
    InteractiveIOError,
    NetworkSocketError,
    PeerUnavailableError,
    ReceiveTimeout,
    SessionClosedError,
)
from network.interactive import interactive_bridge
from network.server import accept_tcp_session, tcp_listener, udp_listener
from network.session import NetworkSession


class NetworkSessionTests(unittest.TestCase):
    def test_tcp_session_sends_receives_and_closes(self):
        local, peer = socket.socketpair()
        session = NetworkSession(local, "tcp")
        try:
            session.send(b"request")
            self.assertEqual(peer.recv(32), b"request")
            peer.sendall(b"response")
            self.assertEqual(session.receive(), b"response")
        finally:
            session.close()
            peer.close()

        self.assertTrue(session.closed)
        session.close()  # close is idempotent
        with self.assertRaises(SessionClosedError):
            session.send(b"after close")
        with self.assertRaises(SessionClosedError):
            session.receive()

    def test_shutdown_write_ignores_already_disconnected_socket(self):
        local, peer = socket.socketpair()
        peer.close()
        session = NetworkSession(local, "tcp")
        try:
            # SHUT_WR on a socket whose peer closed or reset should not crash
            session.shutdown_write()
        finally:
            session.close()

    def test_network_session_transport_specific_methods(self):
        local, peer = socket.socketpair()
        tcp_session = NetworkSession(local, "tcp")
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_session = NetworkSession(udp_sock, "udp", connected=False)
        try:
            with self.assertRaises(NetworkSocketError):
                tcp_session.receive_datagram()
            with self.assertRaises(NetworkSocketError):
                tcp_session.send_datagram(b"test", ("127.0.0.1", 1234))
            with self.assertRaises(NetworkSocketError):
                udp_session.shutdown_write()
            with self.assertRaises(TypeError):
                udp_session.send_datagram("not_bytes", ("127.0.0.1", 1234))  # type: ignore[arg-type]

            tcp_session.set_timeout(2.5)
            self.assertEqual(local.gettimeout(), 2.5)
        finally:
            tcp_session.close()
            peer.close()
            udp_session.close()

    def test_tcp_receive_rejects_non_positive_buffer_size(self):
        local, peer = socket.socketpair()
        session = NetworkSession(local, "tcp")
        try:
            with self.assertRaises(ValueError):
                session.receive(0)
        finally:
            session.close()
            peer.close()

    def test_tcp_receive_timeout_is_not_reported_as_remote_close(self):
        local, peer = socket.socketpair()
        local.settimeout(0.02)
        session = NetworkSession(local, "tcp")
        try:
            with self.assertRaises(ReceiveTimeout):
                session.receive()
        finally:
            session.close()
            peer.close()

    def test_session_rejects_text_instead_of_silently_encoding_it(self):
        local, peer = socket.socketpair()
        session = NetworkSession(local, "tcp")
        try:
            with self.assertRaises(TypeError):
                session.send("not bytes")  # type: ignore[arg-type]
        finally:
            session.close()
            peer.close()

    def test_udp_listener_requires_a_peer_before_reply(self):
        with udp_listener(timeout=1.0) as session:
            with self.assertRaises(PeerUnavailableError):
                session.send(b"reply")
            with self.assertRaises(PeerUnavailableError):
                session.receive()


class TcpIntegrationTests(unittest.TestCase):
    def test_local_tcp_client_and_single_peer_listener_exchange_bytes(self):
        with tcp_listener("127.0.0.1", 0, timeout=1.0) as listener:
            self.assertEqual(
                listener.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR), 1
            )
            port = listener.getsockname()[1]
            with connect_tcp(
                "127.0.0.1", port, timeout=1.0,
                source_address="127.0.0.1", source_port=0,
            ) as client:
                with accept_tcp_session(listener) as server:
                    self.assertEqual(client.transport, "tcp")
                    self.assertTrue(client.connected)
                    self.assertFalse(client.closed)
                    self.assertEqual(client.local_endpoint[0], "127.0.0.1")
                    client.send(b"hello\x00tcp")
                    self.assertEqual(server.receive(), b"hello\x00tcp")
                    server.send(b"reply\xff")
                    self.assertEqual(client.receive(), b"reply\xff")

    def test_listener_accept_timeout_is_reported(self):
        with tcp_listener("127.0.0.1", 0, timeout=0.02) as listener:
            with self.assertRaises(ConnectionTimeout):
                accept_tcp_session(listener)

    def test_tcp_connection_refusal_is_not_swallowed(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        with self.assertRaises(NetworkSocketError):
            connect_tcp("127.0.0.1", port, timeout=0.2)

    @patch("network.client.resolve_ipv4", return_value=("192.0.2.10",))
    @patch("network.client.socket.socket")
    def test_tcp_connect_timeout_is_reported_and_socket_closed(
        self, socket_factory, _resolve
    ):
        sock = MagicMock()
        sock.connect.side_effect = socket.timeout
        socket_factory.return_value = sock

        with self.assertRaises(ConnectionTimeout):
            connect_tcp("example.invalid", 80, timeout=0.25)

        sock.settimeout.assert_called_once_with(0.25)
        sock.close.assert_called_once_with()

    @patch("network.client.resolve_ipv4", return_value=("192.0.2.10", "192.0.2.11"))
    @patch("network.client.socket.socket")
    def test_tcp_connect_tries_next_address_when_first_times_out(
        self, socket_factory, _resolve
    ):
        sock1 = MagicMock()
        sock1.connect.side_effect = socket.timeout
        sock2 = MagicMock()
        sock2.getsockname.return_value = ("127.0.0.1", 50000)
        socket_factory.side_effect = [sock1, sock2]

        session = connect_tcp("example.invalid", 80, timeout=0.25)
        self.assertEqual(session.remote_endpoint, ("192.0.2.11", 80))
        sock1.close.assert_called_once_with()

    @patch("network.client.resolve_ipv4", return_value=("192.0.2.10", "192.0.2.11"))
    @patch("network.client.socket.socket")
    def test_tcp_connect_raises_connection_timeout_when_all_time_out(
        self, socket_factory, _resolve
    ):
        sock1 = MagicMock()
        sock1.connect.side_effect = socket.timeout
        sock2 = MagicMock()
        sock2.connect.side_effect = socket.timeout
        socket_factory.side_effect = [sock1, sock2]

        with self.assertRaises(ConnectionTimeout):
            connect_tcp("example.invalid", 80, timeout=0.25)

        sock1.close.assert_called_once_with()
        sock2.close.assert_called_once_with()


class UdpIntegrationTests(unittest.TestCase):
    def test_local_udp_client_and_listener_exchange_datagrams(self):
        with udp_listener("127.0.0.1", 0, timeout=1.0) as server:
            with connect_udp(
                "127.0.0.1", server.local_endpoint[1], timeout=1.0,
                source_address="127.0.0.1", source_port=0,
            ) as client:
                self.assertEqual(client.transport, "udp")
                client.send(b"one datagram\x00")
                data, source = server.receive_datagram()
                self.assertEqual(data, b"one datagram\x00")
                self.assertEqual(source, client.local_endpoint)
                server.send_datagram(b"reply datagram\xff", source)
                self.assertEqual(client.receive(), b"reply datagram\xff")

    def test_udp_receive_timeout_is_distinct(self):
        with udp_listener("127.0.0.1", 0, timeout=0.02) as listener:
            with connect_udp(
                "127.0.0.1", listener.local_endpoint[1], timeout=0.02
            ) as client:
                with self.assertRaises(ReceiveTimeout):
                    client.receive()

    def test_udp_listener_receive_timeout_is_distinct(self):
        with udp_listener("127.0.0.1", 0, timeout=0.02) as listener:
            with self.assertRaises(ReceiveTimeout):
                listener.receive_datagram()


class InteractiveBridgeTests(unittest.TestCase):
    def test_bridge_relays_raw_bytes_in_both_directions_and_handles_eof(self):
        local, peer = socket.socketpair()
        local.settimeout(1.0)
        session = NetworkSession(local, "tcp")
        input_read, input_write = os.pipe()
        input_stream = os.fdopen(input_read, "rb", buffering=0)
        os.write(input_write, b"stdin\x00bytes")
        os.close(input_write)
        output = BytesIO()
        peer_received: list[bytes] = []

        def remote_peer() -> None:
            chunks = []
            while True:
                chunk = peer.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
            peer_received.append(b"".join(chunks))
            peer.sendall(b"socket\xffbytes")
            peer.shutdown(socket.SHUT_WR)

        worker = threading.Thread(target=remote_peer)
        worker.start()
        try:
            interactive_bridge(
                session,
                timeout=1.0,
                stdin=input_stream,
                stdout=output,
                stderr=StringIO(),
            )
        finally:
            session.close()
            input_stream.close()
            peer.close()
            worker.join(timeout=2.0)

        self.assertFalse(worker.is_alive())
        self.assertEqual(peer_received, [b"stdin\x00bytes"])
        self.assertEqual(output.getvalue(), b"socket\xffbytes")

    def test_udp_client_bridge_sends_one_datagram_and_reads_reply_after_eof(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as remote:
            remote.bind(("127.0.0.1", 0))
            remote.settimeout(1.0)
            session = connect_udp(
                "127.0.0.1", remote.getsockname()[1], timeout=1.0
            )
            input_read, input_write = os.pipe()
            input_stream = os.fdopen(input_read, "rb", buffering=0)
            os.write(input_write, b"udp payload\x00")
            os.close(input_write)
            output = BytesIO()

            def reply() -> None:
                data, source = remote.recvfrom(4096)
                self.assertEqual(data, b"udp payload\x00")
                remote.sendto(b"udp reply\xff", source)

            worker = threading.Thread(target=reply)
            worker.start()
            try:
                interactive_bridge(
                    session,
                    timeout=1.0,
                    stdin=input_stream,
                    stdout=output,
                    stderr=StringIO(),
                )
            finally:
                session.close()
                input_stream.close()
                worker.join(timeout=2.0)

        self.assertFalse(worker.is_alive())
        self.assertEqual(output.getvalue(), b"udp reply\xff")

    def test_udp_client_bridge_handles_eof_after_response_received(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as remote:
            remote.bind(("127.0.0.1", 0))
            remote.settimeout(1.0)
            session = connect_udp(
                "127.0.0.1", remote.getsockname()[1], timeout=0.5
            )
            input_read, input_write = os.pipe()
            input_stream = os.fdopen(input_read, "rb", buffering=0)

            def reply() -> None:
                data, source = remote.recvfrom(4096)
                remote.sendto(b"udp reply", source)

            worker = threading.Thread(target=reply)
            worker.start()

            os.write(input_write, b"udp query")
            output = BytesIO()

            bridge = threading.Thread(
                target=interactive_bridge,
                args=(session, 0.5, input_stream, output, StringIO()),
            )
            bridge.start()

            worker.join(timeout=1.0)
            import time
            time.sleep(0.05)

            # User presses Ctrl+D after getting response
            os.close(input_write)
            bridge.join(timeout=1.0)

            try:
                self.assertFalse(bridge.is_alive())
                self.assertEqual(output.getvalue(), b"udp reply")
            finally:
                session.close()
                input_stream.close()

    def test_udp_client_bridge_handles_immediate_eof_without_sending(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as remote:
            remote.bind(("127.0.0.1", 0))
            session = connect_udp(
                "127.0.0.1", remote.getsockname()[1], timeout=0.2
            )
            input_read, input_write = os.pipe()
            input_stream = os.fdopen(input_read, "rb", buffering=0)
            os.close(input_write)
            output = BytesIO()
            try:
                interactive_bridge(
                    session, timeout=0.2, stdin=input_stream, stdout=output, stderr=StringIO()
                )
            finally:
                session.close()
                input_stream.close()

    def test_interactive_bridge_handles_broken_pipe_on_stdout(self):
        local, peer = socket.socketpair()
        local.settimeout(0.5)
        session = NetworkSession(local, "tcp")
        input_read, input_write = os.pipe()
        input_stream = os.fdopen(input_read, "rb", buffering=0)

        mock_stdout = MagicMock()
        mock_stdout.fileno.return_value = 1
        mock_stdout.write.side_effect = BrokenPipeError

        def send_data():
            peer.sendall(b"data that triggers broken pipe")

        worker = threading.Thread(target=send_data)
        worker.start()
        try:
            interactive_bridge(
                session, timeout=0.5, stdin=input_stream, stdout=mock_stdout, stderr=StringIO()
            )
        finally:
            session.close()
            os.close(input_write)
            input_stream.close()
            peer.close()
            worker.join(timeout=1.0)

    def test_interactive_bridge_unselectable_stream_raises_interactive_io_error(self):
        local, peer = socket.socketpair()
        session = NetworkSession(local, "tcp")
        try:
            with self.assertRaises(InteractiveIOError):
                interactive_bridge(session, timeout=1.0, stdin=BytesIO(b"data"))  # type: ignore[arg-type]
        finally:
            session.close()
            peer.close()

    def test_interactive_bridge_udp_listener_prints_peer_and_handles_replies(self):
        with udp_listener("127.0.0.1", 0, timeout=1.0) as server_session:
            server_port = server_session.local_endpoint[1]
            input_read, input_write = os.pipe()
            input_stream = os.fdopen(input_read, "rb", buffering=0)

            client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            client_sock.settimeout(1.0)

            output = BytesIO()
            stderr = StringIO()

            bridge_thread = threading.Thread(
                target=interactive_bridge,
                args=(server_session, 0.5, input_stream, output, stderr),
            )
            bridge_thread.start()

            # Client sends datagram first to set the reply peer
            client_sock.sendto(b"hello server", ("127.0.0.1", server_port))

            # Wait briefly for server to receive datagram
            import time
            time.sleep(0.05)

            # Now send reply through stdin
            os.write(input_write, b"reply to client\n")
            data, _ = client_sock.recvfrom(4096)
            self.assertEqual(data, b"reply to client\n")

            os.close(input_write)
            bridge_thread.join(timeout=1.0)
            client_sock.close()
            input_stream.close()

            self.assertEqual(output.getvalue(), b"hello server")
            self.assertIn("[UDP datagram from", stderr.getvalue())

    def test_interactive_bridge_udp_listener_typing_before_peer_raises_error(self):
        with udp_listener("127.0.0.1", 0, timeout=1.0) as server_session:
            input_read, input_write = os.pipe()
            input_stream = os.fdopen(input_read, "rb", buffering=0)
            os.write(input_write, b"early typing before peer exists\n")
            try:
                with self.assertRaises(PeerUnavailableError):
                    interactive_bridge(
                        server_session,
                        timeout=0.5,
                        stdin=input_stream,
                        stdout=BytesIO(),
                        stderr=StringIO(),
                    )
            finally:
                os.close(input_write)
                input_stream.close()


if __name__ == "__main__":
    unittest.main()
