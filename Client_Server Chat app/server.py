#!/usr/bin/env python3
import logging
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(message)s")

import socket
import threading
import argparse
import time
import re
from collections import deque
from typing import Dict, Tuple

from network_stats import NetworkStats, StatsReporter

ENC = "utf-8"

# Clean and validate username
def sanitize_username(name: str) -> str:
    name = re.sub(r"[^a-zA-Z0-9_\-]", "", name)
    if not name:
        return None

    # reserved names
    if name.lower() in {"system", "server"}:
        return None

    return name[:20]


class ClientInfo:
    def __init__(self, conn, addr, username, room):
        self.conn = conn
        self.addr = addr
        self.username = username
        self.room = room
        self.msg_times = deque(maxlen=20)  # track message rate
        self.connected_at = time.time()
        self.stats = NetworkStats()  # Per-client statistics


class ChatServer:
    def __init__(self, host, port, stats_interval=60):
        self.host = host
        self.port = port

        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        self.clients: Dict[socket.socket, ClientInfo] = {}
        self.lock = threading.RLock()

        self.admin_password = "1234"  # demo only
        self.admins = {"admin"}
        self.active_admins = set()

        self.ip_connections = {}  # limit connections per IP
        
        # Network statistics
        self.server_stats = NetworkStats()
        self.stats_reporter = StatsReporter(self.server_stats, interval=stats_interval)

    # Check if user is admin
    def is_admin(self, username: str) -> bool:
        return username in self.admins

   
    def broadcast(self, room, msg, exclude=None, is_user_message=False):
        data = (msg + "\n").encode(ENC)
        with self.lock:
            for c, info in self.clients.items():
                if info.room == room and c is not exclude:
                    try:
                        c.sendall(data)
                        # Track statistics
                        info.stats.record_sent(len(data), is_user_message=is_user_message)
                        self.server_stats.record_sent(len(data), is_user_message=is_user_message)
                    except:
                        pass

    def system(self, room, text):
        self.broadcast(room, f"[system] {text}")

   
    def private_msg(self, to_username, text, from_user):
        data = f"[whisper from {from_user}] {text}\n".encode(ENC)
        with self.lock:
            for c, info in self.clients.items():
                if info.username == to_username:
                    try:
                        c.sendall(data)
                        # Track statistics for private messages
                        info.stats.record_sent(len(data), is_user_message=True)
                        self.server_stats.record_sent(len(data), is_user_message=True)
                        return True
                    except:
                        return False
        return False


    def list_users(self, room):
        with self.lock:
            return sorted([i.username for i in self.clients.values() if i.room == room])

    def print_final_stats(self):
        """Print final statistics on shutdown"""
        print("\n" + "="*50)
        print("FINAL SERVER STATISTICS")
        print("="*50)
        self.server_stats.print_stats()
        
        with self.lock:
            if self.clients:
                print("\nPER-CLIENT STATISTICS:")
                print("-"*50)
                for info in self.clients.values():
                    duration = time.time() - info.connected_at
                    print(f"\nUser: {info.username} (connected {duration/60:.1f} minutes)")
                    stats = info.stats.get_stats()
                    print(f"  Sent: {stats['bytes_sent']:,} bytes")
                    print(f"  Received: {stats['bytes_received']:,} bytes")
                    print(f"  Chat Messages Sent: {stats['user_messages_sent']}")
                    print(f"  Chat Messages Received: {stats['user_messages_received']}")

   
    def start(self):
        self.server.bind((self.host, self.port))
        self.server.listen(50)
        print(f"Chat server listening on {self.host}:{self.port}")
        
        # Start statistics reporter
        self.stats_reporter.start()

        try:
            while True:
                conn, addr = self.server.accept()
                threading.Thread(target=self.safe_handle,
                                 args=(conn, addr),
                                 daemon=True).start()
        except KeyboardInterrupt:
            print("\nShutting down server...")
            self.stats_reporter.stop()
            self.print_final_stats()
        finally:
            self.shutdown()

    # Prevent full crashes
    def safe_handle(self, conn, addr):
        try:
            self.handle_client(conn, addr)
        except Exception as e:
            logging.error(f"Client handler crashed: {e}")
            try:
                conn.close()
            except:
                pass

   
    def handle_client(self, conn, addr):
        conn.settimeout(300)

        # Safe line reader (protects against fuzzing)
        def recvline():
            data = bytearray()
            while True:
                try:
                    ch = conn.recv(1)
                except socket.timeout:
                    return "__TIMEOUT__"

                if not ch:
                    return ""

                if ch == b"\n":
                    try:
                        line = data.decode("utf-8").rstrip("\r")
                        # Track received bytes
                        byte_count = len(data) + 1
                        with self.lock:
                            if conn in self.clients:
                                self.clients[conn].stats.bytes_received += byte_count
                        self.server_stats.bytes_received += byte_count
                        return line
                    except UnicodeDecodeError:
                        return "__BAD_UTF8__"

                if len(data) > 2048:
                    return "__TOO_LONG__"

                data.extend(ch)

        ip = addr[0]

        # Basic per-IP limit
        self.ip_connections[ip] = self.ip_connections.get(ip, 0) + 1
        if self.ip_connections[ip] > 5:
            conn.sendall(b"Too many connections from your IP.\n")
            conn.close()
            self.ip_connections[ip] -= 1
            return

        try:
            conn.sendall(b"Enter username: ")
            username = recvline()
            if username in ("", "__TIMEOUT__"):
                conn.close()
                return

            if username in ("__BAD_UTF8__", "__TOO_LONG__"):
                conn.sendall(b"Invalid username.\n")
                conn.close()
                return

            username = sanitize_username(username)
            if not username:
                conn.sendall(b"Invalid username.\n")
                conn.close()
                return

            # Admin login
            if username == "admin":
                if "admin" in self.active_admins:
                    conn.sendall(b"Admin already logged in.\n")
                    conn.close()
                    return

                conn.sendall(b"Enter admin password: ")
                pw = recvline()
                if pw != self.admin_password:
                    conn.sendall(b"Incorrect password.\n")
                    conn.close()
                    return
                self.active_admins.add("admin")

            # Ensure unique usernames
            with self.lock:
                taken = {info.username for info in self.clients.values()}
                base = username
                n = 2
                while username in taken:
                    username = f"{base}{n}"
                    n += 1

            room = "lobby"
            logging.info(f"{addr} connected as {username}")

            with self.lock:
                self.clients[conn] = ClientInfo(conn, addr, username, room)

            welcome = f"Welcome, {username}! Type /help.\n".encode(ENC)
            conn.sendall(welcome)
            self.system(room, f"{username} joined")
            self.broadcast(room, f"[{username}] joined.", exclude=conn)

          
            while True:
                line = recvline()

                if line in ("__TIMEOUT__", "__BAD_UTF8__", "__TOO_LONG__", ""):
                    conn.sendall(b"[system] Disconnected.\n")
                    break

                line = line.strip()
                if len(line) > 512:
                    conn.sendall(b"[system] Message too long.\n")
                    continue

                info = self.clients.get(conn)
                now = time.time()
                info.msg_times.append(now)

                # Basic flood detection
                if len(info.msg_times) == 20 and now - info.msg_times[0] < 5:
                    conn.sendall(b"[system] Flooding.\n")
                    break

                # Check if it's a command
                is_command = line.startswith("/")
                
                # Only count non-command messages in statistics
                if not is_command:
                    with self.lock:
                        if conn in self.clients:
                            self.clients[conn].stats.messages_received += 1
                    self.server_stats.messages_received += 1
           
                if is_command:
                    parts = line.split(" ", 2)
                    cmd = parts[0]

                    if cmd == "/help":
                        help_text = (
                            b"/help\n"
                            b"/join ROOM\n"
                            b"/lobby\n"
                            b"/list\n"
                            b"/w USER MSG\n"
                            b"/stats\n"
                            b"/quit\n"
                            b"/shutdown (admin)\n"
                        )
                        conn.sendall(help_text)
                        # Commands don't count in statistics

                    elif cmd == "/stats":
                        # Show user their own statistics
                        with self.lock:
                            info = self.clients.get(conn)
                            duration = time.time() - info.connected_at
                        
                        stats_text = info.stats.get_stats_text(username=info.username, duration=duration)
                        data = stats_text.encode(ENC)
                        conn.sendall(data)
                        # Commands don't count in statistics

                    elif cmd == "/join" and len(parts) >= 2:
                        new_room = sanitize_username(parts[1])
                        if not new_room:
                            conn.sendall(b"Invalid room.\n")
                            continue
                        with self.lock:
                            old = info.room
                            if old != new_room:
                                self.system(old, f"{info.username} left")
                                info.room = new_room
                                conn.sendall(f"Joined {new_room}\n".encode(ENC))
                                self.system(new_room, f"{info.username} joined")

                    elif cmd == "/lobby":
                        with self.lock:
                            old = info.room
                            if old != "lobby":
                                self.system(old, f"{info.username} left")
                                info.room = "lobby"
                                conn.sendall(b"Joined lobby\n")
                                self.system("lobby", f"{info.username} joined")

                    elif cmd == "/list":
                        users = self.list_users(info.room)
                        msg = ("Users: " + ", ".join(users) + "\n").encode(ENC)
                        conn.sendall(msg)

                    elif cmd == "/w" and len(parts) >= 3:
                        target = sanitize_username(parts[1])
                        msg = parts[2]
                        with self.lock:
                            info = self.clients.get(conn)
                            # Whispers count as user messages
                            info.stats.user_messages_sent += 1
                        if not target or not self.private_msg(target, msg, info.username):
                            conn.sendall(b"User not found.\n")

                    elif cmd == "/quit":
                        break

                    elif cmd == "/shutdown":
                        if info.username != "admin":
                            conn.sendall(b"No permission.\n")
                        else:
                            conn.sendall(b"Shutting down...\n")
                            self.shutdown()
                            return
                    else:
                        conn.sendall(b"Unknown command.\n")

                else:
                    # Regular chat message
                    with self.lock:
                        info = self.clients.get(conn)
                        # Mark as user message sent
                        info.stats.user_messages_sent += 1
                    
                    logging.info(f"[{info.room}] {info.username}: {line}")
                    self.broadcast(info.room, f"[{info.username}] {line}", is_user_message=True)

        finally:
            # Cleanup
            with self.lock:
                info = self.clients.pop(conn, None)
                if info:
                    ip = info.addr[0]
                    self.ip_connections[ip] -= 1
                    if info.username == "admin":
                        self.active_admins.discard("admin")
                    duration = time.time() - info.connected_at
                    logging.info(f"{info.username} disconnected (connected for {duration/60:.1f} minutes)")
                    self.system(info.room, f"{info.username} disconnected")

            try:
                conn.close()
            except:
                pass

  
    def shutdown(self):
        with self.lock:
            for c in list(self.clients.keys()):
                try:
                    c.shutdown(socket.SHUT_RDWR)
                    c.close()
                except:
                    pass
        try:
            self.server.close()
        except:
            pass


def main():
    ap = argparse.ArgumentParser(description="Chat Server with Network Statistics")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--stats-interval", type=int, default=60,
                    help="Statistics reporting interval in seconds (default: 60)")
    args = ap.parse_args()

    ChatServer(args.host, args.port, stats_interval=args.stats_interval).start()


if __name__ == "__main__":
    main()