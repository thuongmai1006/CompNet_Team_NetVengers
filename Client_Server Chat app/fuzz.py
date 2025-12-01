#!/usr/bin/env python3
import socket
import threading

HOST = "127.0.0.1"
PORT = 5000

def spam():
    while True:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.connect((HOST, PORT))
            s.sendall(b"HELLO\n")
            s.close()
        except:
            pass

for _ in range(200):
    threading.Thread(target=spam, daemon=True).start()

input("Running flood. Press Enter to stop.\n")
