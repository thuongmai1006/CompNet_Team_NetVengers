#!/usr/bin/env python3
import socket
import threading
import argparse
import sys
import getpass

ENC = "utf-8"

def safe_decode(data):
    """Decode server data without crashing on invalid UTF-8."""
    try:
        return data.decode(ENC, errors="replace")
    except:
        return "<decode error>\n"

def receiver(sock):
    try:
        while True:
            data = sock.recv(4096)
            if not data:
                print("\n[Server disconnected]")
                break
            sys.stdout.write(safe_decode(data))
            sys.stdout.flush()
    except Exception as e:
        print(f"\n[Receiver error: {e}]")
    finally:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except:
            pass
        try:
            sock.close()
        except:
            pass
        print("\n[Connection closed]")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--username", "-u", default=None)
    args = parser.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        sock.connect((args.host, args.port))
    except Exception as e:
        print(f"Connection failed: {e}")
        sys.exit(1)

  
    greeting = safe_decode(sock.recv(1024))
    if args.username:
        username = args.username
    else:
        username = input(greeting)

    sock.sendall((username + "\n").encode(ENC))

  
    response = safe_decode(sock.recv(1024))

    if "password" in response.lower():
   
        pw1 = getpass.getpass(response)

        sock.sendall((pw1 + "\n").encode(ENC))

     
        maybe_confirm = safe_decode(sock.recv(1024))

        if "confirm" in maybe_confirm.lower():
            pw2 = getpass.getpass(maybe_confirm)
            sock.sendall((pw2 + "\n").encode(ENC))
        else:
           
            sys.stdout.write(maybe_confirm)
            sys.stdout.flush()
    else:
     
        sys.stdout.write(response)
        sys.stdout.flush()

  
    threading.Thread(target=receiver, args=(sock,), daemon=True).start()

    print("Connected. Type messages.")

    try:
        while True:
            line = sys.stdin.readline()
            if not line:
                break

            sock.sendall(line.encode(ENC, errors="replace"))

            if line.strip().lower() == "/quit":
                break
    except KeyboardInterrupt:
        print("\nInterrupted.")
    finally:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except:
            pass
        try:
            sock.close()
        except:
            pass

if __name__ == "__main__":
    main()
