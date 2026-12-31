# Reconstructed from the December 28, 2026 lesson conversation.
# Line breaks and indentation were restored. For learning only.
import json
import os
import socket
import subprocess
import threading
import time

FILE = "settings.json"
DEFAULT = {
    "pin": "1234",
    "apps": ["msedge.exe", "firefox.exe", "notepad.exe", "mspaint.exe"],
    "sites": ["grok.com", "x.ai", "wikipedia.org", "wikimedia.org", "example.com"],
}


def load():
    if os.path.exists(FILE):
        with open(FILE, "r") as f:
            return json.load(f)
    save(DEFAULT)
    return dict(DEFAULT)


def save(cfg):
    with open(FILE, "w") as f:
        json.dump(cfg, f, indent=2)


def pipe(a, b):
    try:
        while True:
            chunk = a.recv(4096)
            if not chunk:
                break
            b.sendall(chunk)
    except Exception:
        pass
    a.close()
    b.close()


def handle(client, sites):
    try:
        data = client.recv(4096)
        first = data.decode("utf-8", errors="ignore").split("\n")[0]
        parts = first.split()
        if len(parts) < 2:
            client.close()
            return
        method, target = parts[0], parts[1]
        if method == "CONNECT":
            host = target.split(":")[0]
            port = int(target.split(":")[1])
        else:
            host = target.split("/")[2].split(":")[0]
            port = 80
        if any(s in host.lower() for s in sites):
            print("ALLOWED:", host)
            remote = socket.create_connection((host, port))
            if method == "CONNECT":
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            else:
                remote.sendall(data)
            threading.Thread(target=pipe, args=(client, remote), daemon=True).start()
            pipe(remote, client)
        else:
            print("BLOCKED:", host)
            client.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\nBlocked by Parent Control!")
            client.close()
    except Exception:
        client.close()


def watch(apps):
    while True:
        running = subprocess.check_output("tasklist", text=True, creationflags=0x08000000).lower()
        for app in apps:
            if app in running:
                subprocess.run("taskkill /f /im " + app, creationflags=0x08000000)
                print("BLOCKED APP:", app)
        time.sleep(2)


cfg = load()
while True:
    print("\n=== PARENTAL CONTROL ===")
    print("1. Start Protection (Apps + Web Filter)")
    print("2. Parent Settings (PIN Required)")
    choice = input("Choose 1 or 2: ")
    if choice == "1":
        threading.Thread(target=watch, args=(cfg["apps"],), daemon=True).start()
        server = socket.socket()
        server.bind(("127.0.0.1", 8080))
        server.listen(50)
        print("App Blocker active:", cfg["apps"])
        print("Web Filter active on 127.0.0.1:8080 Allowed:", cfg["sites"])
        while True:
            client, addr = server.accept()
            threading.Thread(target=handle, args=(client, cfg["sites"]), daemon=True).start()
    elif choice == "2":
        if input("Enter Parent PIN: ") != cfg["pin"]:
            print("Wrong PIN! Access denied.")
            continue
        print("\nBlocked apps:", cfg["apps"])
        print("Allowed sites:", cfg["sites"])
        print("a. Allow or block an app")
        print("b. Add or remove an allowed website")
        print("c. Change Parent PIN")
        sub = input("Choose a, b, or c: ").lower()
        if sub == "a":
            app = input("App name (e.g. notepad.exe): ").lower().strip()
            if app:
                if app in cfg["apps"]:
                    cfg["apps"].remove(app)
                    print("Allowed app:", app)
                else:
                    cfg["apps"].append(app)
                    print("Blocked app:", app)
                save(cfg)
        elif sub == "b":
            site = input("Website (e.g. youtube.com): ").lower().strip()
            if site:
                if site in cfg["sites"]:
                    cfg["sites"].remove(site)
                    print("Removed site:", site)
                else:
                    cfg["sites"].append(site)
                    print("Allowed site:", site)
                save(cfg)
        elif sub == "c":
            newpin = input("Enter new PIN: ").strip()
            if newpin:
                cfg["pin"] = newpin
                save(cfg)
                print("PIN updated and saved!")
