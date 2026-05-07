#!/usr/bin/env python3
import http.server, socketserver, socket, os

PORT = 8080
os.chdir(os.path.dirname(os.path.abspath(__file__)))

def get_local_ip():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(('10.255.255.255', 1))
            return s.getsockname()[0]
        except Exception:
            return '127.0.0.1'

ip = get_local_ip()
print(f"\n  Open on this computer : http://localhost:{PORT}/standalone.html")
print(f"  Open on Android (same WiFi): http://{ip}:{PORT}/standalone.html\n")
print("  Press Ctrl+C to stop.\n")

with socketserver.TCPServer(('', PORT), http.server.SimpleHTTPRequestHandler) as httpd:
    httpd.serve_forever()
