"""Make two kinds of test traffic on this PC only (127.0.0.1).

    python demo.py normal   ordinary web requests to a temporary local server
    python demo.py scan     TCP connect scan of local ports 1-1024

In the live monitor, pick the loopback adapter before starting capture.
"""
import socket
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"  # deliberately not configurable: never scan other machines


class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"hello " * 500
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def normal(requests=30):
    server = ThreadingHTTPServer((HOST, 0), Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(requests):
        opener.open(f"http://{HOST}:{server.server_port}/").read()
        time.sleep(0.3)
    server.shutdown()
    print(f"{requests} normal requests sent to port {server.server_port}")


def scan(ports=range(1, 1025)):
    found = []
    for port in ports:
        with socket.socket() as s:
            s.settimeout(0.05)  # closed ports on Windows retry; do not wait for them
            if s.connect_ex((HOST, port)) == 0:
                found.append(port)
    print(f"scanned {len(ports)} ports, open: {found}")


if __name__ == "__main__":
    modes = {"normal": normal, "scan": scan}
    if len(sys.argv) != 2 or sys.argv[1] not in modes:
        sys.exit(__doc__)
    modes[sys.argv[1]]()
