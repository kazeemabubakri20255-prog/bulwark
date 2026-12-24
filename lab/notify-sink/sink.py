"""Stands in for ntfy/Discord/Telegram in the lab. GET /requests returns what was posted."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

received: list[dict] = []


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        received.append(
            {
                "path": self.path,
                "title": self.headers.get("Title", ""),
                "priority": self.headers.get("Priority", ""),
                "body": self.rfile.read(length).decode(errors="replace"),
            }
        )
        del received[:-500]
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        body = json.dumps(received).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
