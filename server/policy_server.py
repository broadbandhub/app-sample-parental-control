#!/usr/bin/env python3
"""A policy service for trying the app out. Not for production.

It serves each household's policy from a JSON file and prints the status
reports the app sends back:

    GET  /households/<id>/policy   the contents of <dir>/<id>.json
    POST /households/<id>/status   printed, answered 204

    python3 policy_server.py households --port 8080 --password s3cret

Edit a household's file and the app picks the change up at its next poll.
There is no TLS, one shared password at most, and no rate limiting.
"""
import argparse
import base64
import http.server
import pathlib
import re

ROUTE = re.compile(r"^/households/([A-Za-z0-9_-]{1,64})/(policy|status)$")


class Handler(http.server.BaseHTTPRequestHandler):
    def route(self, want):
        match = ROUTE.match(self.path)
        if not match or match.group(2) != want:
            self.send_error(404)
            return None
        if self.server.password:
            expected = "Basic " + base64.b64encode(f"{match.group(1)}:{self.server.password}".encode()).decode()
            if self.headers.get("Authorization") != expected:
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="policy"')
                self.send_header("Content-Length", "0")
                self.end_headers()
                return None
        return match.group(1)

    def do_GET(self):
        household = self.route("policy")
        if household is None:
            return
        try:
            body = (self.server.directory / f"{household}.json").read_bytes()
        except FileNotFoundError:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        household = self.route("status")
        if household is None:
            return
        length = min(int(self.headers.get("Content-Length", 0)), 65536)
        print(household, self.rfile.read(length).decode("utf-8", "replace"), flush=True)
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("directory", type=pathlib.Path)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--password", default="", help="if set, each household signs in as <id>:<password>")
    args = parser.parse_args()
    server = http.server.ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
    server.directory, server.password = args.directory, args.password
    server.serve_forever()


if __name__ == "__main__":
    main()
