"""The web server of the netns test: answers over TLS, git's own http-backend under /git/. It is
terminate.py's, and forge.py makes a forge of it. Standard library only."""

import hashlib
import http.server
import json
import os
import socketserver
import ssl
import subprocess
import threading

SERVER = "198.51.100.40"
BIG = 40 << 20


class Web(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60

    def log_message(self, *a):
        pass

    def pieces(self):
        if self.headers.get("Transfer-Encoding") == "chunked":
            while True:
                n = int(self.rfile.readline(), 16)
                if n == 0:
                    self.trailers = [t.decode().strip() for t in iter(self.rfile.readline, b"\r\n")]
                    return
                yield self.rfile.read(n)
                self.rfile.readline()
        left = int(self.headers.get("Content-Length") or 0)
        while left:
            b = self.rfile.read(min(left, 65536))
            if not b:
                return
            left -= len(b)
            yield b

    def answer(self, code, body, *headers):
        self.send_response(code)
        for k, v in headers + (("Content-Length", str(len(body))),):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do(self):
        path, _, query = self.path.partition("?")
        with open(self.server.dir + "/requests", "a") as f:
            f.write(json.dumps([self.command, self.path, self.headers.items()]) + "\n")
        if path.startswith("/git/"):
            return self.git(path[4:], query)
        if path == "/big":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for _ in range(BIG >> 16):
                self.wfile.write(b"10000\r\n" + b"x" * 65536 + b"\r\n")
            return self.wfile.write(b"0\r\n\r\n")
        if path == "/hop":
            return self.answer(200, b"x", ("Connection", "X-Hop"), ("X-Hop", "1"), ("Keep-Alive", "timeout=1"), ("X-End", "1"))
        if path == "/switch":
            self.send_response(101)
            self.send_header("Upgrade", "x")
            return self.end_headers()
        if path == "/redirect":
            return self.answer(302, b"", ("Location", "https://denied.example/x"))
        h, n = hashlib.sha256(), 0
        for b in self.pieces():
            h.update(b)
            n += len(b)
        self.answer(200, json.dumps({"method": self.command, "path": self.path, "bytes": n, "sha256": h.hexdigest(),
                                     "headers": dict(self.headers.items()), "trailers": getattr(self, "trailers", [])}).encode())

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do

    def git(self, path, query):
        env = {**os.environ, "GIT_PROJECT_ROOT": self.server.dir + "/repos", "GIT_HTTP_EXPORT_ALL": "1",
               "PATH_INFO": path, "QUERY_STRING": query, "REQUEST_METHOD": self.command, "REMOTE_USER": "x",
               "REMOTE_ADDR": "x", "CONTENT_TYPE": self.headers.get("Content-Type", ""),
               "HTTP_CONTENT_ENCODING": self.headers.get("Content-Encoding", ""),
               "GIT_PROTOCOL": self.headers.get("Git-Protocol", "")}
        if self.headers.get("Content-Length"):
            env["CONTENT_LENGTH"] = self.headers["Content-Length"]
        p = subprocess.Popen(["git", "http-backend"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

        def feed():
            try:
                for b in self.pieces():
                    p.stdin.write(b)
                p.stdin.close()
            except OSError:
                pass
        t = threading.Thread(target=feed)
        t.start()
        code, headers = 200, []
        for line in iter(p.stdout.readline, b"\r\n"):
            k, _, v = line.decode().strip().partition(": ")
            if k == "Status":
                code = int(v.split()[0])
            else:
                headers.append((k, v))
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for b in iter(lambda: p.stdout.read1(65536), b""):
            self.wfile.write(b"%x\r\n" % len(b) + b + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")
        t.join()
        p.wait()


def serve(d, handler=Web, address=(SERVER, 443), tls=True):
    good, bad = (ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER) for _ in range(2))
    if tls:
        good.load_cert_chain(d + "/server.pem", d + "/server.key")
        bad.load_cert_chain(d + "/bad.pem", d + "/bad.key")

    def by_name(s, sni, _):
        if sni == "badcert.example":
            s.context = bad
    good.sni_callback = by_name

    class Server(http.server.ThreadingHTTPServer):
        dir = d

        def server_bind(self):  # without asking DNS what this host is called
            socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address

        def get_request(self):
            s, a = self.socket.accept()
            return good.wrap_socket(s, server_side=True, do_handshake_on_connect=False) if tls else s, a

        def handle_error(self, *a):
            pass
    s = Server(address, handler)
    print("up", s.server_port, flush=True)
    s.serve_forever()
