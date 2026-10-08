"""Minimal HTTP stager: serve a directory on an OS-assigned port and write the
chosen port to a file so the caller can read it without parsing `ss`. Binding
port 0 lets the OS pick a free port, which avoids a TOCTOU collision when two
chains run concurrently. Request logging is suppressed so the implant fetch does
not land in the harness output log."""

import http.server
import os
import socketserver
import sys


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def main():
    serve_dir = sys.argv[1]
    port_file = sys.argv[2]
    os.chdir(serve_dir)
    with socketserver.TCPServer(("0.0.0.0", 0), QuietHandler) as httpd:
        with open(port_file, "w") as f:
            f.write(str(httpd.server_address[1]))
        httpd.serve_forever()


if __name__ == "__main__":
    main()
