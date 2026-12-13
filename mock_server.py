#!/usr/bin/env python3
"""Локальный эмулятор уязвимого CGI-сервера для безопасной демонстрации PoC."""

import re
from http.server import BaseHTTPRequestHandler, HTTPServer


class VulnerableCGIEmulator(BaseHTTPRequestHandler):
    def do_GET(self):
        body = "CGI status page\n"
        user_agent = self.headers.get("User-Agent", "")

        # Эмуляция поведения уязвимого Bash: функция + "хвост" команд
        match = re.match(r"^\(\)\s*\{[^}]*\}\s*;\s*(.*)", user_agent, re.DOTALL)
        if self.path.startswith("/cgi-bin/") and match:
            for part in match.group(1).split(";"):
                part = part.strip()
                if part == "echo":
                    body += "\n"
                elif part.startswith("echo "):
                    body += part[5:].strip() + "\n"  # эмулируем ТОЛЬКО echo

        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass  # тишина в консоли


if __name__ == "__main__":
    print("[*] Эмулятор уязвимого CGI запущен на http://127.0.0.1:8000")
    HTTPServer(("127.0.0.1", 8000), VulnerableCGIEmulator).serve_forever()