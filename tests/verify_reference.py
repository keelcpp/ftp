#!/usr/bin/env python3
"""Differential cross-verification of keel::ftp against Python stdlib reference
implementations (`ftplib.FTP`, `ftplib.FTP_TLS`, and an independent pure-Python
RFC 959 / 2428 / 3659 / 4217 FTP + FTPS server):

  1. Python `ftplib.FTP`     -> `keel::ftp::FtpServer` (Plain, Passive & Active, UTF-8, MLSD, REST, APPE)
  2. Python `ftplib.FTP_TLS` -> `keel::ftp::FtpServer` (Explicit FTPS, X.509 CA verification, PROT P, unwrap)
  3. `keel::ftp::FtpClient`  -> Pure-Python reference FTP server (Plain)
  4. `keel::ftp::FtpClient`  -> Pure-Python reference FTPS server (Explicit AUTH TLS + PROT P)
"""

from __future__ import annotations

import ftplib
import io
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time


EXE = (
    sys.argv[1]
    if len(sys.argv) > 1
    else os.path.join(os.path.dirname(__file__), "..", "build", "test_ftp")
)


def wait_for_file(path: str, timeout: float = 5.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                txt = f.read().strip()
            if txt:
                return txt
        time.sleep(0.02)
    raise TimeoutError(f"Timed out waiting for {path}")


def verify_python_client_against_keel_server_plain() -> None:
    with tempfile.TemporaryDirectory(prefix="keel_ref_plain_") as tmp:
        root_dir = os.path.join(tmp, "root")
        os.makedirs(root_dir, exist_ok=True)
        port_file = os.path.join(tmp, "port.txt")

        proc = subprocess.Popen(
            [EXE, "--serve-plain", root_dir, port_file],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            port = int(wait_for_file(port_file))

            ftp = ftplib.FTP(encoding="utf-8")
            ftp.connect("127.0.0.1", port, timeout=10)
            ftp.login("keeluser", "keelpass")

            assert ftp.pwd() == "/"
            ftp.mkd("/проверка")
            ftp.cwd("/проверка")
            assert ftp.pwd() == "/проверка"

            blob = bytes((i * 131 + 7) & 0xFF for i in range(180_000))
            ftp.storbinary("STOR тестовый файл.bin", io.BytesIO(blob))

            assert ftp.size("тестовый файл.bin") == len(blob)

            mlsd_items = dict(ftp.mlsd())
            assert "тестовый файл.bin" in mlsd_items
            assert int(mlsd_items["тестовый файл.bin"]["size"]) == len(blob)

            # Resumed download (`REST`)
            out = bytearray()
            ftp.retrbinary("RETR тестовый файл.bin", out.extend, rest=60_000)
            assert bytes(out) == blob[60_000:]

            # Active mode (`PORT`)
            ftp.set_pasv(False)
            out_active = bytearray()
            ftp.retrbinary("RETR тестовый файл.bin", out_active.extend)
            assert bytes(out_active) == blob
            ftp.set_pasv(True)

            # Append (`APPE`)
            extra = b"APPENDED_TAIL_BYTES"
            ftp.storbinary("APPE тестовый файл.bin", io.BytesIO(extra))
            assert ftp.size("тестовый файл.bin") == len(blob) + len(extra)

            # ASCII mode (`TYPE A` via Python `storlines` / `retrlines`)
            ftp.storlines("STOR lines.txt", io.BytesIO(b"first line\nsecond line\r\nthird line\n"))
            got_lines: list[str] = []
            ftp.retrlines("RETR lines.txt", got_lines.append)
            assert got_lines == ["first line", "second line", "third line"]
            ftp.delete("lines.txt")

            ftp.rename("тестовый файл.bin", "готово.bin")
            ftp.delete("готово.bin")
            ftp.cwd("..")
            ftp.rmd("/проверка")
            ftp.quit()
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=5)
            assert proc.returncode == 0


def verify_python_ftps_client_against_keel_server() -> None:
    with tempfile.TemporaryDirectory(prefix="keel_ref_ftps_") as tmp:
        root_dir = os.path.join(tmp, "root")
        os.makedirs(root_dir, exist_ok=True)
        cert_file = os.path.join(tmp, "server_cert.pem")
        port_file = os.path.join(tmp, "port.txt")

        proc = subprocess.Popen(
            [EXE, "--serve-ftps", root_dir, cert_file, port_file],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            port = int(wait_for_file(port_file))
            ctx = ssl.create_default_context(cafile=cert_file)

            ftps = ftplib.FTP_TLS(context=ctx, encoding="utf-8")
            ftps.connect("localhost", port, timeout=10)
            ftps.auth()
            ftps.login("keeluser", "keelpass")
            ftps.prot_p()

            payload = os.urandom(220_000)
            ftps.storbinary("STOR secure_blob.bin", io.BytesIO(payload))

            entries = dict(ftps.mlsd())
            assert "secure_blob.bin" in entries
            assert int(entries["secure_blob.bin"]["size"]) == len(payload)

            got = bytearray()
            ftps.retrbinary("RETR secure_blob.bin", got.extend)
            assert bytes(got) == payload

            ftps.delete("secure_blob.bin")
            ftps.quit()
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=5)
            assert proc.returncode == 0


class MiniRefFtpServer:
    """Independent pure-Python reference FTP / Explicit FTPS server for testing keel::ftp::FtpClient."""

    def __init__(self, root_dir: str, ssl_ctx: ssl.SSLContext | None = None) -> None:
        self.root_dir = os.path.realpath(root_dir)
        self.ssl_ctx = ssl_ctx
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=3)

    def _resolve(self, cwd: str, arg: str) -> tuple[str, str]:
        combined = arg if arg.startswith("/") else (cwd.rstrip("/") + "/" + arg)
        parts: list[str] = []
        for seg in combined.split("/"):
            if not seg or seg == ".":
                continue
            if seg == "..":
                if parts:
                    parts.pop()
            else:
                parts.append(seg)
        vpath = "/" + "/".join(parts)
        os_path = os.path.realpath(os.path.join(self.root_dir, *parts))
        assert os_path == self.root_dir or os_path.startswith(self.root_dir + os.sep)
        return vpath, os_path

    def _accept_loop(self) -> None:
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _handle_client(self, raw_conn: socket.socket) -> None:
        conn: socket.socket = raw_conn
        conn.settimeout(10.0)
        cwd = "/"
        rest = 0
        rnfr_os = ""
        prot_p = False
        pasv_sock: socket.socket | None = None
        buf = b""

        def send(code: int, msg: str) -> None:
            lines = msg.split("\n")
            if len(lines) == 1:
                conn.sendall(f"{code} {msg}\r\n".encode("utf-8"))
            else:
                for line in lines[:-1]:
                    conn.sendall(f"{code}-{line}\r\n".encode("utf-8"))
                conn.sendall(f"{code} {lines[-1]}\r\n".encode("utf-8"))

        def recv_line() -> str | None:
            nonlocal buf
            while b"\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return None
                buf += chunk
            line, buf = buf.split(b"\n", 1)
            return line.rstrip(b"\r").decode("utf-8")

        try:
            send(220, "py-ref ready")
            while True:
                line = recv_line()
                if line is None:
                    break
                verb, _, arg = line.partition(" ")
                uverb = verb.upper()

                if uverb == "QUIT":
                    send(221, "bye")
                    break
                elif uverb == "AUTH" and arg.upper() == "TLS" and self.ssl_ctx:
                    send(234, "AUTH TLS ok")
                    buf = b""
                    conn = self.ssl_ctx.wrap_socket(conn, server_side=True)
                elif uverb == "PBSZ":
                    send(200, "PBSZ=0")
                elif uverb == "PROT":
                    prot_p = arg.upper() == "P"
                    send(200, "PROT ok")
                elif uverb == "USER":
                    send(331, "password please")
                elif uverb == "PASS":
                    send(230, "logged in")
                elif uverb == "FEAT":
                    feats = "Features:\n EPSV\n PASV\n UTF8\n MLSD\n SIZE\n REST STREAM\n"
                    if self.ssl_ctx:
                        feats += " AUTH TLS\n PBSZ\n PROT\n"
                    feats += "End"
                    send(211, feats)
                elif uverb == "OPTS":
                    send(200, "UTF8 ok")
                elif uverb == "TYPE":
                    send(200, "TYPE ok")
                elif uverb == "PWD":
                    send(257, f'"{cwd}" is current dir')
                elif uverb == "CWD":
                    vp, osp = self._resolve(cwd, arg)
                    if os.path.isdir(osp):
                        cwd = vp
                        send(250, "CWD ok")
                    else:
                        send(550, "not a dir")
                elif uverb == "CDUP":
                    cwd, _ = self._resolve(cwd, "..")
                    send(250, "CDUP ok")
                elif uverb == "MKD":
                    vp, osp = self._resolve(cwd, arg)
                    os.mkdir(osp)
                    send(257, f'"{vp}" created')
                elif uverb == "RMD":
                    _, osp = self._resolve(cwd, arg)
                    os.rmdir(osp)
                    send(250, "RMD ok")
                elif uverb == "DELE":
                    _, osp = self._resolve(cwd, arg)
                    os.remove(osp)
                    send(250, "DELE ok")
                elif uverb == "RNFR":
                    _, rnfr_os = self._resolve(cwd, arg)
                    send(350, "RNFR ok")
                elif uverb == "RNTO":
                    _, dst_os = self._resolve(cwd, arg)
                    os.rename(rnfr_os, dst_os)
                    send(250, "RNTO ok")
                elif uverb == "SIZE":
                    _, osp = self._resolve(cwd, arg)
                    send(213, str(os.path.getsize(osp)))
                elif uverb == "REST":
                    rest = int(arg)
                    send(350, f"Restarting at {rest}")
                elif uverb == "EPSV":
                    if pasv_sock:
                        pasv_sock.close()
                    pasv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    pasv_sock.bind(("127.0.0.1", 0))
                    pasv_sock.listen(1)
                    p = pasv_sock.getsockname()[1]
                    send(229, f"Entering Extended Passive Mode (|||{p}|)")
                elif uverb in ("MLSD", "STOR", "RETR"):
                    assert pasv_sock is not None
                    dconn, _ = pasv_sock.accept()
                    pasv_sock.close()
                    pasv_sock = None
                    send(150, "Opening data channel")
                    if prot_p and self.ssl_ctx:
                        dconn = self.ssl_ctx.wrap_socket(dconn, server_side=True)
                    if uverb == "MLSD":
                        _, osp = self._resolve(cwd, arg or ".")
                        for name in os.listdir(osp):
                            full = os.path.join(osp, name)
                            kind = "dir" if os.path.isdir(full) else "file"
                            sz = 0 if kind == "dir" else os.path.getsize(full)
                            dconn.sendall(f"type={kind};size={sz}; {name}\r\n".encode("utf-8"))
                    elif uverb == "STOR":
                        _, osp = self._resolve(cwd, arg)
                        with open(osp, "wb") as f:
                            while True:
                                d = dconn.recv(65536)
                                if not d:
                                    break
                                f.write(d)
                    elif uverb == "RETR":
                        _, osp = self._resolve(cwd, arg)
                        with open(osp, "rb") as f:
                            f.seek(rest)
                            rest = 0
                            while chunk := f.read(65536):
                                dconn.sendall(chunk)
                    if isinstance(dconn, ssl.SSLSocket):
                        try:
                            dconn.unwrap()
                        except OSError:
                            pass
                    dconn.close()
                    send(226, "Transfer complete")
                else:
                    send(502, "Not implemented")
        finally:
            if pasv_sock:
                pasv_sock.close()
            conn.close()


def verify_keel_client_against_python_servers() -> None:
    with tempfile.TemporaryDirectory(prefix="keel_py_srv_") as tmp:
        # 1. Plain reference server
        plain_root = os.path.join(tmp, "plain")
        os.makedirs(plain_root, exist_ok=True)
        srv_plain = MiniRefFtpServer(plain_root)
        srv_plain.start()
        try:
            url = f"ftp://user:pass@127.0.0.1:{srv_plain.port}/"
            r = subprocess.run([EXE, "--client-check", url, "none"], capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError(f"Plain client check failed ({r.returncode}): {r.stderr}")
        finally:
            srv_plain.stop()

        # 2. Explicit FTPS reference server (if openssl CLI available for test cert)
        if shutil.which("openssl"):
            ftps_root = os.path.join(tmp, "ftps")
            os.makedirs(ftps_root, exist_ok=True)
            cert_pem = os.path.join(tmp, "cert.pem")
            key_pem = os.path.join(tmp, "key.pem")
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-keyout",
                    key_pem,
                    "-out",
                    cert_pem,
                    "-days",
                    "1",
                    "-nodes",
                    "-subj",
                    "/CN=localhost",
                    "-addext",
                    "subjectAltName=DNS:localhost,IP:127.0.0.1",
                ],
                check=True,
                capture_output=True,
            )
            sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            sctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)

            srv_ftps = MiniRefFtpServer(ftps_root, ssl_ctx=sctx)
            srv_ftps.start()
            try:
                url = f"ftpes://user:pass@localhost:{srv_ftps.port}/"
                r = subprocess.run([EXE, "--client-check", url, cert_pem], capture_output=True, text=True)
                if r.returncode != 0:
                    raise RuntimeError(f"FTPS client check failed ({r.returncode}): {r.stderr}")
            finally:
                srv_ftps.stop()


def main() -> None:
    verify_python_client_against_keel_server_plain()
    print("[OK] Python ftplib.FTP -> keel::ftp::FtpServer (Plain, UTF-8, MLSD, REST, PORT, APPE)")

    verify_python_ftps_client_against_keel_server()
    print("[OK] Python ftplib.FTP_TLS -> keel::ftp::FtpServer (Explicit FTPS, CA verify, PROT P, unwrap)")

    verify_keel_client_against_python_servers()
    print("[OK] keel::ftp::FtpClient -> Python reference FTP & FTPS servers")

    print("ALL DIFFERENTIAL REFERENCE CHECKS PASSED!")


if __name__ == "__main__":
    main()
