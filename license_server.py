#!/usr/bin/env python
"""
Servidor simple de licencias para AsterCut Studio.

Uso basico:
  python license_server.py serve --host 0.0.0.0 --port 8080
  python license_server.py generate --count 10
  python license_server.py list
  python license_server.py revoke ASTER-XXXX-XXXX-XXXX
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


DB_PATH = Path(os.environ.get("LICENSE_DB_PATH", Path(__file__).with_name("licencias.db")))
PRODUCT_NAME = "AsterCut Studio"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS licenses (
            license_key TEXT PRIMARY KEY,
            status TEXT NOT NULL DEFAULT 'new',
            machine TEXT,
            product TEXT NOT NULL DEFAULT 'AsterCut Studio',
            created_at TEXT NOT NULL,
            activated_at TEXT,
            last_check_at TEXT,
            notes TEXT
        )
        """
    )
    connection.commit()
    return connection


def make_license_key() -> str:
    parts = [secrets.token_hex(2).upper() for _ in range(4)]
    return "ASTER-" + "-".join(parts)


def generate_licenses(count: int, notes: str = "") -> list[str]:
    keys: list[str] = []
    with connect() as db:
        while len(keys) < count:
            key = make_license_key()
            try:
                db.execute(
                    """
                    INSERT INTO licenses (license_key, status, product, created_at, notes)
                    VALUES (?, 'new', ?, ?, ?)
                    """,
                    (key, PRODUCT_NAME, now_iso(), notes),
                )
                keys.append(key)
            except sqlite3.IntegrityError:
                continue
        db.commit()
    return keys


def verify_license(license_key: str, machine: str, product: str) -> dict[str, Any]:
    license_key = license_key.strip().upper()
    machine = machine.strip()
    product = product.strip() or PRODUCT_NAME

    if not license_key or not machine:
        return {"valid": False, "message": "Falta clave o identificador de maquina."}

    with connect() as db:
        row = db.execute(
            "SELECT * FROM licenses WHERE license_key = ?",
            (license_key,),
        ).fetchone()
        if row is None:
            return {"valid": False, "message": "La clave no existe."}
        if row["status"] == "revoked":
            return {"valid": False, "message": "La licencia fue revocada."}
        if row["product"] != product:
            return {"valid": False, "message": "La licencia no corresponde a este producto."}

        if row["machine"] in (None, ""):
            db.execute(
                """
                UPDATE licenses
                SET status = 'active', machine = ?, activated_at = ?, last_check_at = ?
                WHERE license_key = ?
                """,
                (machine, now_iso(), now_iso(), license_key),
            )
            db.commit()
            return {
                "valid": True,
                "message": "Licencia activada correctamente.",
                "license_key": license_key,
            }

        if row["machine"] == machine:
            db.execute(
                "UPDATE licenses SET last_check_at = ? WHERE license_key = ?",
                (now_iso(), license_key),
            )
            db.commit()
            return {
                "valid": True,
                "message": "Licencia activa.",
                "license_key": license_key,
            }

        return {
            "valid": False,
            "message": "Esta licencia ya fue activada en otra maquina.",
        }


class LicenseHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        if self.path != "/api/licencia/verificar":
            self.send_json(404, {"valid": False, "message": "Ruta no encontrada."})
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(content_length)
            payload = json.loads(body.decode("utf-8"))
        except (ValueError, json.JSONDecodeError):
            self.send_json(400, {"valid": False, "message": "Pedido invalido."})
            return

        result = verify_license(
            str(payload.get("license_key", "")),
            str(payload.get("machine", "")),
            str(payload.get("product", PRODUCT_NAME)),
        )
        self.send_json(200, result)

    def log_message(self, format: str, *args: object) -> None:
        print(f"[licencias] {self.address_string()} - {format % args}")

    def send_json(self, status: int, data: dict[str, Any]) -> None:
        response = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


def serve(host: str, port: int) -> None:
    connect().close()
    server = ThreadingHTTPServer((host, port), LicenseHandler)
    print(f"Servidor de licencias activo en http://{host}:{port}")
    print("Endpoint: /api/licencia/verificar")
    server.serve_forever()


def list_licenses() -> None:
    with connect() as db:
        rows = db.execute(
            """
            SELECT license_key, status, machine, created_at, activated_at, last_check_at
            FROM licenses
            ORDER BY created_at DESC
            """
        ).fetchall()
    if not rows:
        print("No hay licencias generadas.")
        return
    for row in rows:
        print(
            f"{row['license_key']} | {row['status']} | "
            f"maquina={row['machine'] or '-'} | creada={row['created_at']} | "
            f"activada={row['activated_at'] or '-'} | ultima={row['last_check_at'] or '-'}"
        )


def revoke_license(license_key: str) -> None:
    with connect() as db:
        cursor = db.execute(
            "UPDATE licenses SET status = 'revoked' WHERE license_key = ?",
            (license_key.strip().upper(),),
        )
        db.commit()
    print("Licencia revocada." if cursor.rowcount else "No se encontro esa licencia.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Servidor/generador de licencias AsterCut.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    serve_parser = subparsers.add_parser("serve", help="Inicia el servidor.")
    serve_parser.add_argument("--host", default=os.environ.get("HOST", "0.0.0.0"))
    serve_parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))

    generate_parser = subparsers.add_parser("generate", help="Genera claves nuevas.")
    generate_parser.add_argument("--count", type=int, default=1)
    generate_parser.add_argument("--notes", default="")

    subparsers.add_parser("list", help="Lista licencias.")

    revoke_parser = subparsers.add_parser("revoke", help="Revoca una licencia.")
    revoke_parser.add_argument("license_key")

    args = parser.parse_args()
    if args.command == "serve":
        serve(args.host, args.port)
    elif args.command == "generate":
        for key in generate_licenses(max(1, args.count), args.notes):
            print(key)
    elif args.command == "list":
        list_licenses()
    elif args.command == "revoke":
        revoke_license(args.license_key)


if __name__ == "__main__":
    main()
