"""Flask REST API backend for SafeLink – Smart Phishing Detector."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException

from database import check_health, clear_history, get_history, init_db, save_scan
from scanner import analyze_url

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = BASE_DIR / "safelink.db"
ALLOWED_FRONTEND_ASSETS = frozenset({"styles.css", "analyzer.js", "app.js"})

CSP_POLICY = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
])


def create_app(test_config: dict | None = None) -> Flask:
    """Create and configure the SafeLink Flask application."""
    app = Flask(__name__, static_folder=None)
    app.config.from_mapping(
        DATABASE=os.environ.get("SAFELINK_DB_PATH", str(DEFAULT_DB_PATH)),
        MAX_CONTENT_LENGTH=16 * 1024,
        JSON_SORT_KEYS=False,
    )
    if test_config:
        app.config.update(test_config)

    init_db(app.config["DATABASE"])

    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = CSP_POLICY
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def index():
        return send_from_directory(BASE_DIR, "index.html")

    @app.get("/<path:filename>")
    def frontend_assets(filename: str):
        if filename not in ALLOWED_FRONTEND_ASSETS:
            return jsonify({"ok": False, "error": "Resource not found."}), 404
        return send_from_directory(BASE_DIR, filename)

    @app.get("/api/health")
    def api_health():
        try:
            stored_scans = check_health(app.config["DATABASE"])
        except Exception:
            return jsonify({
                "ok": False,
                "status": "degraded",
                "service": "SafeLink REST API",
                "database": {"status": "unavailable", "engine": "sqlite3"},
                "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }), 503

        return jsonify({
            "ok": True,
            "status": "ok",
            "service": "SafeLink REST API",
            "version": "1.0.0",
            "database": {
                "status": "connected",
                "engine": "sqlite3",
                "storedScans": stored_scans,
            },
            "analysisCapabilities": {
                "heuristicEngine": True,
                "heuristicChecks": 12,
                "verifiedPhishingIntelligence": False,
                "activeUrlFetching": False,
                "note": (
                    "Performs zero-click local heuristic analysis only; never opens submitted URLs "
                    "and does not query external threat-intelligence feeds."
                ),
            },
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }), 200

    @app.post("/api/scan")
    def api_scan():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({
                "ok": False,
                "error": "Request body must be valid JSON containing a 'url' field.",
            }), 400

        if "url" not in payload:
            return jsonify({
                "ok": False,
                "error": "Missing required 'url' field.",
            }), 400

        result = analyze_url(payload["url"])
        if not result.get("ok"):
            return jsonify(result), 400

        saved_report = save_scan(app.config["DATABASE"], result)
        return jsonify(saved_report), 200

    @app.get("/api/history")
    def api_get_history():
        raw_limit = request.args.get("limit", default="50")
        try:
            limit = int(raw_limit)
        except ValueError:
            return jsonify({
                "ok": False,
                "error": "Query parameter 'limit' must be an integer between 1 and 100.",
            }), 400

        if not (1 <= limit <= 100):
            return jsonify({
                "ok": False,
                "error": "Query parameter 'limit' must be between 1 and 100.",
            }), 400

        items = get_history(app.config["DATABASE"], limit=limit)
        return jsonify({
            "ok": True,
            "count": len(items),
            "analysisType": "heuristic",
            "verifiedIntelligence": False,
            "history": items,
        }), 200

    @app.delete("/api/history")
    def api_clear_history():
        deleted_count = clear_history(app.config["DATABASE"])
        return jsonify({
            "ok": True,
            "deletedCount": deleted_count,
            "message": "Scan history cleared.",
        }), 200

    @app.errorhandler(413)
    def handle_payload_too_large(_err):
        return jsonify({
            "ok": False,
            "error": "Request payload exceeds the 16 KB limit.",
        }), 413

    @app.errorhandler(404)
    def handle_not_found(_err):
        return jsonify({
            "ok": False,
            "error": "Endpoint or resource not found.",
        }), 404

    @app.errorhandler(405)
    def handle_method_not_allowed(_err):
        return jsonify({
            "ok": False,
            "error": "HTTP method not allowed for this endpoint.",
        }), 405

    @app.errorhandler(Exception)
    def handle_unexpected_error(err):
        if isinstance(err, HTTPException):
            return jsonify({"ok": False, "error": err.description}), err.code or 500
        app.logger.exception("Unhandled error while processing request")
        return jsonify({
            "ok": False,
            "error": "An internal server error occurred.",
        }), 500

    return app


app = create_app()

if __name__ == "__main__":
    host = os.environ.get("SAFELINK_HOST", "127.0.0.1")
    port = int(os.environ.get("SAFELINK_PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host=host, port=port, debug=debug)
