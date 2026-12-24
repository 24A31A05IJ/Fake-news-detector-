
from pathlib import Path
import sys

from flask import Flask, jsonify, request
from werkzeug.exceptions import RequestEntityTooLarge

# Add the project root to Python's import path.
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from src.scam_detector import analyze_message
from backend.database import (
    init_db,
    save_analysis,
    get_history,
    get_stats
)

app = Flask(__name__)

# API configuration
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024  # 32 KB
app.config["JSON_SORT_KEYS"] = False

MAX_MESSAGE_LENGTH = 10000

# Initialize the SQLite database.
init_db()


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "project": "AI-ScamShield",
        "description": "AI-powered scam detection backend",
        "status": "running",
        "api_version": "1.0"
    })


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "healthy",
        "service": "AI-ScamShield API"
    }), 200


@app.route("/api/analyze", methods=["POST"])
def analyze():
    if not request.is_json:
        return jsonify({
            "error": "Content-Type must be application/json"
        }), 415

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "Invalid JSON request body"
        }), 400

    message = data.get("message")

    if not isinstance(message, str):
        return jsonify({
            "error": "The message field must be a string"
        }), 400

    message = message.strip()

    if not message:
        return jsonify({
            "error": "Message cannot be empty"
        }), 400

    if len(message) > MAX_MESSAGE_LENGTH:
        return jsonify({
            "error": "Message exceeds the 10000 character limit"
        }), 400

    try:
        result = analyze_message(message)

        analysis_id = save_analysis(result)

        return jsonify({
            "success": True,
            "analysis_id": analysis_id,
            "result": result
        }), 200

    except Exception:
        app.logger.exception("Message analysis failed")

        return jsonify({
            "error": "Unable to analyze the message"
        }), 500


@app.route("/api/history", methods=["GET"])
def history():
    try:
        limit = request.args.get("limit", default="20")

        try:
            limit = int(limit)
        except (TypeError, ValueError):
            return jsonify({
                "error": "Limit must be an integer"
            }), 400

        if not 1 <= limit <= 100:
            return jsonify({
                "error": "Limit must be between 1 and 100"
            }), 400

        records = get_history(limit)

        return jsonify({
            "success": True,
            "count": len(records),
            "history": records
        }), 200

    except Exception:
        app.logger.exception("History retrieval failed")

        return jsonify({
            "error": "Unable to retrieve analysis history"
        }), 500


@app.route("/api/stats", methods=["GET"])
def statistics():
    try:
        stats = get_stats()

        return jsonify({
            "success": True,
            "statistics": stats
        }), 200

    except Exception:
        app.logger.exception("Statistics retrieval failed")

        return jsonify({
            "error": "Unable to retrieve statistics"
        }), 500


@app.errorhandler(404)
def not_found(error):
    return jsonify({
        "error": "API endpoint not found"
    }), 404


@app.errorhandler(405)
def method_not_allowed(error):
    return jsonify({
        "error": "HTTP method not allowed"
    }), 405


@app.errorhandler(RequestEntityTooLarge)
def request_too_large(error):
    return jsonify({
        "error": "Request body is too large"
    }), 413


@app.errorhandler(500)
def internal_server_error(error):
    return jsonify({
        "error": "Internal server error"
    }), 500


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
