"""Flask entry point for the Phishing URL Detector backend."""

from __future__ import annotations

from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

from analyzer import MAX_URL_LENGTH, URLAnalysisError, analyze_url
from database import database


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
try:
	database.initialize_database()
	app.config["HISTORY_DATABASE_READY"] = True
except Exception:
	app.logger.exception("Could not initialize the analysis history database")
	app.config["HISTORY_DATABASE_READY"] = False


@app.after_request
def add_security_headers(response):
	"""Add browser protections without requiring inline scripts or styles."""
	response.headers["X-Content-Type-Options"] = "nosniff"
	response.headers["X-Frame-Options"] = "DENY"
	response.headers["Referrer-Policy"] = "no-referrer"
	response.headers["Content-Security-Policy"] = (
		"default-src 'self'; "
		"script-src 'self'; "
		"style-src 'self'; "
		"img-src 'self' data:; "
		"connect-src 'self'; "
		"font-src 'self'; "
		"base-uri 'self'; "
		"form-action 'self'; "
		"frame-ancestors 'none'"
	)
	return response


def _is_api_request() -> bool:
	return request.path in {"/analyze", "/api/analyze", "/history", "/statistics"}


def _json_error(message: str, status_code: int):
	return jsonify({"error": message}), status_code


@app.get("/")
def index():
	"""Render the application page."""
	return render_template("index.html")


@app.post("/api/analyze")
@app.post("/analyze")
def analyze():
	"""Analyze the URL supplied as JSON or form data."""
	payload = request.get_json(silent=True) or request.form
	url = payload.get("url") if payload else None
	if not isinstance(url, str):
		return _json_error("Please provide a valid URL in the 'url' field.", 400)
	if len(url) > MAX_URL_LENGTH:
		return _json_error(f"URL is too long. The maximum length is {MAX_URL_LENGTH} characters.", 400)

	try:
		result = analyze_url(url)
		try:
			database.save_analysis(
				result["original_url"],
				result["normalized_url"],
				result["risk_score"],
				result["classification"],
			)
			result["history_saved"] = True
		except Exception:
			app.logger.exception("Analysis succeeded, but history could not be saved")
			result["history_saved"] = False
			result["history_warning"] = "Analysis completed, but it could not be saved to history."
		return jsonify(result)
	except URLAnalysisError as error:
		message = str(error)
		if "too long" in message.lower():
			return _json_error(message, 400)
		return _json_error("Please provide a valid URL.", 400)
	except Exception:
		app.logger.exception("Unexpected error while analyzing URL")
		return jsonify({"error": "The URL could not be analyzed."}), 500


@app.get("/history")
def history():
	"""Return the most recent analysis records."""
	try:
		return jsonify({"history": database.get_history()})
	except Exception:
		app.logger.exception("Could not retrieve analysis history")
		return jsonify({"error": "Analysis history is temporarily unavailable."}), 500

@app.get("/statistics")
def statistics():
	"""Return aggregate statistics calculated from local analysis history."""
	try:
		return jsonify(database.get_statistics())
	except Exception:
		app.logger.exception("Could not retrieve analysis statistics")
		return jsonify({"error": "Security statistics are temporarily unavailable."}), 500

@app.delete("/history")
def delete_history():
	"""Clear all analysis history."""
	try:
		deleted = database.clear_history()
		return jsonify({"message": "Analysis history cleared.", "deleted": deleted})
	except Exception:
		app.logger.exception("Could not clear analysis history")
		return jsonify({"error": "Analysis history could not be cleared."}), 500


@app.errorhandler(413)
def request_too_large(_error):
	return _json_error("Request payload is too large.", 413)


@app.errorhandler(400)
def bad_request(_error):
	return _json_error("The request could not be understood.", 400) if _is_api_request() else ("Bad request", 400)


@app.errorhandler(404)
def not_found(_error):
	return _json_error("The requested endpoint was not found.", 404) if _is_api_request() else ("Not found", 404)


@app.errorhandler(500)
def internal_server_error(_error):
	app.logger.exception("Unexpected server error")
	return _json_error("An unexpected server error occurred.", 500) if _is_api_request() else ("Internal server error", 500)


@app.errorhandler(HTTPException)
def http_error(error):
	if error.code == 413:
		return _json_error("Request payload is too large.", 413)
	if _is_api_request():
		return _json_error("The request could not be completed.", error.code or 500)
	return error


if __name__ == "__main__":
	app.run(debug=False)

