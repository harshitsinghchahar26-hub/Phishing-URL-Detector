"""Unit tests for the local analyzer and Flask backend."""

import socket

import pytest

from analyzer import MAX_URL_LENGTH, URLAnalysisError, analyze_url
from app import app
from database import database


CLASSIFICATIONS = {"SAFE", "SUSPICIOUS", "PHISHING"}


def indicator_messages(result):
	return [indicator["message"] for indicator in result["indicators"]]


def assert_valid_result(result):
	assert 0 <= result["risk_score"] <= 100
	assert result["classification"] in CLASSIFICATIONS
	assert result["original_url"]
	assert result["normalized_url"]
	assert result["indicators"] or result["safe_indicators"]
	assert result["recommendations"]
	assert result["extracted_url_info"]["hostname"]


@pytest.mark.parametrize("value", ["", "   ", None, "not a url", "ftp://example.com"])
def test_invalid_urls_are_rejected(value):
	with pytest.raises(URLAnalysisError):
		analyze_url(value)


def test_normal_https_url_is_safe():
	result = analyze_url("https://example.com")

	assert_valid_result(result)
	assert result["classification"] == "SAFE"
	assert "Uses HTTPS" in [item["message"] for item in result["safe_indicators"]]


def test_http_url_reports_missing_https():
	result = analyze_url("http://example.com")

	assert_valid_result(result)
	assert "Does not use HTTPS" in indicator_messages(result)


def test_url_without_scheme_is_normalized():
	result = analyze_url("example.com")

	assert result["original_url"] == "example.com"
	assert result["normalized_url"] == "https://example.com"
	assert result["extracted_url_info"]["scheme"] == "https"


def test_ip_address_is_detected():
	result = analyze_url("http://192.168.1.10/login")

	assert "Hostname is an IP address instead of a domain" in indicator_messages(result)


def test_at_symbol_is_detected():
	result = analyze_url("https://trusted.example.com@evil.example.net/login")

	assert "URL contains an @ symbol" in indicator_messages(result)


def test_very_long_url_is_rejected():
	with pytest.raises(URLAnalysisError, match="too long"):
		analyze_url("https://example.com/" + "a" * MAX_URL_LENGTH)


def test_suspicious_keywords_are_reported():
	result = analyze_url("https://example.com/account/verify-password")
	messages = indicator_messages(result)

	assert "Contains suspicious keyword: account" in messages
	assert "Contains suspicious keyword: password" in messages
	assert "Contains suspicious keyword: verify" in messages


def test_excessive_subdomains_are_detected():
	result = analyze_url("https://one.two.three.example.com")

	assert "Domain uses excessive subdomains" in indicator_messages(result)
	assert result["extracted_url_info"]["subdomain_count"] == 3


def test_suspicious_special_characters_are_detected():
	result = analyze_url("https://example.com/path!$^|value")

	assert "URL contains many special characters" in indicator_messages(result)


def test_suspicious_encoding_is_detected():
	result = analyze_url("https://example.com/%2e%2f%40login")

	assert "Contains suspicious URL encoding" in indicator_messages(result)


def test_legitimate_url_has_expected_result_shape():
	result = analyze_url("https://www.google.com/search?q=python")

	assert_valid_result(result)
	assert result["classification"] in CLASSIFICATIONS
	assert result["disclaimer"].startswith("This educational result")
	assert result["security_breakdown"] == []
	assert result["detected_indicator_count"] == 0
	assert all(item["status"] == "GOOD" for item in result["safe_breakdown"])


def test_security_breakdown_explains_detected_indicators():
	result = analyze_url("http://192.0.2.1/login/verify/password")
	breakdown = result["security_breakdown"]

	assert result["detected_indicator_count"] == len(breakdown)
	assert breakdown
	assert all(item["name"] and item["description"] for item in breakdown)
	assert all(item["severity"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"} for item in breakdown)
	assert all(isinstance(item["points"], int) for item in breakdown)
	assert any(item["name"] == "IP address used as hostname" for item in breakdown)
	assert any(item["name"] == "Suspicious keyword: login" for item in breakdown)


def test_breakdown_points_match_existing_indicators():
	result = analyze_url("http://192.0.2.1/login")

	assert [item["points"] for item in result["security_breakdown"]] == [item["points"] for item in result["indicators"]]


def test_safe_breakdown_does_not_create_risk_indicators():
	result = analyze_url("https://example.com")

	assert result["security_breakdown"] == []
	assert all(item["points"] == 0 for item in result["safe_breakdown"])


def test_multiple_suspicious_indicators_raise_risk():
	result = analyze_url("http://paypa1-secure-login.com/verify-account")
	messages = indicator_messages(result)

	assert result["risk_score"] >= 30
	assert "Does not use HTTPS" in messages
	assert "Contains suspicious keyword: login" in messages
	assert "Contains suspicious keyword: account" in messages
	assert "Contains suspicious keyword: secure" in messages


def test_brand_character_substitution_is_detected():
	result = analyze_url("http://paypa1-example.com/verify")
	breakdown = result["security_breakdown"]

	assert any("brand" in item["name"].lower() for item in breakdown)
	assert any(item["points"] == 20 for item in breakdown)
	assert any("substitution" in item["description"].lower() for item in breakdown)


def test_suspicious_subdomain_structure_is_detected():
	result = analyze_url("http://login.security.verify.example.com/account")

	assert "Suspicious subdomain structure" in indicator_messages(result)
	assert result["extracted_url_info"]["subdomain_count"] == 3


def test_normal_subdomains_are_not_flagged_as_suspicious_structure():
	result = analyze_url("https://docs.example.com")

	assert "Suspicious subdomain structure" not in indicator_messages(result)
	assert result["classification"] == "SAFE"


def test_brand_like_path_mismatch_is_detected():
	result = analyze_url("http://example.com/paypal/login")

	assert any(message.startswith("Brand-like path mismatch: paypal") for message in indicator_messages(result))


def test_repeated_encoded_path_sequences_are_obfuscation():
	result = analyze_url("http://example.com/%6c%6f%67%69%6e")

	assert "URL obfuscation" in indicator_messages(result)
	assert any(item["name"] == "URL obfuscation" and item["severity"] == "HIGH" for item in result["security_breakdown"])


def test_credential_targeting_requires_context():
	weak = analyze_url("http://example.com/login")
	strong = analyze_url("http://example.com/account/verify/password/security")

	assert "Credential or payment targeting" not in indicator_messages(weak)
	assert "Credential or payment targeting" in indicator_messages(strong)


def test_multi_indicator_correlation_is_explainable():
	result = analyze_url("http://login.security.verify.example.com/account/%6c%6f%67%69%6e")

	assert "Multiple independent phishing signals" in indicator_messages(result)
	correlation = next(item for item in result["security_breakdown"] if item["name"] == "Multiple independent phishing signals")
	assert correlation["points"] == 5


def test_scores_are_bounded_and_deterministic():
	url = "http://secure-login-account-verify.example.com/account/verify/password/%6c%6f%67%69%6e"
	first = analyze_url(url)
	second = analyze_url(url)

	assert 0 <= first["risk_score"] <= 100
	assert first == second


@pytest.mark.parametrize(
	"url",
	[
		"https://www.google.com",
		"https://www.microsoft.com",
		"https://www.wikipedia.org",
		"https://www.github.com",
		"https://www.python.org",
		"https://www.apple.com",
	],
)
def test_legitimate_domains_remain_low_risk(url):
	result = analyze_url(url)

	assert result["classification"] == "SAFE"
	assert result["risk_score"] < 30


def test_analyzer_does_not_open_network_connections(monkeypatch):
	def fail_if_network_is_used(*_args, **_kwargs):
		raise AssertionError("The analyzer attempted a network connection")

	monkeypatch.setattr(socket.socket, "connect", fail_if_network_is_used)
	result = analyze_url("https://example.com/login")

	assert_valid_result(result)


@pytest.fixture()
def isolated_database(monkeypatch, tmp_path):
	database_path = tmp_path / "phishguard-test.db"
	monkeypatch.setattr(database, "DATABASE_PATH", database_path)
	database.initialize_database()
	return database_path


@pytest.fixture()
def client(isolated_database):
	app.config.update(TESTING=True)
	with app.test_client() as test_client:
		yield test_client


def test_get_root_returns_successful_response(client):
	response = client.get("/")

	assert response.status_code == 200


def test_post_analyze_returns_expected_fields(client):
	response = client.post("/analyze", json={"url": "https://example.com"})

	assert response.status_code == 200
	data = response.get_json()
	assert data["original_url"] == "https://example.com"
	assert data["normalized_url"] == "https://example.com"
	assert data["classification"] in CLASSIFICATIONS
	assert 0 <= data["risk_score"] <= 100
	assert "indicators" in data
	assert "recommendations" in data
	assert "security_breakdown" in data
	assert "safe_breakdown" in data
	assert isinstance(data["detected_indicator_count"], int)


def test_threat_report_data_preserves_score_classification_and_explanations(client):
	response = client.post("/analyze", json={"url": "http://192.0.2.1/login/verify"})
	data = response.get_json()

	assert response.status_code == 200
	assert data["risk_score"] == 50
	assert data["classification"] == "SUSPICIOUS"
	assert any(item["name"] == "IP address used as hostname" for item in data["security_breakdown"])
	assert all(item["description"] for item in data["security_breakdown"])
	assert data["recommendations"]


@pytest.mark.parametrize("payload", [{}, {"url": ""}, {"url": "not a url"}])
def test_post_analyze_handles_invalid_requests(client, payload):
	response = client.post("/analyze", json=payload)

	assert response.status_code == 400
	assert "error" in response.get_json()


def test_database_initialization(isolated_database):
	assert isolated_database.exists()
	with database._connect() as connection:
		table = connection.execute(
			"SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?",
			("analysis_history",),
		).fetchone()
		columns = connection.execute("PRAGMA table_info(analysis_history)").fetchall()
	assert table["name"] == "analysis_history"
	timestamp_column = next(column for column in columns if column["name"] == "timestamp")
	assert timestamp_column["type"] == "DATETIME"
	assert timestamp_column["dflt_value"] == "CURRENT_TIMESTAMP"


def test_save_analysis_returns_stored_record(isolated_database):
	record = database.save_analysis(
		"example.com",
		"https://example.com",
		0,
		"SAFE",
		timestamp="2026-09-13T16:15:00+00:00",
	)

	assert record["id"] == 1
	assert record["url"] == "example.com"
	assert record["normalized_url"] == "https://example.com"
	assert record["risk_score"] == 0
	assert record["classification"] == "SAFE"


def test_history_is_newest_first(isolated_database):
	database.save_analysis("first.com", "https://first.com", 0, "SAFE")
	database.save_analysis("second.com", "https://second.com", 40, "SUSPICIOUS")

	records = database.get_history()

	assert [record["url"] for record in records] == ["second.com", "first.com"]


def test_clear_history_removes_saved_records(isolated_database):
	database.save_analysis("example.com", "https://example.com", 0, "SAFE")

	assert database.clear_history() == 1
	assert database.get_history() == []


def test_history_api_returns_records(client):
	client.post("/analyze", json={"url": "https://example.com"})

	response = client.get("/history")

	assert response.status_code == 200
	data = response.get_json()
	assert len(data["history"]) == 1
	assert data["history"][0]["normalized_url"] == "https://example.com"


def test_successful_analyze_is_saved_to_history(client):
	response = client.post("/analyze", json={"url": "example.com"})
	assert response.status_code == 200

	history_response = client.get("/history")
	history = history_response.get_json()["history"]

	assert len(history) == 1
	assert history[0]["url"] == "example.com"
	assert history[0]["normalized_url"] == "https://example.com"


def test_delete_history_api_clears_records(client):
	client.post("/analyze", json={"url": "https://example.com"})

	response = client.delete("/history")

	assert response.status_code == 200
	assert response.get_json()["deleted"] == 1
	assert client.get("/history").get_json()["history"] == []


def test_statistics_api_is_zero_for_empty_database(client):
	response = client.get("/statistics")

	assert response.status_code == 200
	assert response.get_json() == {
		"total_scans": 0,
		"safe_count": 0,
		"suspicious_count": 0,
		"phishing_count": 0,
		"average_risk_score": 0,
		"risk_distribution": {"safe": 0, "suspicious": 0, "phishing": 0},
	}


def test_statistics_api_calculates_counts_average_and_distribution(client):
	database.save_analysis("safe.example", "https://safe.example", 10, "SAFE")
	database.save_analysis("second-safe.example", "https://second-safe.example", 20, "SAFE")
	database.save_analysis("review.example", "http://review.example", 45, "SUSPICIOUS")
	database.save_analysis("danger.example", "http://danger.example", 90, "PHISHING")

	response = client.get("/statistics")
	data = response.get_json()

	assert response.status_code == 200
	assert data["total_scans"] == 4
	assert data["safe_count"] == 2
	assert data["suspicious_count"] == 1
	assert data["phishing_count"] == 1
	assert data["average_risk_score"] == 41.2
	assert data["risk_distribution"] == {"safe": 2, "suspicious": 1, "phishing": 1}


def test_statistics_reset_after_history_is_cleared(client):
	database.save_analysis("danger.example", "http://danger.example", 90, "PHISHING")
	client.delete("/history")

	data = client.get("/statistics").get_json()

	assert data["total_scans"] == 0
	assert data["average_risk_score"] == 0
	assert data["risk_distribution"] == {"safe": 0, "suspicious": 0, "phishing": 0}


def test_statistics_route_only_accepts_get(client):
	assert client.post("/statistics").status_code == 405


@pytest.mark.parametrize("payload", [{"url": None}, {"url": 123}, {"url": []}])
def test_api_rejects_null_and_non_string_urls(client, payload):
	response = client.post("/analyze", json=payload)

	assert response.status_code == 400
	assert response.get_json() == {"error": "Please provide a valid URL in the 'url' field."}


def test_api_rejects_overly_long_url_before_analysis(client):
	response = client.post("/analyze", json={"url": "https://example.com/" + "a" * MAX_URL_LENGTH})

	assert response.status_code == 400
	assert "too long" in response.get_json()["error"]


def test_api_accepts_outer_whitespace_and_analyzes_trimmed_url(client):
	response = client.post("/analyze", json={"url": "  https://example.com  "})

	assert response.status_code == 200
	assert response.get_json()["original_url"] == "https://example.com"


def test_api_rejects_malformed_url_without_traceback(client):
	response = client.post("/analyze", json={"url": "not a valid url"})

	assert response.status_code == 400
	assert response.get_json() == {"error": "Please provide a valid URL."}
	assert "Traceback" not in response.get_data(as_text=True)


def test_oversized_request_returns_json_error(client):
	response = client.post(
		"/analyze",
		data="x" * (app.config["MAX_CONTENT_LENGTH"] + 1),
		content_type="application/json",
	)

	assert response.status_code == 413
	assert response.get_json() == {"error": "Request payload is too large."}


def test_unsupported_methods_are_rejected(client):
	assert client.get("/analyze").status_code == 405
	assert client.post("/history").status_code == 405
	assert client.get("/history", query_string={"sql": "DROP TABLE analysis_history"}).status_code == 200


def test_security_headers_are_present(client):
	response = client.get("/")

	assert response.status_code == 200
	assert response.headers["X-Content-Type-Options"] == "nosniff"
	assert response.headers["X-Frame-Options"] == "DENY"
	assert response.headers["Referrer-Policy"] == "no-referrer"
	assert "default-src 'self'" in response.headers["Content-Security-Policy"]
	assert "script-src 'self'" in response.headers["Content-Security-Policy"]


def test_valid_and_phishing_like_urls_still_analyze(client):
	valid_response = client.post("/analyze", json={"url": "https://example.com"})
	phishing_response = client.post(
		"/analyze",
		json={"url": "http://192.0.2.1/login/verify/password"},
	)

	assert valid_response.status_code == 200
	assert phishing_response.status_code == 200
	assert phishing_response.get_json()["classification"] in CLASSIFICATIONS
	assert phishing_response.get_json()["risk_score"] >= valid_response.get_json()["risk_score"]

