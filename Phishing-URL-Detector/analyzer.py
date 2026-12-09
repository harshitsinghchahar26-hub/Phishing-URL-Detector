"""Local, explainable analysis of URL strings.

This module deliberately contains no network or subprocess operations. It only
parses and scores the text supplied by the caller.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import SplitResult, unquote, urlsplit


MAX_URL_LENGTH = 2048
SUSPICIOUS_KEYWORDS = (
	"login",
	"verify",
	"verification",
	"secure",
	"account",
	"update",
	"password",
	"banking",
	"payment",
	"signin",
	"confirm",
	"wallet",
)
KNOWN_BRANDS = ("paypal", "microsoft", "google", "apple", "amazon", "netflix")
BRAND_SUBSTITUTIONS = {
	"paypal": {"paypa1"},
	"microsoft": {"micros0ft"},
	"google": {"g00gle"},
	"apple": {"app1e"},
	"amazon": {"amaz0n"},
}
TARGETING_TERMS = {"login", "signin", "verify", "verification", "account", "password", "credential", "security", "authentication"}
PAYMENT_TERMS = {"payment", "billing", "wallet", "banking"}
ALLOWED_SCHEMES = {"http", "https"}


class URLAnalysisError(ValueError):
	"""Raised when an input cannot be safely analyzed as a URL."""


def _indicator(message: str, points: int, evidence: str | None = None) -> dict[str, Any]:
	indicator = {"message": message, "points": points}
	if evidence:
		indicator["evidence"] = evidence
	return indicator


def _safe_indicator(message: str) -> dict[str, Any]:
	return {"message": message}


def _security_breakdown(message: str, points: int) -> dict[str, Any]:
	"""Explain an existing risk indicator without changing its score."""
	if message == "Does not use HTTPS":
		name, description, severity = "Missing HTTPS", "The URL does not use encrypted HTTPS communication.", "MEDIUM"
	elif message == "URL is unusually long":
		name, description, severity = "Unusually long URL", "Long URLs can hide suspicious paths, parameters, or encoded content.", "MEDIUM"
	elif message == "Domain contains many dots":
		name, description, severity = "Many domain segments", "The hostname contains more dot-separated segments than expected.", "MEDIUM"
	elif message == "Domain contains several hyphens":
		name, description, severity = "Several domain hyphens", "Multiple hyphens can make a domain resemble a lookalike or campaign URL.", "MEDIUM"
	elif message == "URL contains many special characters":
		name, description, severity = "Many special characters", "The URL contains an unusual number of special characters.", "MEDIUM"
	elif message == "Hostname is an IP address instead of a domain":
		name, description, severity = "IP address used as hostname", "The hostname is an IP address instead of a conventional domain name.", "HIGH"
	elif message == "URL contains an @ symbol":
		name, description, severity = "@ symbol detected", "An @ symbol can obscure which hostname the browser will actually use.", "CRITICAL"
	elif message == "Domain uses excessive subdomains":
		name, description, severity = "Excessive subdomains", "Several nested subdomains can obscure the real domain.", "MEDIUM"
	elif message.startswith("Contains suspicious keyword: "):
		keyword = message.split(": ", 1)[1]
		name, description, severity = f"Suspicious keyword: {keyword}", "The URL contains a term commonly associated with account access or credential requests.", "MEDIUM"
	elif message == "Contains suspicious URL encoding":
		name, description, severity = "Suspicious URL encoding", "Encoded characters may conceal separators or destinations in the visible URL.", "HIGH"
	elif message == "Domain structure contains suspicious patterns":
		name, description, severity = "Suspicious domain structure", "The domain uses a pattern associated with obfuscation or lookalike domains.", "HIGH"
	elif message.startswith("Domain may impersonate a known brand: "):
		brand = message.split(": ", 1)[1]
		if " (character substitution)" in brand:
			brand = brand.replace(" (character substitution)", "")
			name, description, severity = f"Possible brand impersonation: {brand}", "The hostname contains a numeric character substitution that resembles a known brand.", "HIGH"
		else:
			name, description, severity = f"Possible brand impersonation: {brand}", "A known brand name appears in an unexpected part of the domain.", "HIGH"
	elif message == "Suspicious subdomain structure":
		name, description, severity = "Suspicious subdomain structure", "Multiple nested subdomains contain security-related terms that may obscure the registered domain.", "MEDIUM"
	elif message.startswith("Brand-like path mismatch: "):
		brand = message.split(": ", 1)[1]
		name, description, severity = "Brand-like path mismatch", f"The URL path contains {brand}, but the domain does not match that brand.", "MEDIUM"
	elif message == "URL obfuscation":
		name, description, severity = "URL obfuscation", "Repeated encoded sequences may conceal meaningful path characters in the visible URL.", "HIGH"
	elif message == "Credential or payment targeting":
		name, description, severity = "Credential or payment targeting", "Several account, credential, or payment terms appear together in the URL.", "HIGH"
	elif message == "Multiple independent phishing signals":
		name, description, severity = "Multiple independent phishing signals", "Several different URL characteristics reinforce one another in this assessment.", "HIGH"
	elif message == "Hostname contains an unusually long numeric sequence":
		name, description, severity = "Long numeric hostname sequence", "The hostname contains an unusually long run of digits.", "MEDIUM"
	else:
		name, description, severity = message, "This URL characteristic contributed to the risk assessment.", "LOW"
	return {"name": name, "description": description, "severity": severity, "points": points, "status": "RISK"}


def _substituted_brand_matches(hostname: str) -> list[tuple[str, str]]:
	"""Return explicit, conservative brand substitution matches in hostname labels."""
	matches = []
	for label in hostname.split("."):
		candidates = [label, *label.split("-")]
		for brand, variants in BRAND_SUBSTITUTIONS.items():
			for candidate in candidates:
				if candidate in variants:
					matches.append((brand, candidate))
	return matches


def _safe_breakdown(message: str) -> dict[str, Any]:
	"""Explain a positive characteristic without implying a guarantee."""
	if message == "Uses HTTPS":
		name, description = "HTTPS detected", "The URL uses HTTPS, which supports encrypted communication."
	elif message == "Hostname uses a domain name":
		name, description = "Domain name detected", "The hostname uses a domain name rather than a raw IP address."
	else:
		name, description = message, message + "."
	return {"name": name, "description": description, "severity": "LOW", "points": 0, "status": "GOOD"}


def _normalise_url(value: str) -> tuple[str, str]:
	if not isinstance(value, str):
		raise URLAnalysisError("URL must be text.")

	original = value.strip()
	if not original:
		raise URLAnalysisError("URL cannot be empty.")
	if len(original) > MAX_URL_LENGTH:
		raise URLAnalysisError(
			f"URL is too long. The maximum length is {MAX_URL_LENGTH} characters."
		)
	if any(character.isspace() or character == "\x00" for character in original):
		raise URLAnalysisError("URL contains whitespace or invalid control characters.")

	scheme_match = re.match(r"^([a-z][a-z0-9+.-]*):", original, re.IGNORECASE)
	if scheme_match:
		scheme = scheme_match.group(1).lower()
		if scheme not in ALLOWED_SCHEMES:
			raise URLAnalysisError("Only http and https URLs are supported.")
		normalized = original
	else:
		normalized = f"https://{original}"

	parsed = urlsplit(normalized)
	try:
		hostname = parsed.hostname
	except ValueError as error:
		raise URLAnalysisError("URL contains an invalid hostname.") from error
	if not hostname or not parsed.netloc:
		raise URLAnalysisError("URL must contain a domain name.")
	return original, normalized


def _is_ip_address(hostname: str) -> bool:
	try:
		ipaddress.ip_address(hostname)
		return True
	except ValueError:
		return False


def _parse_url(normalized_url: str) -> SplitResult:
	parsed = urlsplit(normalized_url)
	try:
		hostname = parsed.hostname
		parsed.port
	except ValueError as error:
		raise URLAnalysisError("URL contains an invalid hostname or port.") from error
	if not hostname:
		raise URLAnalysisError("URL must contain a domain name.")
	return parsed


def _special_character_count(url: str) -> int:
	return sum(not character.isalnum() and character not in "/:?=&._-" for character in url)


def _score_url(original: str, normalized: str, parsed: SplitResult) -> dict[str, Any]:
	hostname = (parsed.hostname or "").lower().rstrip(".")
	labels = [label for label in hostname.split(".") if label]
	domain_dots = hostname.count(".")
	hyphen_count = hostname.count("-")
	special_count = _special_character_count(normalized)
	lowered_url = normalized.lower()
	decoded_url = unquote(lowered_url)

	score = 0
	indicators: list[dict[str, Any]] = []
	safe_indicators: list[dict[str, str]] = []

	if parsed.scheme == "https":
		safe_indicators.append(_safe_indicator("Uses HTTPS"))
	else:
		score += 15
		indicators.append(_indicator("Does not use HTTPS", 15))

	if len(normalized) > 120:
		score += 15
		indicators.append(_indicator("URL is unusually long", 15))
	else:
		safe_indicators.append(_safe_indicator("URL length is within the normal range"))

	if domain_dots >= 4:
		score += 10
		indicators.append(_indicator("Domain contains many dots", 10))
	else:
		safe_indicators.append(_safe_indicator(f"Domain contains {domain_dots} dot(s)"))

	if hyphen_count >= 3:
		score += 10
		indicators.append(_indicator("Domain contains several hyphens", 10))

	if special_count >= 4:
		score += 10
		indicators.append(_indicator("URL contains many special characters", 10))

	if _is_ip_address(hostname):
		score += 25
		indicators.append(_indicator("Hostname is an IP address instead of a domain", 25))
	else:
		safe_indicators.append(_safe_indicator("Hostname uses a domain name"))

	if "@" in normalized:
		score += 25
		indicators.append(_indicator("URL contains an @ symbol", 25))

	subdomain_count = max(0, len(labels) - 2)
	if subdomain_count >= 3:
		score += 15
		indicators.append(_indicator("Domain uses excessive subdomains", 15))
	subdomain_terms = sorted({term for label in labels[:-2] for term in TARGETING_TERMS if term in label})
	if subdomain_count >= 2 and len(subdomain_terms) >= 2:
		score += 10
		indicators.append(_indicator("Suspicious subdomain structure", 10, ", ".join(subdomain_terms)))

	found_keywords = sorted(
		{keyword for keyword in SUSPICIOUS_KEYWORDS if re.search(rf"\b{re.escape(keyword)}\b", decoded_url)}
	)
	for keyword in found_keywords[:3]:
		score += 5
		indicators.append(_indicator(f"Contains suspicious keyword: {keyword}", 5))
	if not found_keywords:
		safe_indicators.append(_safe_indicator("No configured suspicious keywords detected"))

	encoded_matches = re.findall(r"%(?![0-9a-fA-F]{2})|%(?:25|2e|2f|40|3a|3f)", lowered_url)
	if encoded_matches:
		score += 10
		indicators.append(_indicator("Contains suspicious URL encoding", 10))
	encoded_sequence_count = len(re.findall(r"%[0-9a-fA-F]{2}", parsed.path))
	if encoded_sequence_count >= 2 and not encoded_matches:
		score += 10
		indicators.append(_indicator("URL obfuscation", 10, f"{encoded_sequence_count} encoded sequences in path"))

	domain_without_tld = ".".join(labels[:-1]) if len(labels) > 1 else hostname
	if "xn--" in hostname or any(len(label) > 40 for label in labels):
		score += 15
		indicators.append(_indicator("Domain structure contains suspicious patterns", 15))

	brand_matches = [brand for brand in KNOWN_BRANDS if brand in domain_without_tld]
	if brand_matches and not _is_ip_address(hostname):
		main_domain = labels[-2] if len(labels) >= 2 else hostname
		if not any(brand == main_domain for brand in brand_matches):
			score += 20
			indicators.append(
				_indicator(
					f"Domain may impersonate a known brand: {brand_matches[0]}",
					20,
				)
			)

	substitution_matches = _substituted_brand_matches(hostname)
	for brand, variant in substitution_matches:
		score += 20
		indicators.append(_indicator(f"Domain may impersonate a known brand: {brand} (character substitution)", 20, variant))

	path_text = unquote(parsed.path.lower())
	main_domain = labels[-2] if len(labels) >= 2 else hostname
	path_brands = [brand for brand in KNOWN_BRANDS if re.search(rf"\b{re.escape(brand)}\b", path_text)]
	for brand in path_brands:
		if brand != main_domain and not any(match[0] == brand for match in substitution_matches):
			score += 10
			indicators.append(_indicator(f"Brand-like path mismatch: {brand}", 10, f"path contains {brand}"))

	targeting_found = sorted({term for term in TARGETING_TERMS if re.search(rf"\b{re.escape(term)}\b", decoded_url)})
	payment_found = sorted({term for term in PAYMENT_TERMS if re.search(rf"\b{re.escape(term)}\b", decoded_url)})
	if len(targeting_found) >= 3 or (len(targeting_found) >= 2 and payment_found):
		score += 10
		indicators.append(_indicator("Credential or payment targeting", 10, ", ".join(targeting_found + payment_found)))

	if re.search(r"\d{5,}", hostname):
		score += 10
		indicators.append(_indicator("Hostname contains an unusually long numeric sequence", 10))

	signal_categories = set()
	for item in indicators:
		message = item["message"]
		if message == "Does not use HTTPS":
			signal_categories.add("transport")
		elif message in {"Hostname is an IP address instead of a domain", "URL contains an @ symbol"}:
			signal_categories.add("host-obfuscation")
		elif "subdomain" in message.lower():
			signal_categories.add("subdomain")
		elif "keyword" in message.lower() or message == "Credential or payment targeting":
			signal_categories.add("targeting")
		elif "encoding" in message.lower() or message == "URL obfuscation":
			signal_categories.add("obfuscation")
		elif "brand" in message.lower() or "path mismatch" in message.lower():
			signal_categories.add("impersonation")
	if len(signal_categories) >= 4:
		score += 5
		indicators.append(_indicator("Multiple independent phishing signals", 5, f"{len(signal_categories)} categories"))

	final_score = max(0, min(100, score))
	if final_score >= 60:
		classification = "PHISHING"
	elif final_score >= 30:
		classification = "SUSPICIOUS"
	else:
		classification = "SAFE"

	recommendations = [
		"Do not enter passwords, payment details, or personal information unless you independently trust the site.",
		"Verify the domain through a trusted bookmark or another known source.",
	]
	if classification == "SAFE":
		recommendations.insert(0, "The URL has relatively few risk indicators, but this is not a security guarantee.")
	else:
		recommendations.insert(0, "Treat this URL cautiously and avoid opening it until its legitimacy is verified.")
	security_breakdown = [_security_breakdown(item["message"], item["points"]) for item in indicators]
	safe_breakdown = [_safe_breakdown(item["message"]) for item in safe_indicators]

	return {
		"risk_score": final_score,
		"classification": classification,
		"indicators": indicators,
		"safe_indicators": safe_indicators,
		"security_breakdown": security_breakdown,
		"safe_breakdown": safe_breakdown,
		"detected_indicator_count": len(security_breakdown),
		"recommendations": recommendations,
		"extracted_url_info": {
			"scheme": parsed.scheme,
			"hostname": hostname,
			"port": parsed.port,
			"path": parsed.path or "/",
			"query_present": bool(parsed.query),
			"fragment_present": bool(parsed.fragment),
			"dot_count": domain_dots,
			"hyphen_count": hyphen_count,
			"special_character_count": special_count,
			"subdomain_count": subdomain_count,
			"suspicious_keywords": found_keywords,
		},
	}


def analyze_url(url: str) -> dict[str, Any]:
	"""Analyze a URL string locally and return an explainable result."""
	original, normalized = _normalise_url(url)
	parsed = _parse_url(normalized)
	result = _score_url(original, normalized, parsed)
	result.update(
		{
			"original_url": original,
			"normalized_url": normalized,
			"disclaimer": (
				"This educational result is based on URL characteristics and is not a definitive security verdict."
			),
		}
	)
	return result

