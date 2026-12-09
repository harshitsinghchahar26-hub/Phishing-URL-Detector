const form = document.querySelector("#analysis-form");
const urlInput = document.querySelector("#url-input");
const submitButton = form.querySelector("button[type='submit']");
const formError = document.querySelector("#form-error");
const emptyState = document.querySelector("#empty-state");
const results = document.querySelector("#results");
const clearButton = document.querySelector("#clear-button");
const refreshDashboardButton = document.querySelector("#refresh-dashboard-button");
const dashboardStatus = document.querySelector("#dashboard-status");
const statTotal = document.querySelector("#stat-total");
const statSafe = document.querySelector("#stat-safe");
const statSuspicious = document.querySelector("#stat-suspicious");
const statPhishing = document.querySelector("#stat-phishing");
const averageScore = document.querySelector("#average-score");
const distributionBars = document.querySelector("#distribution-bars");
const recentList = document.querySelector("#recent-list");

const riskScore = document.querySelector("#risk-score");
const scoreLabel = document.querySelector("#score-label");
const riskMeterFill = document.querySelector("#risk-meter-fill");
const classification = document.querySelector("#classification");
const resultUrl = document.querySelector("#result-url");
const disclaimer = document.querySelector("#disclaimer");
const indicatorList = document.querySelector("#indicator-list");
const indicatorCount = document.querySelector("#indicator-count");
const detailsGrid = document.querySelector("#details-grid");
const recommendationList = document.querySelector("#recommendation-list");
const historyList = document.querySelector("#history-list");
const historyEmpty = document.querySelector("#history-empty");
const historyError = document.querySelector("#history-error");
const clearHistoryButton = document.querySelector("#clear-history-button");
const reportButton = document.querySelector("#report-button");
const reportModal = document.querySelector("#report-modal");
const closeReportButton = document.querySelector("#close-report-button");
const reportContent = document.querySelector("#report-content");
const copyReportButton = document.querySelector("#copy-report-button");
const downloadReportButton = document.querySelector("#download-report-button");
const reportFeedback = document.querySelector("#report-feedback");
let currentAnalysis = null;

const detailLabels = {
	scheme: "Scheme",
	hostname: "Domain",
	port: "Port",
	path: "Path",
	query_present: "Query parameters",
	subdomain_count: "Subdomains",
	dot_count: "Domain dots",
	hyphen_count: "Domain hyphens",
	special_character_count: "Special characters",
};
function renderStatistics(data) {
	statTotal.textContent = data.total_scans;
	statSafe.textContent = data.safe_count;
	statSuspicious.textContent = data.suspicious_count;
	statPhishing.textContent = data.phishing_count;
	averageScore.textContent = Number(data.average_risk_score || 0).toFixed(1);
	distributionBars.replaceChildren();
	const values = [["Safe", data.risk_distribution.safe, "safe"], ["Suspicious", data.risk_distribution.suspicious, "suspicious"], ["Phishing", data.risk_distribution.phishing, "phishing"]];
	const maximum = Math.max(...values.map((item) => item[1]), 1);
	values.forEach(([label, value, state]) => {
		const row = document.createElement("div");
		row.className = "distribution-row";
		const heading = document.createElement("div");
		heading.className = "distribution-label";
		heading.append(document.createTextNode(label));
		const count = document.createElement("strong");
		count.textContent = value;
		heading.append(count);
		const track = document.createElement("div");
		track.className = "distribution-track";
		const fill = document.createElement("span");
		fill.className = `distribution-fill ${state}`;
		fill.style.width = `${(value / maximum) * 100}%`;
		track.append(fill);
		row.append(heading, track);
		distributionBars.append(row);
	});
}

async function loadDashboard() {
	dashboardStatus.textContent = "Loading statistics...";
	dashboardStatus.className = "dashboard-status";
	try {
		const [statisticsResponse, historyResponse] = await Promise.all([
			fetch("/statistics", { headers: { Accept: "application/json" } }),
			fetch("/history", { headers: { Accept: "application/json" } }),
		]);
		const statistics = await statisticsResponse.json().catch(() => null);
		const historyData = await historyResponse.json().catch(() => null);
		if (!statisticsResponse.ok || !statistics || !statistics.risk_distribution || !historyResponse.ok || !historyData || !Array.isArray(historyData.history)) {
			throw new Error("Dashboard data could not be loaded.");
		}
		await renderStatistics(statistics);
		renderHistory(historyData.history);
		dashboardStatus.textContent = "Live from local SQLite history";
	} catch (_error) {
		dashboardStatus.textContent = "Unable to load security statistics.";
		dashboardStatus.className = "dashboard-status error";
	}
}

function setError(message) {
	formError.textContent = message;
	formError.hidden = !message;
}

function setLoading(isLoading) {
	submitButton.disabled = isLoading;
	submitButton.innerHTML = isLoading ? "<span aria-hidden='true'>...</span> Analyzing" : "<span aria-hidden='true'>&#x1F50D;</span> Analyze URL";
}

function makeIndicator(indicator, isSafe) {
	const item = document.createElement("li");
	item.className = `indicator-item${isSafe ? " safe" : ""} severity-${String(indicator.severity || "LOW").toLowerCase()}`;
	const content = document.createElement("div");
	content.className = "indicator-content";
	const title = document.createElement("strong");
	title.textContent = indicator.name || indicator.message || "Indicator";
	const meta = document.createElement("span");
	meta.className = "indicator-meta";
	meta.textContent = isSafe ? "GOOD · No risk contribution" : `${indicator.severity} · +${indicator.points} points`;
	const description = document.createElement("p");
	description.textContent = indicator.description || indicator.message || "";
	content.append(title, meta, description);
	const symbol = document.createElement("span");
	symbol.className = "indicator-symbol";
	symbol.setAttribute("aria-hidden", "true");
	symbol.textContent = isSafe ? "✓" : "!";
	item.append(symbol, content);
	return item;
}

function renderIndicators(data) {
	indicatorList.replaceChildren();
	const breakdown = Array.isArray(data.security_breakdown) ? data.security_breakdown : [];
	const safeBreakdown = Array.isArray(data.safe_breakdown) ? data.safe_breakdown : [];
	indicatorCount.textContent = data.detected_indicator_count ?? breakdown.length;
	breakdown.forEach((item) => indicatorList.append(makeIndicator(item, false)));
	safeBreakdown.forEach((item) => indicatorList.append(makeIndicator(item, true)));
	if (!indicatorList.children.length) {
		indicatorList.append(makeIndicator({ name: "No significant phishing indicators detected.", description: "The analyzer did not identify a configured risk characteristic in this URL.", severity: "LOW", points: 0 }, true));
	}
}

function renderDetails(info, normalizedUrl) {
	detailsGrid.replaceChildren();
	const details = { ...info, url_length: normalizedUrl.length };
	detailLabels.url_length = "URL length";
	Object.entries({ ...details, url_length: details.url_length }).forEach(([key, value]) => {
		if (!(key in detailLabels)) return;
		const item = document.createElement("div");
		item.className = "detail-item";
		const label = document.createElement("dt");
		label.textContent = detailLabels[key];
		const content = document.createElement("dd");
		content.textContent = typeof value === "boolean" ? (value ? "Yes" : "No") : (value ?? "Not specified");
		item.append(label, content);
		detailsGrid.append(item);
	});
}

function renderRecommendations(recommendations) {
	recommendationList.replaceChildren();
	recommendations.forEach((recommendation) => {
		const item = document.createElement("li");
		item.className = "recommendation-item";
		item.textContent = recommendation;
		recommendationList.append(item);
	});
}

function renderResults(data) {
	currentAnalysis = data;
	const state = data.classification.toLowerCase();
	results.className = `results ${state}`;
	results.hidden = false;
	emptyState.hidden = true;
	riskScore.textContent = data.risk_score;
	scoreLabel.textContent = `${data.risk_score} / 100`;
	riskMeterFill.style.width = `${data.risk_score}%`;
	classification.textContent = data.classification;
	resultUrl.textContent = data.original_url;
	disclaimer.textContent = data.disclaimer;
	renderIndicators(data);
	renderDetails(data.extracted_url_info, data.normalized_url);
	renderRecommendations(data.recommendations);
	results.scrollIntoView({ behavior: "smooth", block: "start" });
	reportButton.hidden = false;
}

function riskInterpretation(score) {
	if (score >= 60) return "High Risk";
	if (score >= 30) return "Moderate Risk";
	return "Low Risk";
}

function reportRecommendations(data) {
	if (data.classification === "SAFE") {
		return ["Verify the domain before entering sensitive information.", "Continue following normal browsing security practices.", ...data.recommendations];
	}
	if (data.classification === "PHISHING") {
		return ["Do not enter credentials or financial information.", "Do not download files and close the page.", "Verify the legitimate website through a trusted source.", "If credentials were already entered, change them through the legitimate website.", ...data.recommendations];
	}
	return ["Avoid entering passwords or payment information.", "Verify the domain independently.", "Do not download files from the URL.", "Consider closing the page if the source is unknown.", ...data.recommendations];
}

function addReportSection(title, content) {
	const section = document.createElement("section");
	section.className = "report-section";
	const heading = document.createElement("h3");
	heading.textContent = title;
	section.append(heading, content);
	reportContent.append(section);
}

function renderReport(data) {
	reportContent.replaceChildren();
	reportFeedback.textContent = "";
	const generatedAt = new Date().toLocaleString();
	const header = document.createElement("p");
	header.className = "report-generated";
	header.textContent = `Generated ${generatedAt} · Static local analysis`;
	reportContent.append(header);

	const summary = document.createElement("div");
	summary.className = `report-summary ${data.classification.toLowerCase()}`;
	const score = document.createElement("strong");
	score.textContent = `${data.risk_score} / 100`;
	const status = document.createElement("span");
	status.textContent = `${data.classification} · ${riskInterpretation(data.risk_score)}`;
	summary.append(score, status);
	addReportSection("Risk Summary", summary);

	const urlInfo = document.createElement("dl");
	urlInfo.className = "report-details";
	[["Submitted URL", data.original_url], ["Normalized URL", data.normalized_url], ["Domain", data.extracted_url_info.hostname], ["Path", data.extracted_url_info.path]].forEach(([label, value]) => {
		const term = document.createElement("dt");
		term.textContent = label;
		const definition = document.createElement("dd");
		definition.textContent = value || "Not specified";
		urlInfo.append(term, definition);
	});
	addReportSection("URL Information", urlInfo);

	const indicatorListReport = document.createElement("div");
	const indicators = [...(data.security_breakdown || []), ...(data.safe_breakdown || [])];
	indicators.forEach((indicator) => {
		const item = document.createElement("article");
		item.className = `report-indicator ${indicator.status === "GOOD" ? "good" : String(indicator.severity).toLowerCase()}`;
		const title = document.createElement("strong");
		title.textContent = indicator.name;
		const meta = document.createElement("span");
		meta.textContent = indicator.status === "GOOD" ? "GOOD · +0" : `${indicator.severity} · +${indicator.points}`;
		const explanation = document.createElement("p");
		explanation.textContent = indicator.description;
		item.append(title, meta, explanation);
		indicatorListReport.append(item);
	});
	if (!indicators.length) {
		const empty = document.createElement("p");
		empty.className = "report-muted";
		empty.textContent = "No significant phishing indicators were detected.";
		indicatorListReport.append(empty);
	}
	addReportSection("Security Indicators", indicatorListReport);

	const why = document.createElement("p");
	const riskIndicators = data.security_breakdown || [];
	why.textContent = riskIndicators.length ? `This URL received a ${riskInterpretation(data.risk_score).toLowerCase()} assessment because it contains ${riskIndicators.map((item) => item.name.toLowerCase()).join(", ")}. The score is calculated by the existing transparent URL rules.` : "This URL received a low-risk assessment because no significant configured phishing indicators were detected. A low score is not proof of legitimacy.";
	addReportSection("Why This Score?", why);

	const recommendations = document.createElement("ul");
	recommendations.className = "report-recommendations";
	reportRecommendations(data).forEach((recommendation) => {
		const item = document.createElement("li");
		item.textContent = recommendation;
		recommendations.append(item);
	});
	addReportSection("Security Recommendations", recommendations);

	const disclaimerText = document.createElement("p");
	disclaimerText.textContent = "PhishGuard performs static URL analysis. It does not visit, crawl, download, or contact the submitted URL. Results are based on URL characteristics and should not be treated as absolute proof of legitimacy or maliciousness.";
	addReportSection("Disclaimer", disclaimerText);
}

function openReport() {
	if (!currentAnalysis) return;
	renderReport(currentAnalysis);
	reportModal.hidden = false;
	closeReportButton.focus();
}

function closeReport() {
	reportModal.hidden = true;
	reportButton.focus();
}

function buildReportText(data) {
	const indicators = [...(data.security_breakdown || []), ...(data.safe_breakdown || [])];
	const indicatorText = indicators.length ? indicators.map((item, index) => `${index + 1}. [${item.severity}] ${item.name} (${item.status === "GOOD" ? "+0" : `+${item.points}`}): ${item.description}`).join("\n") : "No significant phishing indicators were detected.";
	const why = (data.security_breakdown || []).length ? `The URL received a ${riskInterpretation(data.risk_score).toLowerCase()} assessment because it contains ${(data.security_breakdown || []).map((item) => item.name.toLowerCase()).join(", ")}.` : "No significant configured phishing indicators were detected.";
	return `PHISHGUARD SECURITY THREAT REPORT\nPhishing URL Security Analysis\n\nGenerated: ${new Date().toLocaleString()}\nSubmitted URL: ${data.original_url}\nNormalized URL: ${data.normalized_url}\n\nRISK SUMMARY\nRisk Score: ${data.risk_score}/100\nClassification: ${data.classification}\nInterpretation: ${riskInterpretation(data.risk_score)}\n\nSECURITY INDICATORS\n${indicatorText}\n\nWHY THIS SCORE?\n${why}\n\nSECURITY RECOMMENDATIONS\n${reportRecommendations(data).map((item) => `- ${item}`).join("\n")}\n\nDISCLAIMER\nPhishGuard performs static URL analysis. It does not visit, crawl, download, or contact the submitted URL. Results are based on URL characteristics and should not be treated as absolute proof of legitimacy or maliciousness.`;
}

async function copyReport() {
	if (!currentAnalysis) return;
	try {
		await navigator.clipboard.writeText(buildReportText(currentAnalysis));
		reportFeedback.textContent = "Report copied to clipboard.";
	} catch (_error) {
		reportFeedback.textContent = "Clipboard access was unavailable. Use Download Report instead.";
	}
}

function downloadReport() {
	if (!currentAnalysis) return;
	const blob = new Blob([buildReportText(currentAnalysis)], { type: "text/plain;charset=utf-8" });
	const link = document.createElement("a");
	link.href = URL.createObjectURL(blob);
	link.download = "phishguard-threat-report.txt";
	link.click();
	setTimeout(() => URL.revokeObjectURL(link.href), 1000);
	reportFeedback.textContent = "Report downloaded.";
}

async function analyzeUrl(event) {
	event.preventDefault();
	setError("");
	const url = urlInput.value.trim();
	if (!url) {
		setError("Please enter a URL.");
		urlInput.focus();
		return;
	}
	if (url.length > 2048) {
		setError("URL is too long.");
		urlInput.focus();
		return;
	}

	setLoading(true);
	try {
		const response = await fetch("/analyze", {
			method: "POST",
			headers: { "Content-Type": "application/json", Accept: "application/json" },
			body: JSON.stringify({ url }),
		});
		const data = await response.json().catch(() => null);
		if (!response.ok) {
			throw new Error(data?.error || "The URL could not be analyzed.");
		}
		if (!data || typeof data.risk_score !== "number" || !data.classification) {
			throw new Error("The server returned an unexpected response.");
		}
		renderResults(data);
		await loadHistory();
		await loadDashboard();
	} catch (error) {
		const message = error instanceof TypeError ? "The analysis server is unavailable. Make sure Flask is running." : (error.message || "Please enter a valid URL.");
		setError(message || "The analysis could not be completed.");
	} finally {
		setLoading(false);
	}
}

function clearResults() {
	results.hidden = true;
	emptyState.hidden = false;
	setError("");
	urlInput.value = "";
	urlInput.focus();
}

function setHistoryError(message) {
	historyError.textContent = message;
	historyError.hidden = !message;
}

function formatTimestamp(timestamp) {
	const date = new Date(timestamp);
	if (Number.isNaN(date.getTime())) return "Unknown time";
	return new Intl.DateTimeFormat(undefined, {
		day: "2-digit",
		month: "short",
		year: "numeric",
		hour: "numeric",
		minute: "2-digit",
	}).format(date);
}

function renderHistory(records) {
	historyList.replaceChildren();
	historyEmpty.hidden = records.length > 0;
	clearHistoryButton.disabled = records.length === 0;
	records.forEach((record) => {
		const item = document.createElement("li");
		item.className = `history-item ${String(record.classification || "").toLowerCase()}`;
		const details = document.createElement("div");
		details.className = "history-item-details";
		const url = document.createElement("strong");
		url.textContent = record.url || "Unknown URL";
		const time = document.createElement("time");
		time.dateTime = record.timestamp || "";
		time.textContent = formatTimestamp(record.timestamp);
		details.append(url, time);
		const summary = document.createElement("div");
		summary.className = "history-summary";
		const status = document.createElement("span");
		status.className = "history-status";
		status.textContent = record.classification || "UNKNOWN";
		const score = document.createElement("span");
		score.textContent = `${record.risk_score}/100`;
		summary.append(status, score);
		item.append(details, summary);
		historyList.append(item);
	});
	renderRecentAnalyses(records.slice(0, 5));
}

function renderRecentAnalyses(records) {
	recentList.replaceChildren();
	if (!records.length) {
		const empty = document.createElement("p");
		empty.className = "recent-empty";
		empty.textContent = "No recent analyses.";
		recentList.append(empty);
		return;
	}
	records.forEach((record) => {
		const item = document.createElement("div");
		item.className = `recent-item ${String(record.classification || "").toLowerCase()}`;
		const url = document.createElement("strong");
		url.textContent = record.url || "Unknown URL";
		const meta = document.createElement("span");
		meta.textContent = `${record.classification || "UNKNOWN"} · ${record.risk_score}/100 · ${formatTimestamp(record.timestamp)}`;
		item.append(url, meta);
		recentList.append(item);
	});
}

async function loadHistory() {
	setHistoryError("");
	try {
		const response = await fetch("/history", { headers: { Accept: "application/json" } });
		const data = await response.json().catch(() => null);
		if (!response.ok || !data || !Array.isArray(data.history)) {
			throw new Error("History could not be loaded.");
		}
		renderHistory(data.history);
	} catch (_error) {
		setHistoryError("Analysis history is currently unavailable.");
	}
}

async function clearHistory() {
	if (!window.confirm("Clear all saved analysis history?")) return;
	clearHistoryButton.disabled = true;
	setHistoryError("");
	try {
		const response = await fetch("/history", { method: "DELETE", headers: { Accept: "application/json" } });
		const data = await response.json().catch(() => null);
		if (!response.ok || !data) throw new Error("History could not be cleared.");
		await loadDashboard();
	} catch (_error) {
		setHistoryError("Analysis history could not be cleared.");
		clearHistoryButton.disabled = false;
	}
}

form.addEventListener("submit", analyzeUrl);
clearButton.addEventListener("click", clearResults);
clearHistoryButton.addEventListener("click", clearHistory);
refreshDashboardButton.addEventListener("click", loadDashboard);
reportButton.addEventListener("click", openReport);
closeReportButton.addEventListener("click", closeReport);
copyReportButton.addEventListener("click", copyReport);
downloadReportButton.addEventListener("click", downloadReport);
reportModal.addEventListener("click", (event) => {
	if (event.target === reportModal) closeReport();
});
loadHistory();
loadDashboard();
