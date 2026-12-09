"""Small SQLite persistence layer for PhishGuard analysis history."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


DATABASE_PATH = Path(__file__).with_name("phishguard.db")
HISTORY_LIMIT = 20


def _connect() -> sqlite3.Connection:
	connection = sqlite3.connect(DATABASE_PATH)
	connection.row_factory = sqlite3.Row
	return connection


def initialize_database() -> None:
	"""Create the history table when the application starts."""
	DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
	with _connect() as connection:
		connection.execute(
			"""
			CREATE TABLE IF NOT EXISTS analysis_history (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				url TEXT NOT NULL,
				normalized_url TEXT NOT NULL,
				risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
				classification TEXT NOT NULL,
				timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
			)
			"""
		)
		columns = connection.execute("PRAGMA table_info(analysis_history)").fetchall()
		timestamp_column = next(column for column in columns if column["name"] == "timestamp")
		if timestamp_column["type"].upper() != "DATETIME" or timestamp_column["dflt_value"] != "CURRENT_TIMESTAMP":
			connection.execute("ALTER TABLE analysis_history RENAME TO analysis_history_legacy")
			connection.execute(
				"""
				CREATE TABLE analysis_history (
					id INTEGER PRIMARY KEY AUTOINCREMENT,
					url TEXT NOT NULL,
					normalized_url TEXT NOT NULL,
					risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
					classification TEXT NOT NULL,
					timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
				)
				"""
			)
			connection.execute(
				"""
				INSERT INTO analysis_history
				(id, url, normalized_url, risk_score, classification, timestamp)
				SELECT id, url, normalized_url, risk_score, classification, timestamp
				FROM analysis_history_legacy
				"""
			)
			connection.execute("DROP TABLE analysis_history_legacy")


def init_db() -> None:
	"""Backward-compatible alias used by tests and application setup."""
	initialize_database()


def save_analysis(
	url: str,
	normalized_url: str,
	risk_score: int,
	classification: str,
	timestamp: str | None = None,
) -> dict[str, Any]:
	"""Save one analysis and return the stored record."""
	if timestamp is None:
		timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")

	with _connect() as connection:
		cursor = connection.execute(
			"""
			INSERT INTO analysis_history
			(url, normalized_url, risk_score, classification, timestamp)
			VALUES (?, ?, ?, ?, ?)
			""",
			(url, normalized_url, risk_score, classification, timestamp),
		)
		record = connection.execute(
			"SELECT id, url, normalized_url, risk_score, classification, timestamp "
			"FROM analysis_history WHERE id = ?",
			(cursor.lastrowid,),
		).fetchone()
	return dict(record)


def get_history(limit: int = HISTORY_LIMIT) -> list[dict[str, Any]]:
	"""Return the newest history records first."""
	with _connect() as connection:
		records = connection.execute(
			"""
			SELECT id, url, normalized_url, risk_score, classification, timestamp
			FROM analysis_history
			ORDER BY id DESC
			LIMIT ?
			""",
			(limit,),
		).fetchall()
	return [dict(record) for record in records]

def get_statistics() -> dict[str, Any]:
	"""Return aggregate risk statistics from the existing history table."""
	with _connect() as connection:
		record = connection.execute(
			"""
			SELECT
				COUNT(*) AS total_scans,
				COALESCE(SUM(CASE WHEN classification = 'SAFE' THEN 1 ELSE 0 END), 0) AS safe_count,
				COALESCE(SUM(CASE WHEN classification = 'SUSPICIOUS' THEN 1 ELSE 0 END), 0) AS suspicious_count,
				COALESCE(SUM(CASE WHEN classification = 'PHISHING' THEN 1 ELSE 0 END), 0) AS phishing_count,
				COALESCE(AVG(risk_score), 0) AS average_risk_score
			FROM analysis_history
			"""
		).fetchone()
	return {
		"total_scans": record["total_scans"],
		"safe_count": record["safe_count"],
		"suspicious_count": record["suspicious_count"],
		"phishing_count": record["phishing_count"],
		"average_risk_score": round(record["average_risk_score"], 1),
		"risk_distribution": {
			"safe": record["safe_count"],
			"suspicious": record["suspicious_count"],
			"phishing": record["phishing_count"],
		},
	}


def clear_history() -> int:
	"""Delete all saved analyses and return the number removed."""
	with _connect() as connection:
		cursor = connection.execute("DELETE FROM analysis_history")
	return cursor.rowcount

