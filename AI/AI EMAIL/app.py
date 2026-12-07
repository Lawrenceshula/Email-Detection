import os
import sys
import csv
import threading
import logging
import pickle
import numpy as np
import json
import sqlite3
import click
from collections import defaultdict, deque
from typing import Optional, Dict, List
from datetime import datetime, timedelta
import re
import warnings
import time
import imaplib
import email
from email.header import decode_header

warnings.filterwarnings("ignore")

from flask import Flask, jsonify, request, render_template, send_from_directory
from flask_cors import CORS

from sklearn.ensemble import (
    IsolationForest,
    RandomForestClassifier,
    GradientBoostingClassifier,
)
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
)

import nltk
from nltk.sentiment import SentimentIntensityAnalyzer

for resource in ["punkt", "stopwords", "vader_lexicon"]:
    try:
        if resource == "punkt":
            nltk.data.find("tokenizers/punkt")
        elif resource == "stopwords":
            nltk.data.find("corpora/stopwords")
        else:
            nltk.data.find("sentiment/vader_lexicon")
    except LookupError:
        nltk.download(resource, quiet=True)

# ================================================================
# CONFIGURATION
# ================================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "instance", "security.db")
MODELS_PATH = os.path.join(BASE_DIR, "instance", "ml_models")
DATASET_CSV = os.path.join(BASE_DIR, "email_dataset.csv")
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")

HOST = "0.0.0.0"
PORT = 5000
EMAIL_THREAT_THRESHOLD = 3
CONTAMINATION = 0.05

IMAP_CHECK_INTERVAL = 30
IMAP_BATCH_SIZE = 50

for d in ["instance", MODELS_PATH, "templates", "static", "logs"]:
    os.makedirs(os.path.join(BASE_DIR, d), exist_ok=True)

# ================================================================
# LOGGING
# ================================================================

class UTF8Formatter(logging.Formatter):
    def format(self, record):
        if sys.platform == "win32":
            record.msg = (
                str(record.msg)
                .replace("✓", "[OK]")
                .replace("✗", "[FAIL]")
                .replace("🚀", "[START]")
                .replace("🚨", "[ALERT]")
                .replace("○", "[PENDING]")
                .replace("⏹", "[STOP]")
            )
        return super().format(record)


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)-8s] %(message)s",
    datefmt="%H:%M:%S",
    handlers=[
        logging.FileHandler(
            os.path.join(BASE_DIR, "logs", "security.log"),
            encoding="utf-8",
        ),
        logging.StreamHandler(sys.stdout),
    ],
)

log = logging.getLogger("Email-Security")

# ================================================================
# DATABASE
# ================================================================

_db_lock = threading.Lock()


def get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def init_db():
    with _db_lock, get_db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS emails (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT    NOT NULL,
            email_from  TEXT    NOT NULL,
            email_to    TEXT    NOT NULL,
            subject     TEXT    NOT NULL,
            content     TEXT    NOT NULL,
            headers     TEXT    DEFAULT '',
            risk_score  REAL    DEFAULT 0,
            classification TEXT DEFAULT 'safe',
            confidence  REAL    DEFAULT 0.0,
            anomaly     INTEGER DEFAULT 0,
            attack_type TEXT    DEFAULT 'Normal',
            method      TEXT    DEFAULT 'none',
            source      TEXT    DEFAULT 'api'
        );

        CREATE TABLE IF NOT EXISTS email_threats (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            email_id    INTEGER NOT NULL,
            threat_type TEXT    NOT NULL,
            severity    TEXT    DEFAULT 'medium',
            confidence  REAL    DEFAULT 0.0,
            details     TEXT    DEFAULT '{}',
            quarantined INTEGER DEFAULT 1,
            timestamp   TEXT    NOT NULL,
            FOREIGN KEY (email_id) REFERENCES emails(id)
        );

        CREATE TABLE IF NOT EXISTS blocked_senders (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            email_from TEXT UNIQUE NOT NULL,
            reason    TEXT NOT NULL,
            method    TEXT DEFAULT 'simulated',
            timestamp TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ml_performance (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            model_name       TEXT NOT NULL,
            accuracy         REAL,
            precision        REAL,
            recall           REAL,
            f1_score         REAL,
            training_samples INTEGER,
            timestamp        TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS imap_monitors (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            email_address   TEXT UNIQUE NOT NULL,
            imap_server     TEXT NOT NULL,
            last_check      TEXT,
            analyzed_count  INTEGER DEFAULT 0,
            status          TEXT DEFAULT 'inactive',
            created_at      TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS imap_analyzed_emails (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            monitor_id      INTEGER NOT NULL,
            uid             TEXT NOT NULL,
            email_id        INTEGER,
            analyzed_at     TEXT NOT NULL,
            FOREIGN KEY (monitor_id) REFERENCES imap_monitors(id),
            FOREIGN KEY (email_id) REFERENCES emails(id),
            UNIQUE(monitor_id, uid)
        );

        CREATE INDEX IF NOT EXISTS idx_email_ts
            ON emails(timestamp);
        CREATE INDEX IF NOT EXISTS idx_email_class
            ON emails(classification);
        CREATE INDEX IF NOT EXISTS idx_threat_email
            ON email_threats(email_id);
        CREATE INDEX IF NOT EXISTS idx_blocked_sender
            ON blocked_senders(email_from);
        CREATE INDEX IF NOT EXISTS idx_imap_monitor
            ON imap_monitors(email_address);
        """)
    log.info("✓ Database ready")


def migrate_db():
    migrations = [
        ("emails", "source", "TEXT DEFAULT 'api'"),
        ("emails", "method", "TEXT DEFAULT 'none'"),
        ("emails", "attack_type", "TEXT DEFAULT 'Normal'"),
        ("emails", "anomaly", "INTEGER DEFAULT 0"),
        ("emails", "confidence", "REAL DEFAULT 0.0"),
        ("emails", "headers", "TEXT DEFAULT ''"),
        ("imap_monitors", "analyzed_count", "INTEGER DEFAULT 0"),
    ]

    with _db_lock, get_db() as conn:
        for table, column, col_def in migrations:
            try:
                conn.execute(
                    f"ALTER TABLE {table} ADD COLUMN {column} {col_def}"
                )
            except Exception:
                pass
        conn.commit()

    log.info("✓ Database migration complete")


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ================================================================
# EMAIL ML ENGINE
# ================================================================

class EmailFlowTracker:
    def __init__(self):
        self.times = deque(maxlen=60)
        self.subjects = deque(maxlen=60)
        self.risks = deque(maxlen=60)
        self.threat_count = 0


class EmailMLEngine:
    SIGNATURES = [
        ("urgent", "URGENT_LANGUAGE", 0.85),
        ("verify account", "ACCOUNT_VERIFICATION", 0.88),
        ("confirm password", "PASSWORD_PHISHING", 0.91),
        ("click here", "MALICIOUS_LINK", 0.82),
        ("noreply", "SPOOFED_SENDER", 0.87),
        ("SPF: fail", "AUTH_FAILURE", 0.89),
        ("DKIM: fail", "AUTH_FAILURE", 0.89),
    ]

    def __init__(self):
        self.rf_classifier = RandomForestClassifier(
            n_estimators=100,
            random_state=42,
            n_jobs=-1,
        )
        self.gb_classifier = GradientBoostingClassifier(
            n_estimators=100,
            random_state=42,
        )
        self.iso_forest = IsolationForest(
            contamination=CONTAMINATION,
            n_estimators=150,
            random_state=42,
        )
        self.scaler = StandardScaler()
        self.sia = SentimentIntensityAnalyzer()
        self._flows = defaultdict(EmailFlowTracker)
        self._lock = threading.Lock()
        self._trained = False
        self._buf = []
        self.load_models()

    def extract_features(self, email_from, subject, content, headers=""):
        features = {}
        full_text = f"{subject} {content}"

        features["text_length"] = len(content)
        features["subject_length"] = len(subject)
        features["word_count"] = len(full_text.split())
        features["exclamation_count"] = content.count("!")
        features["question_count"] = content.count("?")
        features["caps_ratio"] = (
            sum(1 for c in content if c.isupper()) / max(len(content), 1)
        )

        sentiment = self.sia.polarity_scores(full_text)
        features["sentiment_neg"] = sentiment["neg"]
        features["sentiment_compound"] = sentiment["compound"]

        lowered = full_text.lower()

        features["has_urgency"] = int(
            any(word in lowered for word in ["urgent", "immediate", "asap", "now"])
        )
        features["has_verify"] = int(
            any(word in lowered for word in ["verify", "confirm", "validate"])
        )
        features["has_click"] = int("click here" in lowered)

        urls = re.findall(r"https?:\/\/[^\s]+", content)
        features["url_count"] = len(urls)
        features["has_short_url"] = int(
            any(name in str(urls) for name in ["bit.ly", "tinyurl", "goo.gl"])
        )
        features["has_ip_url"] = int(
            any(
                re.search(
                    r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",
                    url,
                )
                for url in urls
            )
        )

        sender_lower = email_from.lower()
        features["sender_noreply"] = int("noreply" in sender_lower)
        features["sender_admin"] = int(
            any(word in sender_lower for word in ["admin", "support"])
        )

        features["has_spf"] = int("SPF" in headers)
        features["has_dkim"] = int("DKIM" in headers)
        features["spf_fail"] = int("SPF: fail" in headers)
        features["dkim_fail"] = int("DKIM: fail" in headers)

        with self._lock:
            flow = self._flows[email_from]
            now = time.time()
            flow.times.append(now)
            flow.subjects.append(subject)

            times = list(flow.times)
            window = max(times[-1] - times[0], 0.001) if len(times) > 1 else 1.0

            features["email_rate"] = len(times) / window
            features["subject_repetition"] = (
                len(set(flow.subjects)) / max(len(flow.subjects), 1)
            )
            features["threat_accumulation"] = (
                flow.threat_count / max(len(times), 1)
            )

        return features

    def features_to_vector(self, features):
        names = sorted(features.keys())
        return np.array(
            [features[name] for name in names],
            dtype=float,
        ).reshape(1, -1)

    def _check_signatures(
        self,
        email_from,
        subject,
        content,
        headers,
    ):
        full_text = f"{subject} {content}".lower()

        for keyword, sig_type, conf in self.SIGNATURES:
            if (
                keyword in full_text
                or keyword in email_from.lower()
                or keyword in headers
            ):
                return sig_type, conf

        return "Normal", 0.0

    def _train_if_ready(self, feature_vector):
        self._buf.append(feature_vector)

        if not self._trained and len(self._buf) >= 50:
            try:
                X = np.array(self._buf, dtype=float)

                self.scaler.fit(X)
                self.iso_forest.fit(self.scaler.transform(X))

                self._trained = True
                log.info(
                    f"✓ IsolationForest trained on "
                    f"{len(self._buf)} real samples"
                )
            except Exception as exc:
                log.warning(f"Could not train IsolationForest: {exc}")

    def predict(self, email_from, subject, content, headers=""):
        try:
            features = self.extract_features(
                email_from,
                subject,
                content,
                headers,
            )
            feature_vector = self.features_to_vector(features)
            self._train_if_ready(feature_vector[0])

            sig_type, sig_conf = self._check_signatures(
                email_from,
                subject,
                content,
                headers,
            )

            if sig_type != "Normal":
                return {
                    "anomaly": True,
                    "classification": (
                        "malicious"
                        if sig_conf >= 0.85
                        else "suspicious"
                    ),
                    "attack_type": sig_type,
                    "confidence": sig_conf,
                    "method": "signature",
                }

            if self._trained:
                try:
                    X_scaled = self.scaler.transform(feature_vector)
                    iso_hit = self.iso_forest.predict(X_scaled)[0] == -1
                    iso_score = float(
                        min(
                            -self.iso_forest.score_samples(X_scaled)[0],
                            1.0,
                        )
                    )

                    if iso_hit:
                        return {
                            "anomaly": True,
                            "classification": "suspicious",
                            "attack_type": "Anomaly",
                            "confidence": round(iso_score, 3),
                            "method": "isolation_forest",
                        }
                except Exception as exc:
                    log.warning(f"Anomaly detection error: {exc}")

            return {
                "anomaly": False,
                "classification": "safe",
                "attack_type": "Normal",
                "confidence": 0.0,
                "method": "signature_only",
            }

        except Exception as exc:
            log.error(f"Prediction error: {exc}")
            return {
                "anomaly": False,
                "classification": "safe",
                "attack_type": "Normal",
                "confidence": 0.0,
                "method": "error",
            }

    def train(self, emails_data):
        try:
            if len(emails_data) < 10:
                log.warning("Not enough data to train model")
                return False

            log.info(
                f"Training email ML on {len(emails_data)} emails..."
            )

            X = []
            y = []
            classification_map = {
                "safe": 0,
                "suspicious": 1,
                "malicious": 2,
            }

            for email_row in emails_data:
                features = self.extract_features(
                    email_row["email_from"],
                    email_row["subject"],
                    email_row["content"],
                    email_row.get("headers", ""),
                )

                X.append(self.features_to_vector(features)[0])
                y.append(
                    classification_map.get(
                        email_row["classification"],
                        0,
                    )
                )

            X = np.array(X, dtype=float)
            y = np.array(y)

            X_train, X_test, y_train, y_test = train_test_split(
                X,
                y,
                test_size=0.2,
                random_state=42,
            )

            X_train_scaled = self.scaler.fit_transform(X_train)
            X_test_scaled = self.scaler.transform(X_test)

            self.rf_classifier.fit(X_train_scaled, y_train)
            self.gb_classifier.fit(X_train_scaled, y_train)

            try:
                self.iso_forest.fit(X_train_scaled)
                log.info("✓ IsolationForest trained on training data")
            except Exception as exc:
                log.warning(
                    f"Could not train IsolationForest: {exc}"
                )

            rf_prediction = self.rf_classifier.predict(X_test_scaled)
            gb_prediction = self.gb_classifier.predict(X_test_scaled)

            performance = [
                (
                    "RandomForest",
                    accuracy_score(y_test, rf_prediction),
                    precision_score(
                        y_test,
                        rf_prediction,
                        average="weighted",
                        zero_division=0,
                    ),
                    recall_score(
                        y_test,
                        rf_prediction,
                        average="weighted",
                        zero_division=0,
                    ),
                    f1_score(
                        y_test,
                        rf_prediction,
                        average="weighted",
                        zero_division=0,
                    ),
                ),
                (
                    "GradientBoosting",
                    accuracy_score(y_test, gb_prediction),
                    precision_score(
                        y_test,
                        gb_prediction,
                        average="weighted",
                        zero_division=0,
                    ),
                    recall_score(
                        y_test,
                        gb_prediction,
                        average="weighted",
                        zero_division=0,
                    ),
                    f1_score(
                        y_test,
                        gb_prediction,
                        average="weighted",
                        zero_division=0,
                    ),
                ),
            ]

            with _db_lock, get_db() as conn:
                for model_name, acc, precision, recall, f1 in performance:
                    conn.execute(
                        """
                        INSERT INTO ml_performance
                        (model_name, accuracy, precision, recall,
                         f1_score, training_samples, timestamp)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            model_name,
                            acc,
                            precision,
                            recall,
                            f1,
                            len(emails_data),
                            _now(),
                        ),
                    )
                conn.commit()

            self.save_models()
            self._trained = True
            return True

        except Exception as exc:
            log.error(f"Training error: {exc}")
            return False

    def save_models(self):
        try:
            os.makedirs(MODELS_PATH, exist_ok=True)

            with open(
                os.path.join(MODELS_PATH, "email_rf.pkl"),
                "wb",
            ) as file:
                pickle.dump(self.rf_classifier, file)

            with open(
                os.path.join(MODELS_PATH, "email_gb.pkl"),
                "wb",
            ) as file:
                pickle.dump(self.gb_classifier, file)

            with open(
                os.path.join(MODELS_PATH, "email_scaler.pkl"),
                "wb",
            ) as file:
                pickle.dump(self.scaler, file)

            with open(
                os.path.join(MODELS_PATH, "email_iso.pkl"),
                "wb",
            ) as file:
                pickle.dump(self.iso_forest, file)

            log.info("✓ Models saved")

        except Exception as exc:
            log.error(f"Save error: {exc}")

    def load_models(self):
        try:
            rf_path = os.path.join(MODELS_PATH, "email_rf.pkl")
            gb_path = os.path.join(MODELS_PATH, "email_gb.pkl")
            scaler_path = os.path.join(MODELS_PATH, "email_scaler.pkl")
            iso_path = os.path.join(MODELS_PATH, "email_iso.pkl")

            if (
                os.path.exists(rf_path)
                and os.path.exists(gb_path)
                and os.path.exists(scaler_path)
            ):
                with open(rf_path, "rb") as file:
                    self.rf_classifier = pickle.load(file)

                with open(gb_path, "rb") as file:
                    self.gb_classifier = pickle.load(file)

                with open(scaler_path, "rb") as file:
                    self.scaler = pickle.load(file)

                if os.path.exists(iso_path):
                    with open(iso_path, "rb") as file:
                        self.iso_forest = pickle.load(file)

                self._trained = True
                log.info("✓ Models loaded from disk")

        except Exception as exc:
            log.error(f"Load error: {exc}")


ml_email = EmailMLEngine()

# ================================================================
# THREAT HANDLER
# ================================================================

_email_hit_count = defaultdict(int)
_hits_lock = threading.Lock()


def handle_email_threat(
    email_from,
    threat_type,
    severity,
    confidence,
):
    with _hits_lock:
        _email_hit_count[email_from] += 1
        count = _email_hit_count[email_from]

    log.info(
        f"Threat: {email_from} - {threat_type} "
        f"(conf={confidence:.2f}) [hits={count}]"
    )

    timestamp = _now()

    if count >= EMAIL_THREAT_THRESHOLD:
        with _db_lock, get_db() as conn:
            already = conn.execute(
                """
                SELECT id
                FROM blocked_senders
                WHERE email_from = ?
                """,
                (email_from,),
            ).fetchone()

            if not already:
                conn.execute(
                    """
                    INSERT INTO blocked_senders
                    (email_from, reason, method, timestamp)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        email_from,
                        threat_type,
                        "simulated",
                        timestamp,
                    ),
                )
                conn.commit()

                log.warning(
                    f"🚨 BLOCKED: {email_from} "
                    f"| Reason: {threat_type}"
                )

# ================================================================
# IMAP MONITOR
# ================================================================

class IMAPEmailMonitor:
    def __init__(
        self,
        email_address,
        password,
        imap_server=None,
    ):
        self.email_address = email_address
        self.password = password
        self.imap_server = (
            imap_server
            or self._get_imap_server(email_address)
        )
        self.mail = None
        self.analyzed_uids = set()
        self.running = False
        self.monitor_id = None
        self._load_analyzed_uids()

    def _get_imap_server(self, email_address):
        if (
            "@gmail.com" in email_address
            or "@googlemail.com" in email_address
        ):
            return "imap.gmail.com"

        if (
            "@outlook.com" in email_address
            or "@hotmail.com" in email_address
            or "@live.com" in email_address
        ):
            return "outlook.office365.com"

        if "@yahoo.com" in email_address:
            return "imap.mail.yahoo.com"

        return "imap.example.com"

    def _load_analyzed_uids(self):
        try:
            with get_db() as conn:
                monitor = conn.execute(
                    """
                    SELECT id
                    FROM imap_monitors
                    WHERE email_address = ?
                    """,
                    (self.email_address,),
                ).fetchone()

                if monitor:
                    self.monitor_id = monitor["id"]
                    rows = conn.execute(
                        """
                        SELECT uid
                        FROM imap_analyzed_emails
                        WHERE monitor_id = ?
                        """,
                        (self.monitor_id,),
                    ).fetchall()

                    self.analyzed_uids = {
                        row["uid"]
                        for row in rows
                    }

        except Exception as exc:
            log.warning(
                f"Could not load analyzed UIDs: {exc}"
            )

    def _register_monitor(self):
        try:
            with _db_lock, get_db() as conn:
                existing = conn.execute(
                    """
                    SELECT id
                    FROM imap_monitors
                    WHERE email_address = ?
                    """,
                    (self.email_address,),
                ).fetchone()

                if existing:
                    self.monitor_id = existing["id"]
                    conn.execute(
                        """
                        UPDATE imap_monitors
                        SET status = ?, last_check = ?
                        WHERE id = ?
                        """,
                        (
                            "active",
                            _now(),
                            self.monitor_id,
                        ),
                    )
                else:
                    conn.execute(
                        """
                        INSERT INTO imap_monitors
                        (email_address, imap_server, status, created_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (
                            self.email_address,
                            self.imap_server,
                            "active",
                            _now(),
                        ),
                    )

                    row = conn.execute(
                        """
                        SELECT id
                        FROM imap_monitors
                        WHERE email_address = ?
                        """,
                        (self.email_address,),
                    ).fetchone()

                    self.monitor_id = row["id"]

                conn.commit()

        except Exception as exc:
            log.error(
                f"Failed to register monitor: {exc}"
            )

    def connect(self):
        try:
            self.mail = imaplib.IMAP4_SSL(
                self.imap_server,
                993,
            )
            self.mail.login(
                self.email_address,
                self.password,
            )

            log.info(
                f"✓ Connected to IMAP: "
                f"{self.email_address} "
                f"({self.imap_server})"
            )

            self._register_monitor()
            return True

        except Exception as exc:
            log.error(
                f"✗ IMAP connection failed: {exc}"
            )
            return False

    def disconnect(self):
        if self.mail:
            try:
                self.mail.close()
                self.mail.logout()
            except Exception:
                pass

    @staticmethod
    def _decode_header_value(value):
        if not value:
            return ""

        try:
            decoded_parts = decode_header(value)
            result = ""

            for part, encoding in decoded_parts:
                if isinstance(part, bytes):
                    result += part.decode(
                        encoding or "utf-8",
                        errors="ignore",
                    )
                else:
                    result += str(part)

            return result

        except Exception:
            return str(value)

    def _extract_body(self, message):
        body = ""

        if message.is_multipart():
            for part in message.walk():
                if part.get_content_type() == "text/plain":
                    try:
                        payload = part.get_payload(decode=True)
                        body = payload.decode(
                            "utf-8",
                            errors="ignore",
                        )
                        break
                    except Exception:
                        pass
        else:
            try:
                payload = message.get_payload(decode=True)
                body = payload.decode(
                    "utf-8",
                    errors="ignore",
                )
            except Exception:
                body = str(message.get_payload())

        return body[:2000]

    def _save_analyzed_uid(self, uid, email_id):
        try:
            with _db_lock, get_db() as conn:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO imap_analyzed_emails
                    (monitor_id, uid, email_id, analyzed_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        self.monitor_id,
                        uid,
                        email_id,
                        _now(),
                    ),
                )

                conn.execute(
                    """
                    UPDATE imap_monitors
                    SET analyzed_count = analyzed_count + 1
                    WHERE id = ?
                    """,
                    (self.monitor_id,),
                )
                conn.commit()

            self.analyzed_uids.add(uid)

        except Exception as exc:
            log.warning(
                f"Could not save analyzed UID: {exc}"
            )

    def analyze_email(self, uid):
        uid_string = (
            uid.decode()
            if isinstance(uid, bytes)
            else str(uid)
        )

        try:
            status, email_data = self.mail.uid(
                "fetch",
                uid_string,
                "(RFC822)",
            )

            if status != "OK" or not email_data:
                log.warning(
                    f"Fetch failed for UID "
                    f"{uid_string}"
                )
                self._skip_uid(uid_string)
                return None

            raw = None

            for item in email_data:
                if (
                    isinstance(item, tuple)
                    and len(item) >= 2
                ):
                    candidate = item[1]

                    if (
                        isinstance(candidate, bytes)
                        and len(candidate) > 20
                    ):
                        raw = candidate
                        break

            if not raw:
                log.warning(
                    f"Could not extract UID "
                    f"{uid_string}"
                )
                self._skip_uid(uid_string)
                return None

            message = email.message_from_bytes(raw)

            sender = self._decode_header_value(
                message.get("From", "unknown")
            )
            recipient = self._decode_header_value(
                message.get("To", "unknown")
            )
            subject = self._decode_header_value(
                message.get("Subject", "(no subject)")
            )
            content = self._extract_body(message)

            sender_email = (
                sender.split("<")[-1].split(">")[0].strip()
                if "<" in sender
                else sender.strip()
            )

            result = ml_email.predict(
                sender_email,
                subject,
                content,
            )

            with _db_lock, get_db() as conn:
                cursor = conn.cursor()

                cursor.execute(
                    """
                    INSERT INTO emails
                    (timestamp, email_from, email_to, subject,
                     content, headers, risk_score,
                     classification, confidence, anomaly,
                     attack_type, method, source)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        _now(),
                        sender_email,
                        recipient,
                        subject,
                        content,
                        "",
                        result["confidence"] * 100,
                        result["classification"],
                        result["confidence"],
                        int(result["anomaly"]),
                        result["attack_type"],
                        result["method"],
                        "imap",
                    ),
                )

                email_id = cursor.lastrowid

                if result["anomaly"]:
                    cursor.execute(
                        """
                        INSERT INTO email_threats
                        (email_id, threat_type, severity,
                         confidence, details, timestamp)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            email_id,
                            f'{result["classification"].capitalize()} Email',
                            (
                                "high"
                                if result["classification"] == "malicious"
                                else "medium"
                            ),
                            result["confidence"],
                            json.dumps({}),
                            _now(),
                        ),
                    )

                conn.commit()

            classification = result["classification"]
            confidence = result["confidence"]
            attack_type = result["attack_type"]

            log.info(
                f"✓ {sender_email:<30} | "
                f"{subject:<40} | "
                f"{classification.upper():<12} "
                f"({confidence:.0%}) [{attack_type}]"
            )

            if classification != "safe":
                try:
                    self.mail.uid(
                        "store",
                        uid_string,
                        "+FLAGS",
                        "\\Flagged",
                    )
                except Exception as exc:
                    log.warning(
                        f"Could not flag email: {exc}"
                    )

                handle_email_threat(
                    sender_email,
                    attack_type,
                    (
                        "high"
                        if classification == "malicious"
                        else "medium"
                    ),
                    confidence,
                )

            self._save_analyzed_uid(
                uid_string,
                email_id,
            )

            return result

        except Exception as exc:
            log.error(
                f"Error analyzing email UID "
                f"{uid}: {exc}"
            )
            return None

    def get_new_emails(self):
        try:
            response, data = self.mail.select("INBOX")

            if response != "OK":
                log.error(
                    f"Could not select INBOX: {response}"
                )
                return []

            _, email_ids = self.mail.uid(
                "search",
                None,
                "ALL",
            )

            uids = (
                email_ids[0].split()
                if email_ids[0]
                else []
            )

            uids = list(reversed(uids))

            new_uids = [
                uid
                for uid in uids
                if (
                    uid.decode()
                    if isinstance(uid, bytes)
                    else uid
                ) not in self.analyzed_uids
            ]

            if new_uids:
                log.info(
                    f"📬 Found {len(new_uids)} "
                    f"unanalyzed emails"
                )

            return new_uids[:IMAP_BATCH_SIZE]

        except Exception as exc:
            log.error(
                f"Error fetching emails: {exc}"
            )
            return []

    def _skip_uid(self, uid):
        self.analyzed_uids.add(uid)

        try:
            with _db_lock, get_db() as conn:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO imap_analyzed_emails
                    (monitor_id, uid, email_id, analyzed_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        self.monitor_id,
                        uid,
                        None,
                        _now(),
                    ),
                )
                conn.commit()
        except Exception as exc:
            log.warning(
                f"Could not persist skipped UID "
                f"{uid}: {exc}"
            )

    def _reconnect(self, max_attempts=5):
        self.disconnect()

        for attempt in range(1, max_attempts + 1):
            wait = min(60, 5 * attempt)
            log.warning(
                f"Reconnect attempt "
                f"{attempt}/{max_attempts} "
                f"(waiting {wait}s)"
            )
            time.sleep(wait)

            try:
                if self.connect():
                    log.info(
                        f"✓ Reconnected: "
                        f"{self.email_address}"
                    )
                    return True
            except Exception as exc:
                log.error(
                    f"Reconnect attempt "
                    f"{attempt} failed: {exc}"
                )

        log.error(
            "Could not reconnect after "
            f"{max_attempts} attempts"
        )
        return False

    def run(self, poll_interval=IMAP_CHECK_INTERVAL):
        if not self.connect():
            log.error(
                "Cannot start monitor "
                "without connection"
            )
            return

        self.running = True
        log.info(
            f"🚀 Starting IMAP monitor for "
            f"{self.email_address}"
        )

        try:
            while self.running:
                try:
                    try:
                        self.mail.noop()
                    except Exception:
                        log.warning(
                            "Keep-alive failed "
                            "- reconnecting"
                        )
                        if not self._reconnect():
                            break
                        continue

                    with _db_lock, get_db() as conn:
                        conn.execute(
                            """
                            UPDATE imap_monitors
                            SET last_check = ?
                            WHERE id = ?
                            """,
                            (
                                _now(),
                                self.monitor_id,
                            ),
                        )
                        conn.commit()

                    new_uids = self.get_new_emails()

                    for uid in new_uids:
                        if not self.running:
                            break
                        self.analyze_email(uid)

                    time.sleep(poll_interval)

                except KeyboardInterrupt:
                    break
                except (
                    imaplib.IMAP4.abort,
                    imaplib.IMAP4.error,
                    OSError,
                    EOFError,
                ) as exc:
                    log.warning(
                        f"Connection lost "
                        f"({type(exc).__name__}) "
                        "- reconnecting"
                    )
                    if not self._reconnect():
                        break
                except Exception as exc:
                    log.error(
                        f"Unexpected monitor error: {exc}"
                    )
                    time.sleep(5)

        finally:
            self.running = False
            self.disconnect()

            try:
                with _db_lock, get_db() as conn:
                    conn.execute(
                        """
                        UPDATE imap_monitors
                        SET status = ?
                        WHERE id = ?
                        """,
                        (
                            "inactive",
                            self.monitor_id,
                        ),
                    )
                    conn.commit()
            except Exception:
                pass


_monitors = {}
_monitors_lock = threading.Lock()

# ================================================================
# CSV DATASET LOADER
# ================================================================

def load_dataset_csv(path=DATASET_CSV):
    if not os.path.exists(path):
        log.info(
            f"Dataset CSV not found at "
            f"{path}"
        )
        return

    with get_db() as conn:
        existing = conn.execute(
            "SELECT COUNT(*) FROM emails"
        ).fetchone()[0]

    if existing > 0:
        log.info(
            f"DB already has {existing} "
            f"emails"
        )
        return

    required_columns = {
        "email_from",
        "email_to",
        "subject",
        "content",
        "classification",
    }

    rows_loaded = 0
    errors = 0

    try:
        with open(
            path,
            newline="",
            encoding="utf-8",
        ) as csv_file:
            reader = csv.DictReader(csv_file)

            if not required_columns.issubset(
                set(reader.fieldnames or [])
            ):
                log.error(
                    f"CSV missing required columns: "
                    f"{reader.fieldnames}"
                )
                return

            with _db_lock, get_db() as conn:
                for row in reader:
                    try:
                        result = ml_email.predict(
                            row["email_from"],
                            row["subject"],
                            row["content"],
                            row.get("headers", ""),
                        )

                        classification = (
                            row["classification"]
                            .strip()
                            .lower()
                        )

                        conn.execute(
                            """
                            INSERT INTO emails
                            (timestamp, email_from, email_to,
                             subject, content, headers,
                             risk_score, classification,
                             confidence, anomaly, attack_type,
                             method, source)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                _now(),
                                row["email_from"],
                                row["email_to"],
                                row["subject"],
                                row["content"],
                                row.get("headers", ""),
                                result["confidence"] * 100,
                                classification,
                                result["confidence"],
                                int(classification != "safe"),
                                result["attack_type"],
                                result["method"],
                                "csv",
                            ),
                        )

                        if classification != "safe":
                            email_id = conn.execute(
                                "SELECT last_insert_rowid()"
                            ).fetchone()[0]

                            conn.execute(
                                """
                                INSERT INTO email_threats
                                (email_id, threat_type, severity,
                                 confidence, details, timestamp)
                                VALUES (?, ?, ?, ?, ?, ?)
                                """,
                                (
                                    email_id,
                                    f"{classification.capitalize()} Email",
                                    (
                                        "high"
                                        if classification == "malicious"
                                        else "medium"
                                    ),
                                    result["confidence"],
                                    json.dumps({}),
                                    _now(),
                                ),
                            )

                        rows_loaded += 1

                    except Exception as exc:
                        errors += 1
                        log.warning(
                            f"Skipping CSV row "
                            f"{rows_loaded + errors}: {exc}"
                        )

                conn.commit()

        log.info(
            f"✓ Dataset loaded: "
            f"{rows_loaded} emails "
            f"({errors} skipped)"
        )

        if rows_loaded >= 10:
            with get_db() as conn:
                email_rows = conn.execute(
                    """
                    SELECT email_from, subject, content,
                           headers, classification
                    FROM emails
                    WHERE classification IS NOT NULL
                    LIMIT 1000
                    """
                ).fetchall()

            training_data = [
                {
                    "email_from": row["email_from"],
                    "subject": row["subject"],
                    "content": row["content"],
                    "headers": row["headers"] or "",
                    "classification": row["classification"],
                }
                for row in email_rows
            ]

            if ml_email.train(training_data):
                log.info(
                    "✓ ML model auto-trained "
                    "on dataset"
                )

    except Exception as exc:
        log.error(
            f"Failed to load dataset CSV: {exc}"
        )

# ================================================================
# FLASK APPLICATION
# ================================================================

app = Flask(
    __name__,
    template_folder=TEMPLATE_DIR,
    static_folder=STATIC_DIR,
    static_url_path="/static",
)
CORS(app)

# ================================================================
# ROUTES
# ================================================================

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/static/<path:path>")
def serve_static(path):
    return send_from_directory(STATIC_DIR, path)


@app.route("/api/analyze", methods=["POST"])
def api_email_analyze():
    try:
        data = request.get_json() or {}

        required = ["from", "subject", "content"]

        if not all(key in data for key in required):
            return jsonify({
                "success": False,
                "error": "Missing required fields",
            }), 400

        email_from = data["from"]
        email_to = data.get("to", "unknown")
        subject = data["subject"]
        content = data["content"]
        headers = data.get("headers", "")

        result = ml_email.predict(
            email_from,
            subject,
            content,
            headers,
        )

        with _db_lock, get_db() as conn:
            cursor = conn.cursor()

            cursor.execute(
                """
                INSERT INTO emails
                (timestamp, email_from, email_to,
                 subject, content, headers,
                 risk_score, classification,
                 confidence, anomaly, attack_type,
                 method, source)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _now(),
                    email_from,
                    email_to,
                    subject,
                    content,
                    headers,
                    result["confidence"] * 100,
                    result["classification"],
                    result["confidence"],
                    int(result["anomaly"]),
                    result["attack_type"],
                    result["method"],
                    "api",
                ),
            )

            email_id = cursor.lastrowid

            if result["anomaly"]:
                cursor.execute(
                    """
                    INSERT INTO email_threats
                    (email_id, threat_type, severity,
                     confidence, details, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        email_id,
                        f'{result["classification"].capitalize()} Email',
                        (
                            "high"
                            if result["classification"] == "malicious"
                            else "medium"
                        ),
                        result["confidence"],
                        json.dumps({}),
                        _now(),
                    ),
                )

            conn.commit()

        if result["anomaly"]:
            handle_email_threat(
                email_from,
                result["attack_type"],
                (
                    "high"
                    if result["classification"] == "malicious"
                    else "medium"
                ),
                result["confidence"],
            )

        return jsonify({
            "success": True,
            "email_id": email_id,
            "analysis": result,
        })

    except Exception as exc:
        log.error(f"Analysis error: {exc}")
        return jsonify({
            "success": False,
            "error": str(exc),
        }), 500


@app.route("/api/emails")
def api_emails():
    try:
        limit = min(
            int(request.args.get("limit", 100)),
            500,
        )
        offset = int(request.args.get("offset", 0))
        classification = request.args.get(
            "classification",
            None,
        )
        source = request.args.get("source", None)

        with get_db() as conn:
            query = "SELECT * FROM emails WHERE 1=1"
            params = []

            if classification:
                query += " AND classification = ?"
                params.append(classification)

            if source:
                query += " AND source = ?"
                params.append(source)

            query += " ORDER BY id DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])

            rows = conn.execute(
                query,
                params,
            ).fetchall()

        return jsonify({
            "success": True,
            "data": [dict(row) for row in rows],
        })

    except Exception as exc:
        return jsonify({
            "success": False,
            "error": str(exc),
        }), 500


@app.route("/api/threats")
def api_threats():
    try:
        limit = int(request.args.get("limit", 100))

        with get_db() as conn:
            rows = conn.execute(
                """
                SELECT email_threats.*,
                       emails.email_from,
                       emails.subject
                FROM email_threats
                JOIN emails
                  ON email_threats.email_id = emails.id
                ORDER BY email_threats.id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        return jsonify({
            "success": True,
            "data": [dict(row) for row in rows],
        })

    except Exception as exc:
        return jsonify({
            "success": False,
            "error": str(exc),
        }), 500


@app.route(
    "/api/threats/<int:threat_id>/quarantine",
    methods=["POST"],
)
def api_quarantine_threat(threat_id):
    try:
        with _db_lock, get_db() as conn:
            conn.execute(
                """
                UPDATE email_threats
                SET quarantined = 1
                WHERE id = ?
                """,
                (threat_id,),
            )
            conn.commit()

        log.info(
            f"Threat {threat_id} quarantined"
        )

        return jsonify({
            "success": True,
            "message": "Threat quarantined",
        })

    except Exception as exc:
        return jsonify({
            "success": False,
            "error": str(exc),
        }), 500


@app.route("/api/blocked")
def api_blocked():
    try:
        with get_db() as conn:
            rows = conn.execute(
                """
                SELECT *
                FROM blocked_senders
                ORDER BY id DESC
                LIMIT 200
                """
            ).fetchall()

        return jsonify({
            "success": True,
            "data": [dict(row) for row in rows],
        })

    except Exception as exc:
        return jsonify({
            "success": False,
            "error": str(exc),
        }), 500


@app.route(
    "/api/blocked/<email_from>",
    methods=["DELETE"],
)
def api_unblock(email_from):
    try:
        with _db_lock, get_db() as conn:
            conn.execute(
                """
                DELETE FROM blocked_senders
                WHERE email_from = ?
                """,
                (email_from,),
            )
            conn.commit()

        with _hits_lock:
            _email_hit_count.pop(
                email_from,
                None,
            )

        log.info(
            f"✅ Unblocked {email_from}"
        )

        return jsonify({
            "success": True,
            "message": f"Unblocked {email_from}",
        })

    except Exception as exc:
        return jsonify({
            "success": False,
            "error": str(exc),
        }), 500


@app.route("/api/block", methods=["POST"])
def api_manual_block():
    try:
        body = request.get_json(silent=True) or {}
        email_from = body.get(
            "email",
            "",
        ).strip()

        if not email_from:
            return jsonify({
                "success": False,
                "error": "Email address is required",
            }), 400

        with _db_lock, get_db() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO blocked_senders
                (email_from, reason, method, timestamp)
                VALUES (?, ?, ?, ?)
                """,
                (
                    email_from,
                    "Manual block",
                    "simulated",
                    _now(),
                ),
            )
            conn.commit()

        return jsonify({
            "success": True,
            "message": f"Blocked {email_from}",
        })

    except Exception as exc:
        return jsonify({
            "success": False,
            "error": str(exc),
        }), 500


@app.route("/api/metrics")
def api_metrics():
    try:
        with get_db() as conn:
            total = conn.execute(
                "SELECT COUNT(*) FROM emails"
            ).fetchone()[0] or 0

            classification_rows = conn.execute("""
                SELECT LOWER(TRIM(classification)) AS classification,
                       COUNT(*) AS count
                FROM emails
                GROUP BY LOWER(TRIM(classification))
            """).fetchall()

            classifications = {
                "safe": 0,
                "suspicious": 0,
                "malicious": 0,
                "other": 0,
            }

            for row in classification_rows:
                name = row["classification"] or "other"

                if name in classifications:
                    classifications[name] += row["count"]
                else:
                    classifications["other"] += row["count"]

            blocked = conn.execute(
                "SELECT COUNT(*) FROM blocked_senders"
            ).fetchone()[0] or 0

            threats = conn.execute(
                "SELECT COUNT(*) FROM email_threats"
            ).fetchone()[0] or 0

            attack_rows = conn.execute("""
                SELECT COALESCE(
                           NULLIF(TRIM(attack_type), ''),
                           'Unknown'
                       ) AS attack_type,
                       COUNT(*) AS count
                FROM emails
                WHERE anomaly = 1
                GROUP BY COALESCE(
                             NULLIF(TRIM(attack_type), ''),
                             'Unknown'
                         )
                ORDER BY count DESC
            """).fetchall()

            timeline_rows = conn.execute("""
                SELECT strftime('%H:%M', timestamp) AS minute,
                       COUNT(*) AS count
                FROM emails
                WHERE timestamp >= datetime(
                    'now',
                    'localtime',
                    '-60 minutes'
                )
                GROUP BY strftime('%H:%M', timestamp)
                ORDER BY minute
            """).fetchall()

        flagged = (
            classifications["suspicious"]
            + classifications["malicious"]
        )

        detection_rate = (
            round((flagged / total) * 100, 1)
            if total
            else 0.0
        )

        return jsonify({
            "success": True,
            "total_analyzed": total,
            "safe": classifications["safe"],
            "suspicious": classifications["suspicious"],
            "malicious": classifications["malicious"],
            "other": classifications["other"],
            "blocked": blocked,
            "threats": threats,
            "detection_rate": detection_rate,
            "attack_dist": {
                row["attack_type"]: row["count"]
                for row in attack_rows
            },
            "timeline": [
                {
                    "minute": row["minute"],
                    "cnt": row["count"],
                }
                for row in timeline_rows
            ],
            "ml_trained": ml_email._trained,
        })

    except Exception as exc:
        log.error(f"Metrics error: {exc}")
        return jsonify({
            "success": False,
            "error": str(exc),
        }), 500


@app.route("/api/stats/trend")
def api_stats_trend():
    try:
        days = []
        safe_data = []
        suspicious_data = []
        malicious_data = []

        with get_db() as conn:
            for i in range(6, -1, -1):
                day = datetime.now() - timedelta(days=i)

                day_start = day.replace(
                    hour=0,
                    minute=0,
                    second=0,
                    microsecond=0,
                )
                day_end = day_start + timedelta(days=1)

                result = conn.execute("""
                    SELECT
                        SUM(CASE WHEN classification='safe'
                                 THEN 1 ELSE 0 END),
                        SUM(CASE WHEN classification='suspicious'
                                 THEN 1 ELSE 0 END),
                        SUM(CASE WHEN classification='malicious'
                                 THEN 1 ELSE 0 END)
                    FROM emails
                    WHERE timestamp >= ?
                      AND timestamp < ?
                """, (
                    day_start.strftime("%Y-%m-%d %H:%M:%S"),
                    day_end.strftime("%Y-%m-%d %H:%M:%S"),
                )).fetchone()

                days.append(day.strftime("%a"))
                safe_data.append(result[0] or 0)
                suspicious_data.append(result[1] or 0)
                malicious_data.append(result[2] or 0)

        return jsonify({
            "success": True,
            "days": days,
            "data": {
                "safe": safe_data,
                "suspicious": suspicious_data,
                "malicious": malicious_data,
            },
        })

    except Exception as exc:
        return jsonify({
            "success": False,
            "error": str(exc),
        }), 500


@app.route("/api/reports/daily")
def api_report_daily():
    try:
        today = datetime.now().replace(
            hour=0,
            minute=0,
            second=0,
            microsecond=0,
        )

        with get_db() as conn:
            email_statistics = conn.execute("""
                SELECT
                    COUNT(*),
                    SUM(CASE WHEN classification='safe'
                             THEN 1 ELSE 0 END),
                    SUM(CASE WHEN classification='suspicious'
                             THEN 1 ELSE 0 END),
                    SUM(CASE WHEN classification='malicious'
                             THEN 1 ELSE 0 END)
                FROM emails
                WHERE timestamp >= ?
            """, (
                today.strftime("%Y-%m-%d %H:%M:%S"),
            )).fetchone()

            threat_statistics = conn.execute("""
                SELECT
                    COUNT(*),
                    SUM(CASE WHEN severity='high'
                             THEN 1 ELSE 0 END),
                    SUM(CASE WHEN quarantined=1
                             THEN 1 ELSE 0 END)
                FROM email_threats
                WHERE timestamp >= ?
            """, (
                today.strftime("%Y-%m-%d %H:%M:%S"),
            )).fetchone()

        report = {
            "date": today.isoformat(),
            "period": "daily",
            "email_statistics": {
                "total_analyzed": email_statistics[0] or 0,
                "safe": email_statistics[1] or 0,
                "suspicious": email_statistics[2] or 0,
                "malicious": email_statistics[3] or 0,
            },
            "threat_statistics": {
                "total_threats": threat_statistics[0] or 0,
                "by_severity": {
                    "high": threat_statistics[1] or 0,
                },
                "quarantined": threat_statistics[2] or 0,
            },
            "model_status": (
                "trained"
                if ml_email._trained
                else "not_trained"
            ),
            "generated_at": datetime.now().isoformat(),
        }

        return jsonify({
            "success": True,
            "report": report,
        })

    except Exception as exc:
        return jsonify({
            "success": False,
            "error": str(exc),
        }), 500


@app.route("/api/ml/train", methods=["POST"])
def api_train_email():
    try:
        with get_db() as conn:
            rows = conn.execute(
                """
                SELECT email_from,
                       subject,
                       content,
                       headers,
                       classification
                FROM emails
                WHERE classification IS NOT NULL
                LIMIT 1000
                """
            ).fetchall()

        if len(rows) < 10:
            return jsonify({
                "success": False,
                "error": "Not enough data to train",
            }), 400

        training_data = [
            {
                "email_from": row["email_from"],
                "subject": row["subject"],
                "content": row["content"],
                "headers": row["headers"] or "",
                "classification": row["classification"],
            }
            for row in rows
        ]

        success = ml_email.train(training_data)

        return jsonify({
            "success": success,
            "message": (
                f"Trained on {len(training_data)} emails"
                if success
                else "Training failed"
            ),
        })

    except Exception as exc:
        return jsonify({
            "success": False,
            "error": str(exc),
        }), 500


@app.route("/api/imap/monitors", methods=["GET"])
def api_get_monitors():
    try:
        with get_db() as conn:
            rows = conn.execute(
                """
                SELECT id,
                       email_address,
                       imap_server,
                       status,
                       last_check,
                       analyzed_count,
                       created_at
                FROM imap_monitors
                ORDER BY created_at DESC
                """
            ).fetchall()

        monitors = []

        for row in rows:
            monitor = dict(row)

            with _monitors_lock:
                thread = _monitors.get(
                    monitor["email_address"]
                )
                monitor["status"] = (
                    "active"
                    if thread and thread.is_alive()
                    else "inactive"
                )

            monitors.append(monitor)

        return jsonify({
            "success": True,
            "monitors": monitors,
        })

    except Exception as exc:
        return jsonify({
            "success": False,
            "error": str(exc),
        }), 500


@app.route("/api/imap/monitors", methods=["POST"])
def api_add_monitor():
    try:
        data = request.get_json() or {}

        email_address = data.get(
            "email",
            "",
        ).strip()

        password = data.get(
            "password",
            "",
        ).strip()

        imap_server = data.get(
            "imap_server",
            "",
        )

        if not email_address or not password:
            return jsonify({
                "success": False,
                "error": "Email and password required",
            }), 400

        with _monitors_lock:
            existing = _monitors.get(email_address)

            if existing and existing.is_alive():
                return jsonify({
                    "success": False,
                    "error": (
                        f"Monitor already running "
                        f"for {email_address}"
                    ),
                }), 400

        test_monitor = IMAPEmailMonitor(
            email_address,
            password,
            imap_server or None,
        )

        if not test_monitor.connect():
            return jsonify({
                "success": False,
                "error": (
                    "Failed to connect. "
                    "Check the email address "
                    "and App Password."
                ),
            }), 400

        test_monitor.disconnect()

        def run_monitor():
            monitor = IMAPEmailMonitor(
                email_address,
                password,
                imap_server or None,
            )
            monitor.run()

        thread = threading.Thread(
            target=run_monitor,
            daemon=True,
            name=f"imap-{email_address}",
        )
        thread.start()

        with _monitors_lock:
            _monitors[email_address] = thread

        return jsonify({
            "success": True,
            "message": (
                f"Monitor started "
                f"for {email_address}"
            ),
            "email": email_address,
        })

    except Exception as exc:
        log.error(
            f"Error adding monitor: {exc}"
        )
        return jsonify({
            "success": False,
            "error": str(exc),
        }), 500


@app.route(
    "/api/imap/monitors/<path:email_address>",
    methods=["DELETE"],
)
def api_remove_monitor(email_address):
    try:
        with _monitors_lock:
            _monitors.pop(
                email_address,
                None,
            )

        with _db_lock, get_db() as conn:
            conn.execute(
                """
                UPDATE imap_monitors
                SET status = ?
                WHERE email_address = ?
                """,
                (
                    "inactive",
                    email_address,
                ),
            )
            conn.commit()

        return jsonify({
            "success": True,
            "message": (
                f"Monitor stopped "
                f"for {email_address}"
            ),
        })

    except Exception as exc:
        return jsonify({
            "success": False,
            "error": str(exc),
        }), 500


@app.route("/api/health")
def api_health():
    return jsonify({
        "status": "ok",
        "email_ml_trained": ml_email._trained,
        "database": DB_PATH,
        "timestamp": _now(),
    })


@app.route("/api/reset", methods=["POST"])
def api_reset():
    try:
        global _email_hit_count

        with _db_lock, get_db() as conn:
            conn.executescript("""
                DELETE FROM emails;
                DELETE FROM email_threats;
                DELETE FROM blocked_senders;
                DELETE FROM ml_performance;
                DELETE FROM imap_analyzed_emails;
                DELETE FROM imap_monitors;
            """)
            conn.commit()

        with _hits_lock:
            _email_hit_count.clear()

        ml_email._trained = False
        ml_email._buf = []
        ml_email._flows.clear()

        log.info(
            "✓ System reset — all data cleared"
        )

        return jsonify({
            "success": True,
            "message": "System reset complete",
        })

    except Exception as exc:
        return jsonify({
            "success": False,
            "error": str(exc),
        }), 500


@app.errorhandler(404)
def not_found(error):
    if request.path.startswith("/api/"):
        return jsonify({
            "success": False,
            "error": "API endpoint not found",
        }), 404

    return render_template("index.html"), 200


@app.errorhandler(500)
def internal_error(error):
    log.error(
        f"Internal server error: {error}"
    )
    return jsonify({
        "success": False,
        "error": "Internal server error",
    }), 500


@app.cli.command()
def seed_db():
    try:
        samples = [
            (
                "noreply@suspicious-bank.com",
                "user@company.com",
                "URGENT: Verify Your Account NOW",
                "Click here immediately to confirm your identity!",
                "SPF: fail",
                "malicious",
            ),
            (
                "support@company.com",
                "user@company.com",
                "System Maintenance Notification",
                "Scheduled maintenance tonight.",
                "SPF: pass",
                "safe",
            ),
            (
                "hr@company-noreply.com",
                "user@company.com",
                "Password Reset Required",
                "Please verify your identity.",
                "",
                "suspicious",
            ),
        ]

        with _db_lock, get_db() as conn:
            for (
                from_address,
                to_address,
                subject,
                content,
                headers,
                classification,
            ) in samples:
                conn.execute(
                    """
                    INSERT INTO emails
                    (timestamp, email_from, email_to,
                     subject, content, headers,
                     classification, source)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        _now(),
                        from_address,
                        to_address,
                        subject,
                        content,
                        headers,
                        classification,
                        "seed",
                    ),
                )

            conn.commit()

        print("✓ Seeded sample emails")

    except Exception as exc:
        print(f"✗ {exc}")


@app.cli.command()
def train_ml():
    try:
        with get_db() as conn:
            rows = conn.execute(
                """
                SELECT email_from,
                       subject,
                       content,
                       headers,
                       classification
                FROM emails
                WHERE classification IS NOT NULL
                """
            ).fetchall()

        if len(rows) < 10:
            print(
                f"✗ Not enough data: "
                f"{len(rows)} emails"
            )
            return

        training_data = [
            {
                "email_from": row["email_from"],
                "subject": row["subject"],
                "content": row["content"],
                "headers": row["headers"] or "",
                "classification": row["classification"],
            }
            for row in rows
        ]

        if ml_email.train(training_data):
            print(
                f"✓ Trained on "
                f"{len(training_data)} emails"
            )
        else:
            print("✗ Training failed")

    except Exception as exc:
        print(f"✗ {exc}")


@app.cli.command()
@click.argument("email_address")
@click.argument("password")
@click.option("--imap-server", default="")
def add_imap_monitor(
    email_address,
    password,
    imap_server,
):
    try:
        monitor = IMAPEmailMonitor(
            email_address,
            password,
            imap_server or None,
        )

        if not monitor.connect():
            print("✗ Failed to connect")
            return

        monitor.disconnect()

        def run_monitor():
            background_monitor = IMAPEmailMonitor(
                email_address,
                password,
                imap_server or None,
            )
            background_monitor.run()

        thread = threading.Thread(
            target=run_monitor,
            daemon=True,
        )
        thread.start()

        with _monitors_lock:
            _monitors[email_address] = thread

        print(
            f"✓ Started IMAP monitor "
            f"for {email_address}"
        )

    except Exception as exc:
        print(f"✗ {exc}")


# ================================================================
# MAIN
# ================================================================

if __name__ == "__main__":
    init_db()
    migrate_db()
    load_dataset_csv()

    ml_status_label = (
        "✓ Trained"
        if ml_email._trained
        else "○ Not trained"
    )

    print(f"""
Base Dir    : {BASE_DIR:<51}
Database    : {DB_PATH:<51}
ML Models   : {MODELS_PATH:<51}
ML Status   : {ml_status_label:<51}
Dataset     : {DATASET_CSV:<51}
Dashboard   : http://localhost:{PORT:<38}
API Health  : http://localhost:{PORT}/api/health
Analyze     : POST http://localhost:{PORT}/api/analyze
IMAP API    : GET http://localhost:{PORT}/api/imap/monitors
""")

    log.info(
        "🚀 Starting Email Security Shield..."
    )

    app.run(
        host=HOST,
        port=PORT,
        debug=True,
        threaded=True,
        use_reloader=False,
    )