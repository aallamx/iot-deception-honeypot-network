#!/usr/bin/env python3
"""
ML-based Anomaly Detection & Behaviour Clustering
=================================================
Reads attacker profiles from Elasticsearch, builds a behavioural feature
matrix, scores every profile with an Isolation Forest, groups the population
with K-Means, writes the results back to Elasticsearch and optionally sends a
Telegram alert for the highest-scoring outliers.

The pure analysis part (`analyze_profiles`) does not touch Elasticsearch, so it
can be unit-tested with synthetic profiles.

Output indices (all configurable):
  * ml-analysis  - one document per anomalous IP per day (dashboard reads this)
  * ml-clusters  - per-run K-Means cluster summaries
  * ml-runs      - one run/health document per execution

Environment variables: see `.env.example` and `RUNBOOK.md`.
"""

from __future__ import annotations

import html
import json
import logging
import math
import os
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np
import requests
from dotenv import load_dotenv
from sklearn.cluster import KMeans
from sklearn.ensemble import IsolationForest
from sklearn.metrics import silhouette_score
from sklearn.preprocessing import StandardScaler

load_dotenv()


# ==============================================================================
# CONFIG
# ==============================================================================

def _env_bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in ("true", "1", "yes", "on")


def _env_int(name: str, default: int, minimum: Optional[int] = None) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    if minimum is not None:
        value = max(value, minimum)
    return value


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


class Config:
    PROJECT_ROOT = os.getenv("PROJECT_ROOT", "").strip()

    # Elasticsearch
    ES_URL = os.getenv("ELASTIC_HOST", "https://localhost:9200").rstrip("/")
    ES_USER = os.getenv("ELASTIC_USER", "elastic")
    ES_PASSWORD = os.getenv("ELASTIC_PASSWORD", "")
    ES_VERIFY_SSL = _env_bool("ES_VERIFY_SSL", True)
    ES_CA_CERT = os.getenv("ES_CA_CERT", "").strip()

    ES_INDEX_PROFILES = os.getenv("ES_ATTACKER_INDEX", "attacker-profiles")
    ES_INDEX_ML = os.getenv("ES_ML_INDEX", "ml-analysis")
    ES_INDEX_CLUSTERS = os.getenv("ES_ML_CLUSTER_INDEX", "ml-clusters")
    ES_INDEX_RUNS = os.getenv("ES_ML_RUN_INDEX", "ml-runs")

    # Telegram is optional: without it the analyzer still writes to ES.
    TELEGRAM_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()

    # Model
    CONTAMINATION = _env_float("ML_CONTAMINATION", 0.1)
    N_ESTIMATORS = _env_int("ML_N_ESTIMATORS", 200, 10)
    N_CLUSTERS = _env_int("ML_N_CLUSTERS", 4, 2)
    MIN_SAMPLES = _env_int("ML_MIN_SAMPLES", 5, 2)
    RANDOM_STATE = _env_int("ML_RANDOM_STATE", 42, 0)
    TOP_FEATURES = _env_int("ML_TOP_FEATURES", 3, 1)

    # Data window / retention
    MAX_PROFILES = _env_int("ML_MAX_PROFILES", 5000, 10)
    LOOKBACK_DAYS = _env_int("ML_LOOKBACK_DAYS", 30, 0)
    RETENTION_DAYS = _env_int("ML_RETENTION_DAYS", 30, 0)

    # Alerting
    ALERT_THRESHOLD = _env_float("ML_ALERT_THRESHOLD", 0.7)
    ALERT_COOLDOWN_HOURS = _env_int("ML_ALERT_COOLDOWN_HOURS", 6, 0)
    MAX_ALERTS_PER_RUN = _env_int("ML_MAX_ALERTS_PER_RUN", 10, 1)

    @classmethod
    def validate(cls) -> None:
        missing = []
        if not cls.PROJECT_ROOT:
            missing.append("PROJECT_ROOT")
        if not cls.ES_PASSWORD:
            missing.append("ELASTIC_PASSWORD")
        if missing:
            print(
                f"[FATAL ERROR] Missing required environment variables: {', '.join(missing)}",
                file=sys.stderr,
            )
            print("[FATAL ERROR] Ensure your .env file is populated correctly.", file=sys.stderr)
            sys.exit(1)

        # IsolationForest only accepts contamination in (0, 0.5].
        cls.CONTAMINATION = min(max(cls.CONTAMINATION, 0.01), 0.5)

        # Accept either 0.0-1.0 or 0-100 for the alert threshold.
        if cls.ALERT_THRESHOLD <= 1.0:
            cls.ALERT_THRESHOLD *= 100.0
        cls.ALERT_THRESHOLD = min(max(cls.ALERT_THRESHOLD, 0.0), 100.0)

    LOG_FILE = (
        os.path.join(PROJECT_ROOT, "logs_and_reports/ml_analyzer.log")
        if PROJECT_ROOT
        else "logs_and_reports/ml_analyzer.log"
    )
    STATE_FILE = (
        os.path.join(PROJECT_ROOT, "logs_and_reports/ml_state.json")
        if PROJECT_ROOT
        else "logs_and_reports/ml_state.json"
    )


Config.validate()
os.makedirs(os.path.dirname(os.path.abspath(Config.LOG_FILE)), exist_ok=True)

# ==============================================================================
# LOGGING
# ==============================================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(Config.LOG_FILE, encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger("ml.analyzer")

# ==============================================================================
# ELASTICSEARCH HELPERS
# ==============================================================================

SESSION = requests.Session()
SESSION.auth = (Config.ES_USER, Config.ES_PASSWORD)
SESSION.verify = Config.ES_CA_CERT if Config.ES_CA_CERT else Config.ES_VERIFY_SSL
SESSION.headers.update({"Accept": "application/json"})

if not Config.ES_VERIFY_SSL and not Config.ES_CA_CERT:
    # Lab-only escape hatch; the default is verification ON.
    try:
        requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]
    except Exception:
        pass


def es_request(
    method: str,
    path: str,
    *,
    json_body: Optional[dict] = None,
    data: Optional[bytes] = None,
    headers: Optional[dict] = None,
    timeout: int = 15,
):
    """Perform an ES request and return the response, or None on network error."""
    try:
        return SESSION.request(
            method,
            f"{Config.ES_URL}{path}",
            json=json_body,
            data=data,
            headers=headers,
            timeout=timeout,
        )
    except requests.RequestException as exc:
        log.error("Elasticsearch %s %s failed: %s", method, path, exc)
        return None


def es_json(method: str, path: str, *, json_body: Optional[dict] = None, timeout: int = 15):
    response = es_request(method, path, json_body=json_body, timeout=timeout)
    if response is None:
        return None
    if response.status_code >= 400:
        log.error(
            "Elasticsearch %s %s -> HTTP %s: %s",
            method,
            path,
            response.status_code,
            response.text[:500],
        )
        return None
    try:
        return response.json()
    except ValueError:
        log.error("Elasticsearch %s %s returned non-JSON content", method, path)
        return None


# ==============================================================================
# INDEX MAPPINGS
# ==============================================================================

ML_MAPPING = {
    "properties": {
        "@timestamp": {"type": "date"},
        "run_id": {"type": "keyword"},
        "ip": {"type": "ip"},
        "attacker_ip": {"type": "ip"},
        "anomaly_score": {"type": "float"},
        "anomaly_rank": {"type": "float"},
        "threat_score": {"type": "integer"},
        "threat_level": {"type": "keyword"},
        "ip_label": {"type": "keyword"},
        "reason": {
            "type": "text",
            "fields": {"keyword": {"type": "keyword", "ignore_above": 512}},
        },
        "anomaly_type": {"type": "keyword"},
        "cluster": {"type": "integer"},
        "cluster_label": {"type": "keyword"},
        "model": {"type": "flattened"},
        "features": {"type": "flattened"},
        "profile": {"type": "flattened"},
    }
}

CLUSTER_MAPPING = {
    "properties": {
        "@timestamp": {"type": "date"},
        "run_id": {"type": "keyword"},
        "cluster": {"type": "integer"},
        "label": {"type": "keyword"},
        "size": {"type": "integer"},
        "share": {"type": "float"},
        "mean_threat_score": {"type": "float"},
        "mean_anomaly_score": {"type": "float"},
        "mean_total_events": {"type": "float"},
        "top_attack_types": {"type": "keyword"},
        "top_services": {"type": "keyword"},
        "top_honeypots": {"type": "keyword"},
        "sample_ips": {"type": "ip"},
        "silhouette": {"type": "float"},
        "centroid": {"type": "flattened"},
    }
}

RUN_MAPPING = {
    "properties": {
        "@timestamp": {"type": "date"},
        "run_id": {"type": "keyword"},
        "status": {"type": "keyword"},
        "profiles_analyzed": {"type": "integer"},
        "anomalies": {"type": "integer"},
        "clusters": {"type": "integer"},
        "silhouette": {"type": "float"},
        "contamination": {"type": "float"},
        "n_estimators": {"type": "integer"},
        "feature_count": {"type": "integer"},
        "duration_seconds": {"type": "float"},
        "error": {"type": "text"},
    }
}


def ensure_index(index: str, properties: dict) -> bool:
    response = es_request("HEAD", f"/{index}")
    if response is not None and response.status_code == 200:
        return True

    response = es_request("PUT", f"/{index}", json_body={"mappings": properties})
    if response is None:
        return False
    if response.status_code in (200, 201):
        log.info("Created index %s", index)
        return True
    if response.status_code == 400 and "resource_already_exists_exception" in response.text:
        return True
    log.error("Could not create index %s (HTTP %s): %s", index, response.status_code, response.text[:500])
    return False


def ensure_indices() -> bool:
    results = [
        ensure_index(Config.ES_INDEX_ML, ML_MAPPING),
        ensure_index(Config.ES_INDEX_CLUSTERS, CLUSTER_MAPPING),
        ensure_index(Config.ES_INDEX_RUNS, RUN_MAPPING),
    ]
    return all(results)


# ==============================================================================
# FEATURE ENGINEERING
# ==============================================================================

# Every entry is a numeric behavioural signal derived from an attacker profile.
FEATURE_NAMES: List[str] = [
    "total_events_log",
    "threat_score",
    "abuse_score",
    "reports_log",
    "attack_types",
    "services",
    "commands",
    "credentials",
    "honeypots",
    "is_tor",
    "lifetime_hours_log",
    "events_per_hour_log",
    "malware_upload",
    "ssh_login_success",
    "scada_access",
    "ssh_brute_force",
    "port_scan",
    "commands_per_event",
    "creds_per_event",
]

FEATURE_LABELS: Dict[str, str] = {
    "total_events_log": "event volume",
    "threat_score": "threat score",
    "abuse_score": "AbuseIPDB confidence",
    "reports_log": "abuse reports",
    "attack_types": "attack-type diversity",
    "services": "service breadth",
    "commands": "shell command volume",
    "credentials": "credential attempts",
    "honeypots": "honeypot breadth",
    "is_tor": "Tor exit node",
    "lifetime_hours_log": "campaign duration",
    "events_per_hour_log": "event rate",
    "malware_upload": "malware upload activity",
    "ssh_login_success": "successful SSH login",
    "scada_access": "ICS/SCADA access",
    "ssh_brute_force": "SSH brute force",
    "port_scan": "port scanning",
    "commands_per_event": "command-heavy sessions",
    "creds_per_event": "credential-heavy sessions",
}


def _as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        result = float(value)
        return result if math.isfinite(result) else default
    except (TypeError, ValueError):
        return default


def parse_ts(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S"):
            try:
                dt = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def extract_features(profile: dict) -> Dict[str, float]:
    total = max(_as_int(profile.get("total_events")), 0)
    attacks = {str(item) for item in _as_list(profile.get("attack_types"))}
    services = _as_list(profile.get("services_hit"))
    commands = _as_list(profile.get("commands_run"))
    credentials = _as_list(profile.get("credentials_tried"))
    honeypots = _as_list(profile.get("honeypots_hit"))

    first_seen = parse_ts(profile.get("first_seen"))
    last_seen = parse_ts(profile.get("last_seen"))
    if first_seen and last_seen and last_seen >= first_seen:
        lifetime_hours = (last_seen - first_seen).total_seconds() / 3600.0
    else:
        lifetime_hours = 0.0

    # Avoid a divide-by-zero for profiles seen in a single burst.
    event_rate = total / max(lifetime_hours, 1.0 / 60.0)

    return {
        "total_events_log": math.log1p(total),
        "threat_score": min(max(_as_float(profile.get("threat_score")), 0.0), 100.0),
        "abuse_score": min(max(_as_float(profile.get("abuse_score")), 0.0), 100.0),
        "reports_log": math.log1p(max(_as_float(profile.get("total_reports")), 0.0)),
        "attack_types": float(len(attacks)),
        "services": float(len(services)),
        "commands": math.log1p(len(commands)),
        "credentials": math.log1p(len(credentials)),
        "honeypots": float(len(honeypots)),
        "is_tor": 1.0 if profile.get("is_tor") else 0.0,
        "lifetime_hours_log": math.log1p(max(lifetime_hours, 0.0)),
        "events_per_hour_log": math.log1p(max(event_rate, 0.0)),
        "malware_upload": 1.0 if "malware_upload" in attacks else 0.0,
        "ssh_login_success": 1.0 if "ssh_login_success" in attacks else 0.0,
        "scada_access": 1.0 if "scada_access" in attacks else 0.0,
        "ssh_brute_force": 1.0 if "ssh_brute_force" in attacks else 0.0,
        "port_scan": 1.0 if "port_scan" in attacks else 0.0,
        "commands_per_event": min(len(commands) / max(total, 1), 1.0),
        "creds_per_event": min(len(credentials) / max(total, 1), 1.0),
    }


def build_matrix(profiles: Sequence[dict]) -> np.ndarray:
    rows = []
    for profile in profiles:
        features = extract_features(profile)
        rows.append([features[name] for name in FEATURE_NAMES])
    matrix = np.asarray(rows, dtype=float)
    return np.nan_to_num(matrix, nan=0.0, posinf=0.0, neginf=0.0)


def anomaly_type(profile: dict) -> str:
    attacks = {str(item) for item in _as_list(profile.get("attack_types"))}
    if "malware_upload" in attacks:
        return "malware"
    if "ssh_login_success" in attacks:
        return "ssh_breach"
    if "scada_access" in attacks:
        return "scada_intrusion"
    if "ssh_brute_force" in attacks:
        return "brute_force"
    if "port_scan" in attacks or "ping_sweep" in attacks:
        return "recon"
    if profile.get("is_tor"):
        return "anonymized_actor"
    return "behavioural_anomaly"


def explain_anomaly(matrix: np.ndarray, row: int, top_n: int) -> str:
    """Describe the features that are furthest from the population mean."""
    mean = matrix.mean(axis=0)
    std = matrix.std(axis=0)
    z_scores = (matrix[row] - mean) / np.where(std < 1e-9, 1.0, std)
    order = np.argsort(-np.abs(z_scores))

    parts: List[str] = []
    for index in order[:top_n]:
        if abs(z_scores[index]) < 1.0:
            continue
        direction = "high" if z_scores[index] > 0 else "low"
        parts.append(f"{direction} {FEATURE_LABELS[FEATURE_NAMES[index]]} ({z_scores[index]:+.1f}sd)")

    return "; ".join(parts) if parts else "unusual combination of features"


def _cluster_label(means: Dict[str, float], global_means: Dict[str, float], top_attacks: List[str]) -> str:
    def higher(name: str, factor: float) -> bool:
        base = global_means.get(name, 0.0)
        return base > 1e-9 and means.get(name, 0.0) >= base * factor

    if means.get("malware_upload", 0.0) >= 0.2:
        base = "Malware droppers"
    elif means.get("scada_access", 0.0) >= 0.5:
        base = "ICS/SCADA-focused actors"
    elif means.get("ssh_login_success", 0.0) >= 0.2:
        base = "Successful SSH intruders"
    elif higher("credentials", 1.5) and means.get("total_events_log", 0.0) >= global_means.get("total_events_log", 0.0):
        base = "Credential brute-force campaigns"
    elif higher("commands", 1.5):
        base = "Interactive shell actors"
    elif higher("services", 1.5):
        base = "Multi-service scanners"
    elif means.get("total_events_log", 0.0) <= global_means.get("total_events_log", 0.0) * 0.6:
        base = "Low-volume opportunistic scanners"
    else:
        base = "Mixed behaviour cluster"

    if top_attacks:
        base += f" ({', '.join(top_attacks[:2])})"
    return base


def summarize_clusters(
    profiles: Sequence[dict],
    matrix: np.ndarray,
    scores: np.ndarray,
    labels: np.ndarray,
    silhouette: Optional[float],
) -> List[dict]:
    global_means = {name: float(matrix[:, i].mean()) for i, name in enumerate(FEATURE_NAMES)}
    summaries: List[dict] = []
    used_labels: set[str] = set()

    for cluster in sorted({int(value) for value in labels}):
        indices = np.where(labels == cluster)[0]
        members = [profiles[int(i)] for i in indices]

        means = {name: float(matrix[indices, i].mean()) for i, name in enumerate(FEATURE_NAMES)}
        attacks = Counter(str(item) for profile in members for item in _as_list(profile.get("attack_types")))
        services = Counter(str(item) for profile in members for item in _as_list(profile.get("services_hit")))
        honeypots = Counter(str(item) for profile in members for item in _as_list(profile.get("honeypots_hit")))

        label = _cluster_label(means, global_means, [item for item, _ in attacks.most_common(2)])
        if label in used_labels:
            label = f"{label} #{cluster + 1}"
        used_labels.add(label)

        summaries.append(
            {
                "cluster": cluster,
                "label": label,
                "size": int(len(indices)),
                "share": round(len(indices) / max(len(profiles), 1), 4),
                "mean_threat_score": round(float(np.mean([_as_float(p.get("threat_score")) for p in members])), 2),
                "mean_anomaly_score": round(float(np.mean(scores[indices])), 2),
                "mean_total_events": round(float(np.mean([_as_int(p.get("total_events")) for p in members])), 2),
                "top_attack_types": [item for item, _ in attacks.most_common(5)],
                "top_services": [item for item, _ in services.most_common(5)],
                "top_honeypots": [item for item, _ in honeypots.most_common(5)],
                "sample_ips": [str(p.get("ip")) for p in members[:10]],
                "silhouette": silhouette,
                "centroid": {name: round(means[name], 4) for name in FEATURE_NAMES},
            }
        )

    return summaries


# ==============================================================================
# CORE ANALYSIS
# ==============================================================================

@dataclass
class AnalysisResult:
    run_id: str
    profiles: List[dict]
    matrix: np.ndarray
    scores: np.ndarray
    ranks: np.ndarray
    is_anomaly: np.ndarray
    labels: Optional[np.ndarray]
    cluster_meta: List[dict]
    silhouette: Optional[float]
    contamination: Any
    n_estimators: int
    feature_names: List[str] = field(default_factory=lambda: list(FEATURE_NAMES))


def analyze_profiles(profiles: Sequence[dict], run_id: str) -> Optional[AnalysisResult]:
    """Pure analysis entry point (no Elasticsearch calls)."""
    profiles = list(profiles)
    matrix = build_matrix(profiles)
    sample_count = matrix.shape[0]

    if sample_count < Config.MIN_SAMPLES:
        log.warning("Need at least %d profiles for ML analysis, got %d", Config.MIN_SAMPLES, sample_count)
        return None

    scaler = StandardScaler()
    scaled = scaler.fit_transform(matrix)

    # With very few samples the requested contamination can exceed what the
    # forest can support; let scikit-learn pick a sensible value.
    contamination: Any = "auto" if sample_count < 20 else Config.CONTAMINATION

    forest = IsolationForest(
        n_estimators=Config.N_ESTIMATORS,
        contamination=contamination,
        random_state=Config.RANDOM_STATE,
        n_jobs=-1,
    )
    forest.fit(scaled)

    predictions = forest.predict(scaled)
    raw_scores = -forest.score_samples(scaled)  # higher == more anomalous

    spread = float(np.ptp(raw_scores))
    if spread > 1e-12:
        scores = (raw_scores - raw_scores.min()) / spread * 100.0
    else:
        # Tiny or near-identical populations can produce identical forest
        # scores. Fall back to distance from the population centroid so the
        # dashboard still gets a meaningful relative ordering.
        distances = np.linalg.norm(scaled - scaled.mean(axis=0), axis=1)
        distance_spread = float(np.ptp(distances))
        if distance_spread > 1e-12:
            scores = (distances - distances.min()) / distance_spread * 100.0
        else:
            scores = np.zeros(sample_count, dtype=float)

    # Percentile rank makes it obvious whether a score is high *relative to
    # the current population*.
    rank_order = np.argsort(np.argsort(scores))
    ranks = rank_order / max(sample_count - 1, 1) * 100.0

    is_anomaly = predictions == -1

    # If the forest flags nothing, surface the single strongest outlier when it
    # is materially separated from the rest instead of returning an empty panel.
    if not bool(is_anomaly.any()):
        top = int(np.argmax(scores))
        if scores[top] >= 60.0:
            is_anomaly[top] = True

    labels: Optional[np.ndarray] = None
    cluster_meta: List[dict] = []
    silhouette: Optional[float] = None

    # Duplicate profiles (common right after a restart) would make K-Means
    # converge to fewer clusters than requested and log a warning.
    unique_rows = int(np.unique(matrix, axis=0).shape[0])
    n_clusters = min(Config.N_CLUSTERS, sample_count, unique_rows)
    if n_clusters >= 2:
        kmeans = KMeans(
            n_clusters=n_clusters,
            n_init=10,
            random_state=Config.RANDOM_STATE,
        )
        labels = kmeans.fit_predict(scaled)

        if 1 < n_clusters < sample_count:
            try:
                silhouette = float(silhouette_score(scaled, labels))
            except ValueError as exc:
                log.warning("Silhouette score unavailable: %s", exc)
                silhouette = None

        cluster_meta = summarize_clusters(profiles, matrix, scores, labels, silhouette)

    return AnalysisResult(
        run_id=run_id,
        profiles=profiles,
        matrix=matrix,
        scores=scores,
        ranks=ranks,
        is_anomaly=is_anomaly,
        labels=labels,
        cluster_meta=cluster_meta,
        silhouette=silhouette,
        contamination=contamination,
        n_estimators=Config.N_ESTIMATORS,
    )


# ==============================================================================
# DOCUMENT BUILDERS
# ==============================================================================

def _profile_snapshot(profile: dict) -> dict:
    return {
        "total_events": _as_int(profile.get("total_events")),
        "attack_types": _as_list(profile.get("attack_types")),
        "services_hit": _as_list(profile.get("services_hit")),
        "honeypots_hit": _as_list(profile.get("honeypots_hit")),
        "commands_run": _as_list(profile.get("commands_run"))[:10],
        "credentials_tried": _as_list(profile.get("credentials_tried"))[:10],
        "country": profile.get("country", ""),
        "country_name": profile.get("country_name", ""),
        "isp": profile.get("isp", ""),
        "is_tor": bool(profile.get("is_tor")),
        "abuse_score": _as_int(profile.get("abuse_score")),
        "total_reports": _as_int(profile.get("total_reports")),
        "first_seen": profile.get("first_seen"),
        "last_seen": profile.get("last_seen"),
        "recommendations": _as_list(profile.get("recommendations")),
    }


def build_anomaly_docs(result: AnalysisResult, run_timestamp: str) -> List[Tuple[str, dict]]:
    cluster_labels = {item["cluster"]: item["label"] for item in result.cluster_meta}
    documents: List[Tuple[str, dict]] = []

    for index, profile in enumerate(result.profiles):
        if not bool(result.is_anomaly[index]):
            continue

        ip = str(profile.get("ip", ""))
        if not ip:
            continue

        cluster = int(result.labels[index]) if result.labels is not None else None
        document = {
            "@timestamp": run_timestamp,
            "run_id": result.run_id,
            "ip": ip,
            "attacker_ip": ip,
            "anomaly_score": round(float(result.scores[index]), 2),
            "anomaly_rank": round(float(result.ranks[index]), 2),
            "threat_score": _as_int(profile.get("threat_score")),
            "threat_level": profile.get("threat_level", "UNKNOWN"),
            "ip_label": profile.get("ip_label", "UNKNOWN"),
            "reason": explain_anomaly(result.matrix, index, Config.TOP_FEATURES),
            "anomaly_type": anomaly_type(profile),
            "cluster": cluster,
            "cluster_label": cluster_labels.get(cluster, "") if cluster is not None else "",
            "model": {
                "name": "isolation_forest",
                "contamination": result.contamination,
                "n_estimators": result.n_estimators,
                "feature_count": len(FEATURE_NAMES),
            },
            "features": {
                name: round(float(result.matrix[index, column]), 4)
                for column, name in enumerate(FEATURE_NAMES)
            },
            "profile": _profile_snapshot(profile),
        }

        # One document per IP per day: repeated runs update the same record.
        documents.append((f"{ip}-{run_timestamp[:10]}", document))

    return documents


def build_cluster_docs(result: AnalysisResult, run_timestamp: str) -> List[Tuple[str, dict]]:
    documents: List[Tuple[str, dict]] = []
    for summary in result.cluster_meta:
        document = dict(summary)
        document["@timestamp"] = run_timestamp
        document["run_id"] = result.run_id
        documents.append((f"{result.run_id}-{summary['cluster']}", document))
    return documents


def build_run_doc(
    run_id: str,
    run_timestamp: str,
    status: str,
    profiles: Sequence[dict],
    *,
    result: Optional[AnalysisResult] = None,
    error: Optional[str] = None,
    duration_seconds: float = 0.0,
) -> dict:
    document = {
        "@timestamp": run_timestamp,
        "run_id": run_id,
        "status": status,
        "profiles_analyzed": len(profiles),
        "duration_seconds": round(duration_seconds, 3),
        "error": error,
    }
    if result is not None:
        document.update(
            {
                "anomalies": int(result.is_anomaly.sum()),
                "clusters": len(result.cluster_meta),
                "silhouette": result.silhouette,
                "contamination": result.contamination,
                "n_estimators": result.n_estimators,
                "feature_count": len(FEATURE_NAMES),
            }
        )
    return document


# ==============================================================================
# ELASTICSEARCH READ / WRITE
# ==============================================================================

PIT_KEEP_ALIVE = "2m"

def fetch_profiles() -> List[dict]:
    # search_after needs a unique tiebreak. Elasticsearch 8 disables fielddata on
    # _id, so the old {"_id": "asc"} tiebreak made the whole search fail with
    # HTTP 400; the tiebreak is _shard_doc inside a point-in-time reader instead.
    pit = es_json("POST", f"/{Config.ES_INDEX_PROFILES}/_pit?keep_alive={PIT_KEEP_ALIVE}", timeout=15)
    pit_id = (pit or {}).get("id")
    if not pit_id:
        log.error("No point-in-time reader on %s: no profiles read", Config.ES_INDEX_PROFILES)
        return []

    query: Dict[str, Any] = {
        "size": 500,
        "sort": [
            {"updated_at": {"order": "asc", "missing": "_first"}},
            {"_shard_doc": {"order": "asc"}},
        ],
        "pit": {"id": pit_id, "keep_alive": PIT_KEEP_ALIVE},
        "query": {"match_all": {}},
    }

    if Config.LOOKBACK_DAYS > 0:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=Config.LOOKBACK_DAYS)).isoformat()
        query["query"] = {"range": {"last_seen": {"gte": cutoff}}}

    profiles: List[dict] = []
    search_after: Optional[List[Any]] = None

    try:
        while len(profiles) < Config.MAX_PROFILES:
            if search_after:
                query["search_after"] = search_after

            payload = es_json("POST", "/_search", json_body=query, timeout=30)
            if payload is None:
                break

            hits = payload.get("hits", {}).get("hits", [])
            if not hits:
                break

            for hit in hits:
                source = hit.get("_source") or {}
                if source.get("ip"):
                    profiles.append(source)
                if len(profiles) >= Config.MAX_PROFILES:
                    break

            search_after = hits[-1].get("sort")
            if not search_after or len(hits) < query["size"]:
                break
    finally:
        es_json("DELETE", "/_pit", json_body={"id": pit_id}, timeout=15)

    # De-duplicate by IP; the newest profile wins.
    by_ip: Dict[str, dict] = {}
    for profile in profiles:
        ip = str(profile.get("ip", ""))
        if not ip:
            continue
        previous = by_ip.get(ip)
        if previous is None or str(profile.get("updated_at", "")) >= str(previous.get("updated_at", "")):
            by_ip[ip] = profile

    result = list(by_ip.values())
    log.info("Loaded %d attacker profiles (limit %d)", len(result), Config.MAX_PROFILES)
    return result


def write_documents(index: str, documents: Sequence[Tuple[str, dict]]) -> bool:
    if not documents:
        return True

    lines: List[str] = []
    for doc_id, document in documents:
        lines.append(json.dumps({"index": {"_index": index, "_id": doc_id}}, default=str))
        lines.append(json.dumps(document, default=str))
    body = ("\n".join(lines) + "\n").encode("utf-8")

    response = es_request(
        "POST",
        "/_bulk",
        data=body,
        headers={"Content-Type": "application/x-ndjson"},
        timeout=60,
    )
    if response is None:
        return False
    if response.status_code >= 400:
        log.error("Bulk write to %s failed: HTTP %s %s", index, response.status_code, response.text[:500])
        return False

    try:
        payload = response.json()
    except ValueError:
        return True

    if payload.get("errors"):
        failures = [
            item
            for item in payload.get("items", [])
            if item.get("index", {}).get("error")
        ]
        log.error(
            "Bulk write to %s had %d failed items: %s",
            index,
            len(failures),
            json.dumps(failures[:3], default=str)[:800],
        )
        return False

    log.info("Wrote %d documents to %s", len(documents), index)
    return True


def prune_old_documents(index: str) -> None:
    if Config.RETENTION_DAYS <= 0:
        return
    cutoff = (datetime.now(timezone.utc) - timedelta(days=Config.RETENTION_DAYS)).isoformat()
    response = es_request(
        "POST",
        f"/{index}/_delete_by_query?conflicts=proceed",
        json_body={"query": {"range": {"@timestamp": {"lt": cutoff}}}},
        timeout=120,
    )
    if response is None or response.status_code >= 400:
        return
    try:
        deleted = int(response.json().get("deleted", 0))
    except (ValueError, TypeError):
        deleted = 0
    if deleted:
        log.info("Pruned %d documents older than %d days from %s", deleted, Config.RETENTION_DAYS, index)


# ==============================================================================
# ALERTING
# ==============================================================================

def load_state() -> dict:
    try:
        with open(Config.STATE_FILE, "r", encoding="utf-8") as handle:
            state = json.load(handle)
        if isinstance(state, dict):
            state.setdefault("alerts", {})
            return state
    except (OSError, ValueError):
        pass
    return {"alerts": {}}


def save_state(state: dict) -> None:
    try:
        os.makedirs(os.path.dirname(os.path.abspath(Config.STATE_FILE)), exist_ok=True)
        temporary = Config.STATE_FILE + ".tmp"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=2)
        os.replace(temporary, Config.STATE_FILE)
    except OSError as exc:
        log.error("Could not save ML state: %s", exc)


def send_telegram(message: str) -> bool:
    if not (Config.TELEGRAM_TOKEN and Config.TELEGRAM_CHAT_ID):
        return False

    url = f"https://api.telegram.org/bot{Config.TELEGRAM_TOKEN}/sendMessage"
    payload = {
        "chat_id": Config.TELEGRAM_CHAT_ID,
        "text": message,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }

    for _ in range(2):
        try:
            response = requests.post(url, json=payload, timeout=10)
        except requests.RequestException as exc:
            log.error("Telegram request failed: %s", exc)
            return False

        if response.status_code == 200:
            return True

        if response.status_code == 429:
            retry_after = 1
            try:
                retry_after = int(response.json().get("parameters", {}).get("retry_after", 1))
            except (ValueError, TypeError):
                pass
            time.sleep(min(max(retry_after, 1), 15))
            continue

        log.error("Telegram error HTTP %s: %s", response.status_code, response.text[:300])
        return False

    return False


def alert_anomalies(result: AnalysisResult) -> None:
    if not (Config.TELEGRAM_TOKEN and Config.TELEGRAM_CHAT_ID):
        log.info("Telegram is not configured; skipping ML alerts")
        return

    state = load_state()
    alerts = state.setdefault("alerts", {})
    now = datetime.now(timezone.utc)
    cooldown = timedelta(hours=Config.ALERT_COOLDOWN_HOURS)

    candidates: List[Tuple[float, int, dict]] = []
    for index, profile in enumerate(result.profiles):
        if not bool(result.is_anomaly[index]):
            continue
        score = float(result.scores[index])
        if score < Config.ALERT_THRESHOLD:
            continue
        ip = str(profile.get("ip", ""))
        if not ip:
            continue
        last_alert = parse_ts(alerts.get(ip, {}).get("last_alert"))
        if last_alert and now - last_alert < cooldown:
            continue
        candidates.append((score, index, profile))

    candidates.sort(key=lambda item: item[0], reverse=True)

    for score, index, profile in candidates[: Config.MAX_ALERTS_PER_RUN]:
        ip = str(profile.get("ip", ""))
        cluster = int(result.labels[index]) if result.labels is not None else None
        cluster_label = next(
            (item["label"] for item in result.cluster_meta if item["cluster"] == cluster),
            "n/a",
        )
        attack_types = ", ".join(str(item) for item in _as_list(profile.get("attack_types"))) or "none"
        honeypots = ", ".join(str(item) for item in _as_list(profile.get("honeypots_hit"))) or "none"

        message = (
            f"🚨 <b>ML ANOMALY — {score:.1f}/100</b>\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"🌐 IP: <code>{html.escape(ip)}</code>\n"
            f"⚡ Threat: <b>{_as_int(profile.get('threat_score'))}/100</b> "
            f"({html.escape(str(profile.get('threat_level', 'UNKNOWN')))})\n"
            f"🧩 Cluster: {html.escape(str(cluster_label))}\n"
            f"🏷 Type: {html.escape(anomaly_type(profile))}\n"
            f"🧠 Reason: {html.escape(explain_anomaly(result.matrix, index, Config.TOP_FEATURES))}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"⚔️ Attacks: {html.escape(attack_types)}\n"
            f"🎯 Honeypots: {html.escape(honeypots)}\n"
            f"📈 Events: {_as_int(profile.get('total_events'))}\n"
            f"🕐 Last seen: {html.escape(str(profile.get('last_seen', 'N/A')))}"
        )

        if send_telegram(message):
            alerts[ip] = {
                "last_alert": now.isoformat(),
                "last_score": round(score, 2),
                "last_run_id": result.run_id,
            }
            save_state(state)
            log.info("ML alert sent for %s (score %.1f)", ip, score)


# ==============================================================================
# MAIN
# ==============================================================================

def main() -> int:
    started = time.monotonic()
    run_dt = datetime.now(timezone.utc)
    run_id = run_dt.strftime("%Y%m%dT%H%M%SZ")
    run_timestamp = run_dt.isoformat()

    log.info("=" * 60)
    log.info("ML analyzer starting (run_id=%s)", run_id)
    log.info(
        "Profiles=%s | anomalies=%s | clusters=%s | runs=%s",
        Config.ES_INDEX_PROFILES,
        Config.ES_INDEX_ML,
        Config.ES_INDEX_CLUSTERS,
        Config.ES_INDEX_RUNS,
    )
    log.info(
        "IsolationForest n_estimators=%d contamination=%.2f | KMeans k<=%d | min_samples=%d",
        Config.N_ESTIMATORS,
        Config.CONTAMINATION,
        Config.N_CLUSTERS,
        Config.MIN_SAMPLES,
    )
    log.info("=" * 60)

    if not ensure_indices():
        log.error("Could not create output indices; aborting")
        return 2

    profiles = fetch_profiles()
    if len(profiles) < Config.MIN_SAMPLES:
        message = f"need at least {Config.MIN_SAMPLES} profiles, got {len(profiles)}"
        log.warning("Skipping ML analysis: %s", message)
        write_documents(
            Config.ES_INDEX_RUNS,
            [
                (
                    run_id,
                    build_run_doc(
                        run_id,
                        run_timestamp,
                        "skipped",
                        profiles,
                        error=message,
                        duration_seconds=time.monotonic() - started,
                    ),
                )
            ],
        )
        return 0

    try:
        result = analyze_profiles(profiles, run_id)
    except Exception as exc:  # noqa: BLE001 - keep the timer alive and record the failure
        log.exception("ML analysis failed")
        write_documents(
            Config.ES_INDEX_RUNS,
            [
                (
                    run_id,
                    build_run_doc(
                        run_id,
                        run_timestamp,
                        "error",
                        profiles,
                        error=str(exc),
                        duration_seconds=time.monotonic() - started,
                    ),
                )
            ],
        )
        return 2

    if result is None:
        write_documents(
            Config.ES_INDEX_RUNS,
            [
                (
                    run_id,
                    build_run_doc(
                        run_id,
                        run_timestamp,
                        "skipped",
                        profiles,
                        error="not enough samples",
                        duration_seconds=time.monotonic() - started,
                    ),
                )
            ],
        )
        return 0

    anomaly_docs = build_anomaly_docs(result, run_timestamp)
    cluster_docs = build_cluster_docs(result, run_timestamp)
    run_doc = build_run_doc(
        run_id,
        run_timestamp,
        "ok",
        profiles,
        result=result,
        duration_seconds=time.monotonic() - started,
    )

    ok = write_documents(Config.ES_INDEX_ML, anomaly_docs)
    ok = write_documents(Config.ES_INDEX_CLUSTERS, cluster_docs) and ok
    ok = write_documents(Config.ES_INDEX_RUNS, [(run_id, run_doc)]) and ok

    for index in (Config.ES_INDEX_ML, Config.ES_INDEX_CLUSTERS, Config.ES_INDEX_RUNS):
        prune_old_documents(index)

    alert_anomalies(result)

    log.info(
        "Done: %d profiles, %d anomalies, %d clusters, silhouette=%s, %.2fs",
        len(profiles),
        int(result.is_anomaly.sum()),
        len(result.cluster_meta),
        "n/a" if result.silhouette is None else f"{result.silhouette:.3f}",
        time.monotonic() - started,
    )
    return 0 if ok else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        log.info("Interrupted by user")
        sys.exit(130)
