"""Log yükləmə və normallaşdırma (CloudTrail + Proxy)."""
import io
import json
from urllib.parse import urlparse

import pandas as pd

SENSITIVE_ACTIONS = {"CreateUser", "DeleteUser", "PutBucketPolicy", "RunInstances"}
IAM_MUTATIONS = {"CreateUser", "DeleteUser", "PutBucketPolicy"}
SCRIPT_UA = ("curl", "python-requests", "wget", "boto", "aws-cli", "go-http")


def _to_naive_utc(s: pd.Series) -> pd.Series:
    return pd.to_datetime(s, errors="coerce", utc=True).dt.tz_convert(None)


def load_cloudtrail(name: str, raw: bytes) -> pd.DataFrame:
    """CSV və ya JSONL (SCHEMA.json-dakı sahələrlə) oxuyur."""
    if name.lower().endswith((".jsonl", ".json", ".ndjson")):
        rows = [json.loads(l) for l in raw.decode("utf-8", "ignore").splitlines() if l.strip()]
        df = pd.DataFrame(rows)
    else:
        df = pd.read_csv(io.BytesIO(raw))
    for c in ["timestamp", "user", "action", "source_ip", "error", "user_agent", "region"]:
        if c not in df.columns:
            df[c] = None
    df["timestamp"] = _to_naive_utc(df["timestamp"])
    df = df.dropna(subset=["timestamp"]).sort_values("timestamp").reset_index(drop=True)
    df["error"] = df["error"].fillna("").astype(str)
    df["user_agent"] = df["user_agent"].fillna("").astype(str)
    df["is_error"] = df["error"] != ""
    df["is_sensitive"] = df["action"].isin(SENSITIVE_ACTIONS)
    ua = df["user_agent"].str.lower()
    df["script_ua"] = ua.apply(lambda x: any(k in x for k in SCRIPT_UA))
    df["hour"] = df["timestamp"].dt.hour
    df["date"] = df["timestamp"].dt.date
    return df


def load_proxy(name: str, raw: bytes) -> pd.DataFrame:
    df = pd.read_csv(io.BytesIO(raw))
    for c in ["timestamp", "client_ip", "url", "status", "bytes"]:
        if c not in df.columns:
            df[c] = None
    df["timestamp"] = _to_naive_utc(df["timestamp"])
    df = df.dropna(subset=["timestamp"]).sort_values("timestamp").reset_index(drop=True)
    df["status"] = pd.to_numeric(df["status"], errors="coerce").fillna(0).astype(int)
    df["bytes"] = pd.to_numeric(df["bytes"], errors="coerce").fillna(0)
    df["domain"] = df["url"].astype(str).apply(lambda u: urlparse(u).netloc or u)
    df["tld"] = df["domain"].str.rsplit(".", n=1).str[-1]
    df["subnet16"] = df["client_ip"].astype(str).str.split(".").str[:2].str.join(".") + ".0.0/16"
    df["is_error"] = df["status"] >= 400
    df["is_5xx"] = df["status"] >= 500
    df["hour"] = df["timestamp"].dt.hour
    df["date"] = df["timestamp"].dt.date
    return df
