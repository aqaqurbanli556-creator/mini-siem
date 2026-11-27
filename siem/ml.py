"""Klasterləmə + anomaliya skoru (scikit-learn)."""
import numpy as np
import pandas as pd
from sklearn.cluster import KMeans
from sklearn.decomposition import PCA
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


def user_features(ct: pd.DataFrame) -> pd.DataFrame:
    g = ct.groupby("user")
    f = pd.DataFrame({
        "events": g.size(),
        "error_rate": g.is_error.mean(),
        "sensitive_ratio": g.is_sensitive.mean(),
        "script_ua_ratio": g.script_ua.mean(),
        "night_ratio": g.hour.apply(lambda h: ((h < 6) | (h >= 22)).mean()),
        "n_regions": g.region.nunique(),
        "n_actions": g.action.nunique(),
        "mean_gap_min": g.timestamp.apply(lambda s: s.sort_values().diff().dt.total_seconds().mean() / 60),
    })
    act = pd.crosstab(ct.user, ct.action, normalize="index").add_prefix("act_")
    return f.join(act).fillna(0)


def subnet_features(px: pd.DataFrame, min_events: int = 10) -> pd.DataFrame:
    g = px.groupby("subnet16")
    f = pd.DataFrame({
        "events": g.size(),
        "error_rate": g.is_error.mean(),
        "rate_5xx": g.is_5xx.mean(),
        "mean_bytes": g.bytes.mean(),
        "max_bytes": g.bytes.max(),
        "zero_bytes": g.bytes.apply(lambda b: (b == 0).mean()),
        "n_domains": g.domain.nunique(),
        "n_clients": g.client_ip.nunique(),
    })
    return f[f.events >= min_events]


def cluster(features: pd.DataFrame, k: int = 3, contamination: float = 0.1, seed: int = 42) -> pd.DataFrame:
    """KMeans klasteri + IsolationForest anomaliya skoru + PCA 2D koordinatlar."""
    if len(features) < max(k, 3):
        return features.assign(cluster="0", anomaly_score=0.0, is_outlier=False, pc1=0.0, pc2=0.0)
    X = StandardScaler().fit_transform(features.values.astype(float))
    lab = KMeans(n_clusters=k, n_init=10, random_state=seed).fit_predict(X)
    iso = IsolationForest(contamination=contamination, random_state=seed).fit(X)
    score = -iso.score_samples(X)  # yüksək = daha anomal
    pcs = PCA(n_components=2, random_state=seed).fit_transform(X)
    out = features.copy()
    out["cluster"] = lab.astype(str)
    out["anomaly_score"] = score.round(4)
    out["is_outlier"] = iso.predict(X) == -1
    out["pc1"], out["pc2"] = pcs[:, 0], pcs[:, 1]
    return out.sort_values("anomaly_score", ascending=False)
