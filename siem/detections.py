"""Aşkarlama qaydaları. Hər qayda alert DataFrame qaytarır.

Alert sütunları: time, source, rule, severity, entity_type, entity, details, mitre
"""
import numpy as np
import pandas as pd

from .loaders import IAM_MUTATIONS, SENSITIVE_ACTIONS

SEV_WEIGHT = {"Low": 1, "Medium": 3, "High": 7, "Critical": 15}
SEV_ORDER = ["Critical", "High", "Medium", "Low"]
COLS = ["time", "source", "rule", "severity", "entity_type", "entity", "details", "mitre"]

DEFAULT_PARAMS = {
    # CloudTrail
    "err_burst_window_min": 60,
    "err_burst_threshold": 4,
    "chain_window_min": 15,
    "region_hop_window_min": 5,
    "region_hop_min_regions": 3,
    "iam_burst_window_min": 30,
    "iam_burst_threshold": 6,
    "ct_spike_z": 3.5,
    # Proxy
    "px_bytes_percentile": 99.9,
    "px_spike_z": 3.5,
    "px_subnet_min_events": 20,
    "px_subnet_z": 3.0,
    "px_client_min_requests": 3,
}


def _alerts(rows):
    return pd.DataFrame(rows, columns=COLS)


def _z(s: pd.Series) -> pd.Series:
    sd = s.std(ddof=0)
    return (s - s.mean()) / sd if sd else s * 0


# ------------------------------------------------------------------ CloudTrail
def ct_error_burst(ct, p):
    """Eyni istifadəçidən qısa müddətdə çoxlu uğursuz API çağırışı (kəşfiyyat/icazə yoxlama)."""
    rows = []
    err = ct[ct.is_error]
    w = f"{int(p['err_burst_window_min'])}min"
    for user, g in err.groupby("user"):
        bins = g.set_index("timestamp").resample(w).size()
        for t, n in bins[bins >= p["err_burst_threshold"]].items():
            sev = "High" if n >= 2 * p["err_burst_threshold"] else "Medium"
            rows.append((t, "cloudtrail", "Error burst", sev, "user", user,
                         f"{n} xəta / {w}: " + ", ".join(sorted(g[(g.timestamp >= t) & (g.timestamp < t + pd.Timedelta(w))].error.unique())),
                         "T1526 / T1087"))
    return _alerts(rows)


def ct_priv_chain(ct, p):
    """AssumeRole -> CreateUser -> PutBucketPolicy zənciri (fişinqdən sonra OAuth/rol sui-istifadəsi)."""
    rows = []
    win = pd.Timedelta(minutes=int(p["chain_window_min"]))
    for user, g in ct[~ct.is_error].groupby("user"):
        g = g.sort_values("timestamp")
        t = g.timestamp.values
        a = g.action.values
        for i in np.where(a == "AssumeRole")[0]:
            end = np.searchsorted(t, t[i] + np.timedelta64(win.value, "ns"))
            seg = a[i + 1:end]
            if "CreateUser" in seg:
                j = list(seg).index("CreateUser")
                if "PutBucketPolicy" in seg[j + 1:]:
                    rows.append((pd.Timestamp(t[i]), "cloudtrail", "Privilege chain", "High", "user", user,
                                 f"AssumeRole → CreateUser → PutBucketPolicy ({int(p['chain_window_min'])} dəq. daxilində)",
                                 "T1078.004 → T1136.003 → T1098"))
    return _alerts(rows)


def ct_failed_sensitive(ct, p):
    """Həssas əməliyyatda xəta (AccessDenied / MalformedPolicyDocument)."""
    g = ct[ct.is_error & ct.action.isin(SENSITIVE_ACTIONS)]
    rows = []
    for r in g.itertuples():
        sev = "Medium" if r.script_ua else "Low"
        rows.append((r.timestamp, "cloudtrail", "Failed sensitive action", sev, "user", r.user,
                     f"{r.action} → {r.error} | {r.region} | UA: {r.user_agent[:40]}", "T1098 / T1562"))
    return _alerts(rows)


def ct_region_hop(ct, p):
    """Qısa müddətdə eyni istifadəçinin ≥N fərqli regiondan fəaliyyəti."""
    rows = []
    win = f"{int(p['region_hop_window_min'])}min"
    for user, g in ct.groupby("user"):
        ts = g.timestamp.values
        rg = g.region.values
        last = -1
        for i in range(len(g)):
            start = np.searchsorted(ts, ts[i] - np.timedelta64(int(p["region_hop_window_min"]), "m"))
            n = len(set(rg[start:i + 1]))
            if n >= p["region_hop_min_regions"] and i > last:
                rows.append((pd.Timestamp(ts[i]), "cloudtrail", "Multi-region activity", "Medium", "user", user,
                             f"{n} region {win} ərzində: {sorted(set(rg[start:i + 1]))}", "T1078"))
                last = i
    return _alerts(rows)


def ct_iam_burst(ct, p):
    """Qısa müddətdə çoxlu IAM/bucket policy dəyişikliyi."""
    rows = []
    w = f"{int(p['iam_burst_window_min'])}min"
    g = ct[ct.action.isin(IAM_MUTATIONS) & ~ct.is_error]
    for user, gg in g.groupby("user"):
        bins = gg.set_index("timestamp").resample(w).size()
        for t, n in bins[bins >= p["iam_burst_threshold"]].items():
            rows.append((t, "cloudtrail", "IAM mutation burst", "High", "user", user,
                         f"{n} IAM/policy dəyişikliyi / {w}", "T1098 / T1136"))
    return _alerts(rows)


def ct_volume_spike(ct, p):
    """İstifadəçi-saat üzrə hadisə sayı normadan kəskin yüksək (z-score)."""
    rows = []
    for user, g in ct.groupby("user"):
        h = g.set_index("timestamp").resample("h").size()
        z = _z(h)
        for t, zz in z[z >= p["ct_spike_z"]].items():
            rows.append((t, "cloudtrail", "Volume spike", "Medium", "user", user,
                         f"{int(h[t])} hadisə/saat (z={zz:.1f}, orta={h.mean():.1f})", "T1530"))
    return _alerts(rows)


# ------------------------------------------------------------------ Proxy
def px_large_transfer(px, p):
    thr = np.percentile(px.bytes, p["px_bytes_percentile"])
    g = px[px.bytes >= thr]
    rows = [(r.timestamp, "proxy", "Large transfer", "Low", "client_ip", r.client_ip,
             f"{int(r.bytes)} bayt → {r.domain} ({r.status})", "T1048") for r in g.itertuples()]
    return _alerts(rows)


def px_volume_spike(px, p):
    h = px.set_index("timestamp").resample("h").size()
    z = _z(h)
    rows = [(t, "proxy", "Traffic spike", "Medium", "global", "proxy",
             f"{int(h[t])} sorğu/saat (z={zz:.1f})", "T1071") for t, zz in z[z >= p["px_spike_z"]].items()]
    return _alerts(rows)


def px_error_rate_spike(px, p):
    h = px.set_index("timestamp").resample("h").agg(n=("status", "size"), e=("is_5xx", "sum"))
    h = h[h.n > 0]
    r = h.e / h.n
    z = _z(r)
    rows = [(t, "proxy", "5xx rate spike", "Medium", "global", "proxy",
             f"5xx nisbəti {r[t]:.0%} (z={zz:.1f})", "T1499") for t, zz in z[z >= p["px_spike_z"]].items()]
    return _alerts(rows)


def px_subnet_errors(px, p):
    g = px.groupby("subnet16").agg(n=("status", "size"), err=("is_error", "mean"))
    g = g[g.n >= p["px_subnet_min_events"]]
    if g.empty:
        return _alerts([])
    z = _z(g.err)
    rows = []
    for sn, zz in z[z >= p["px_subnet_z"]].items():
        t = px[px.subnet16 == sn].timestamp.max()
        rows.append((t, "proxy", "High error-rate subnet", "Medium", "subnet", sn,
                     f"xəta nisbəti {g.err[sn]:.0%} ({int(g.n[sn])} sorğu, z={zz:.1f})", "T1595"))
    return _alerts(rows)


def px_noisy_client(px, p):
    g = px.groupby("client_ip").agg(n=("status", "size"), e=("is_error", "sum"), last=("timestamp", "max"))
    g = g[(g.n >= p["px_client_min_requests"]) & (g.e >= g.n - 1)]
    rows = [(r.last, "proxy", "Repeated failing client", "Low", "client_ip", ip,
             f"{int(r.n)} sorğu, {int(r.e)} xəta", "T1110") for ip, r in g.iterrows()]
    return _alerts(rows)


CT_RULES = [ct_error_burst, ct_priv_chain, ct_failed_sensitive, ct_region_hop, ct_iam_burst, ct_volume_spike]
PX_RULES = [px_large_transfer, px_volume_spike, px_error_rate_spike, px_subnet_errors, px_noisy_client]


def run_all(ct, px, p=None, disabled=()):
    p = {**DEFAULT_PARAMS, **(p or {})}
    frames = []
    if ct is not None and len(ct):
        frames += [f(ct, p) for f in CT_RULES if f.__name__ not in disabled]
    if px is not None and len(px):
        frames += [f(px, p) for f in PX_RULES if f.__name__ not in disabled]
    frames = [f for f in frames if len(f)]
    if not frames:
        return _alerts([])
    out = pd.concat(frames, ignore_index=True)
    out["severity"] = pd.Categorical(out.severity, SEV_ORDER, ordered=True)
    return out.sort_values(["time"], ascending=False).reset_index(drop=True)


def entity_risk(alerts: pd.DataFrame) -> pd.DataFrame:
    if alerts.empty:
        return pd.DataFrame(columns=["entity", "entity_type", "alerts", "risk_score"])
    a = alerts.copy()
    a["w"] = a.severity.astype(str).map(SEV_WEIGHT)
    return (a.groupby(["entity_type", "entity"]).agg(alerts=("rule", "size"), risk_score=("w", "sum"),
                                                     rules=("rule", lambda s: ", ".join(sorted(set(s)))))
            .reset_index().sort_values("risk_score", ascending=False))
