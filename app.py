"""Mini SIEM – Streamlit dashboard (CloudTrail + Proxy)."""
from pathlib import Path

import pandas as pd
import streamlit as st

from siem import detections as D
from siem import loaders as L
from siem import ml

st.set_page_config(page_title="Mini SIEM", page_icon="🛡️", layout="wide")
DATA_DIR = Path(__file__).parent / "data"


# ------------------------------------------------------------------ data
@st.cache_data(show_spinner=False)
def _ct(name: str, raw: bytes):
    return L.load_cloudtrail(name, raw)


@st.cache_data(show_spinner=False)
def _px(name: str, raw: bytes):
    return L.load_proxy(name, raw)


@st.cache_data(show_spinner="Aşkarlama qaydaları işləyir...")
def _detect(ct, px, params, disabled):
    return D.run_all(ct, px, params, disabled)


st.sidebar.title("🛡️ Mini SIEM")
src = st.sidebar.radio("Məlumat mənbəyi", ["Repo (data/ qovluğu)", "Fayl yüklə"])
ct = px = None
if src.startswith("Repo"):
    f = DATA_DIR / "cloudtrail.csv"
    if f.exists():
        ct = _ct(f.name, f.read_bytes())
    f = DATA_DIR / "proxy.csv"
    if f.exists():
        px = _px(f.name, f.read_bytes())
else:
    up_ct = st.sidebar.file_uploader("CloudTrail (.csv / .jsonl)", type=["csv", "jsonl", "json"])
    up_px = st.sidebar.file_uploader("Proxy (.csv)", type=["csv"])
    if up_ct:
        ct = _ct(up_ct.name, up_ct.getvalue())
    if up_px:
        px = _px(up_px.name, up_px.getvalue())

if ct is None and px is None:
    st.info("Məlumat tapılmadı. `data/` qovluğuna `cloudtrail.csv` və `proxy.csv` qoyun və ya fayl yükləyin.")
    st.stop()

# vaxt filtri
all_ts = pd.concat([d.timestamp for d in (ct, px) if d is not None])
dmin, dmax = all_ts.min().date(), all_ts.max().date()
rng = st.sidebar.date_input("Tarix aralığı (UTC)", (dmin, dmax), min_value=dmin, max_value=dmax)
if isinstance(rng, tuple) and len(rng) == 2:
    t0, t1 = pd.Timestamp(rng[0]), pd.Timestamp(rng[1]) + pd.Timedelta(days=1)
else:
    t0, t1 = pd.Timestamp(dmin), pd.Timestamp(dmax) + pd.Timedelta(days=1)
if ct is not None:
    ct = ct[(ct.timestamp >= t0) & (ct.timestamp < t1)].reset_index(drop=True)
if px is not None:
    px = px[(px.timestamp >= t0) & (px.timestamp < t1)].reset_index(drop=True)

# qayda parametrləri
P = dict(D.DEFAULT_PARAMS)
with st.sidebar.expander("⚙️ Qayda parametrləri"):
    P["err_burst_threshold"] = st.slider("Error burst: min xəta sayı", 2, 15, P["err_burst_threshold"])
    P["err_burst_window_min"] = st.slider("Error burst: pəncərə (dəq)", 5, 240, P["err_burst_window_min"])
    P["chain_window_min"] = st.slider("Privilege chain: pəncərə (dəq)", 1, 60, P["chain_window_min"])
    P["region_hop_min_regions"] = st.slider("Multi-region: min region", 2, 4, P["region_hop_min_regions"])
    P["region_hop_window_min"] = st.slider("Multi-region: pəncərə (dəq)", 1, 30, P["region_hop_window_min"])
    P["ct_spike_z"] = st.slider("CloudTrail spike z-score", 2.0, 6.0, P["ct_spike_z"], 0.1)
    P["px_bytes_percentile"] = st.slider("Proxy böyük transfer percentil", 95.0, 99.99, P["px_bytes_percentile"], 0.01)
    P["px_spike_z"] = st.slider("Proxy spike z-score", 2.0, 6.0, P["px_spike_z"], 0.1)
all_rules = [f.__name__ for f in D.CT_RULES + D.PX_RULES]
disabled = tuple(st.sidebar.multiselect("Söndürülmüş qaydalar", all_rules))

alerts = _detect(ct, px, P, disabled)
risk = D.entity_risk(alerts)

st.title("Mini SIEM")
st.caption(f"Pəncərə: {t0:%Y-%m-%d} → {(t1 - pd.Timedelta(days=1)):%Y-%m-%d} (UTC)")

tab_ov, tab_al, tab_ct, tab_px, tab_ml, tab_cor, tab_search = st.tabs(
    ["📊 Overview", "🚨 Alerts", "☁️ CloudTrail", "🌐 Proxy", "🧬 Clustering", "🔗 Korrelyasiya", "🔎 Axtarış"])

# ------------------------------------------------------------------ Overview
with tab_ov:
    c = st.columns(6)
    c[0].metric("CloudTrail hadisə", f"{len(ct):,}" if ct is not None else "—")
    c[1].metric("Proxy sorğu", f"{len(px):,}" if px is not None else "—")
    c[2].metric("CT xəta nisbəti", f"{ct.is_error.mean():.1%}" if ct is not None and len(ct) else "—")
    c[3].metric("Proxy 4xx/5xx", f"{px.is_error.mean():.1%}" if px is not None and len(px) else "—")
    sev_counts = alerts.severity.astype(str).value_counts() if len(alerts) else pd.Series(dtype=int)
    c[4].metric("Alert (cəmi)", len(alerts))
    c[5].metric("High/Critical", int(sev_counts.get("High", 0) + sev_counts.get("Critical", 0)))

    res = st.radio("Zaman addımı", ["h", "6h", "D"], index=0, horizontal=True,
                   format_func=lambda x: {"h": "Saatlıq", "6h": "6 saatlıq", "D": "Gündəlik"}[x])
    ts = {}
    if ct is not None and len(ct):
        ts["CloudTrail"] = ct.set_index("timestamp").resample(res).size()
        ts["CT xətalar"] = ct[ct.is_error].set_index("timestamp").resample(res).size()
    if px is not None and len(px):
        ts["Proxy"] = px.set_index("timestamp").resample(res).size()
    st.subheader("Həcm zaman üzrə")
    st.line_chart(pd.DataFrame(ts).fillna(0))

    a, b = st.columns(2)
    with a:
        st.subheader("Top riskli entity-lər")
        st.dataframe(risk.head(10), hide_index=True, use_container_width=True)
    with b:
        st.subheader("Alert-lər qaydaya görə")
        if len(alerts):
            st.bar_chart(alerts.rule.value_counts())

# ------------------------------------------------------------------ Alerts
with tab_al:
    if alerts.empty:
        st.success("Alert yoxdur.")
    else:
        f1, f2, f3 = st.columns(3)
        sev = f1.multiselect("Severity", D.SEV_ORDER, default=D.SEV_ORDER)
        srcs = f2.multiselect("Mənbə", sorted(alerts.source.unique()), default=sorted(alerts.source.unique()))
        rules = f3.multiselect("Qayda", sorted(alerts.rule.unique()), default=sorted(alerts.rule.unique()))
        view = alerts[alerts.severity.astype(str).isin(sev) & alerts.source.isin(srcs) & alerts.rule.isin(rules)]
        st.write(f"**{len(view)}** alert")
        st.dataframe(view, hide_index=True, use_container_width=True, height=380)
        st.download_button("⬇️ Alert-ləri CSV kimi yüklə", view.to_csv(index=False).encode(), "alerts.csv", "text/csv")

        st.subheader("Drill-down: entity")
        ents = risk.entity.tolist()
        if ents:
            ent = st.selectbox("Entity seç", ents)
            et = risk[risk.entity == ent].entity_type.iloc[0]
            st.write(f"Risk skoru: **{int(risk[risk.entity == ent].risk_score.iloc[0])}**")
            st.dataframe(alerts[alerts.entity == ent], hide_index=True, use_container_width=True)
            if et == "user" and ct is not None:
                ev = ct[ct.user == ent]
                st.caption(f"{ent} – CloudTrail zaman xətti")
                st.dataframe(ev[["timestamp", "action", "error", "source_ip", "region", "user_agent"]].tail(300),
                             hide_index=True, use_container_width=True)
            elif et == "client_ip" and px is not None:
                st.dataframe(px[px.client_ip == ent][["timestamp", "url", "status", "bytes"]], hide_index=True)
            elif et == "subnet" and px is not None:
                st.dataframe(px[px.subnet16 == ent][["timestamp", "client_ip", "url", "status", "bytes"]].tail(300),
                             hide_index=True, use_container_width=True)

# ------------------------------------------------------------------ CloudTrail
with tab_ct:
    if ct is None or ct.empty:
        st.info("CloudTrail məlumatı yoxdur.")
    else:
        a, b = st.columns(2)
        a.subheader("Top istifadəçilər")
        a.bar_chart(ct.user.value_counts())
        b.subheader("Action paylanması")
        b.bar_chart(ct.action.value_counts())
        a, b = st.columns(2)
        a.subheader("Xətalar (error)")
        a.bar_chart(ct[ct.is_error].error.value_counts())
        b.subheader("Region paylanması")
        b.bar_chart(ct.region.value_counts())
        st.subheader("User-Agent")
        st.bar_chart(ct.user_agent.str[:45].value_counts())
        st.subheader("Saatlar üzrə aktivlik (UTC)")
        st.bar_chart(ct.groupby("hour").size())
        st.subheader("İstifadəçi × action matrisi")
        st.dataframe(pd.crosstab(ct.user, ct.action), use_container_width=True)
        st.subheader("İstifadəçi üzrə xəta nisbəti")
        st.bar_chart(ct.groupby("user").is_error.mean())

# ------------------------------------------------------------------ Proxy
with tab_px:
    if px is None or px.empty:
        st.info("Proxy məlumatı yoxdur.")
    else:
        a, b = st.columns(2)
        a.subheader("HTTP status")
        a.bar_chart(px.status.value_counts().sort_index())
        b.subheader("Top-level domain (TLD)")
        b.bar_chart(px.tld.value_counts())
        a, b = st.columns(2)
        a.subheader("Top client IP")
        a.dataframe(px.client_ip.value_counts().head(15).rename("sorğu"), use_container_width=True)
        b.subheader("Top domain")
        b.dataframe(px.domain.value_counts().head(15).rename("sorğu"), use_container_width=True)
        st.subheader("Saatlıq trafik (bayt)")
        st.line_chart(px.set_index("timestamp").bytes.resample("h").sum())
        st.subheader("Saatlıq xəta nisbəti")
        st.line_chart(px.set_index("timestamp").is_error.resample("h").mean())
        st.subheader("Bayt paylanması")
        st.bar_chart(px.bytes.value_counts(bins=30).sort_index().rename(lambda i: f"{int(i.left):06d}"))
        st.subheader("Ən böyük cavablar")
        st.dataframe(px.nlargest(20, "bytes")[["timestamp", "client_ip", "url", "status", "bytes"]],
                     hide_index=True, use_container_width=True)

# ------------------------------------------------------------------ Clustering
with tab_ml:
    st.write("Hər entity üçün xüsusiyyətlər çıxarılır → **KMeans** ilə klasterləşir, **IsolationForest** ilə anomaliya skoru verilir.")
    k = st.slider("Klaster sayı (k)", 2, 6, 3)
    cont = st.slider("Gözlənilən outlier payı", 0.01, 0.3, 0.1, 0.01)
    if ct is not None and len(ct):
        st.subheader("İstifadəçilər (CloudTrail)")
        res_u = ml.cluster(ml.user_features(ct), min(k, max(2, ct.user.nunique() - 1)), cont)
        st.scatter_chart(res_u.reset_index(), x="pc1", y="pc2", color="cluster", size=60)
        st.dataframe(res_u.drop(columns=["pc1", "pc2"]), use_container_width=True)
    if px is not None and len(px):
        st.subheader("Subnet /16 (Proxy)")
        res_s = ml.cluster(ml.subnet_features(px), k, cont)
        st.scatter_chart(res_s.reset_index(), x="pc1", y="pc2", color="cluster", size=40)
        st.dataframe(res_s[res_s.is_outlier].drop(columns=["pc1", "pc2"]), use_container_width=True)

# ------------------------------------------------------------------ Korrelyasiya
with tab_cor:
    st.write("Proxy və CloudTrail loglarında ortaq açar (IP/istifadəçi) yoxdur, ona görə korrelyasiya **zaman** üzrə aparılır: "
             "fişinq səhifələrinə trafik artdıqdan sonra bulud xətaları/həssas əməliyyatlar artır?")
    if ct is not None and px is not None and len(ct) and len(px):
        lag = st.slider("Proxy → CloudTrail gecikmə (saat)", 0, 24, 0)
        h = pd.DataFrame({
            "proxy_requests": px.set_index("timestamp").resample("h").size(),
            "proxy_errors": px[px.is_error].set_index("timestamp").resample("h").size(),
            "ct_errors": ct[ct.is_error].set_index("timestamp").resample("h").size(),
            "ct_sensitive": ct[ct.is_sensitive].set_index("timestamp").resample("h").size(),
        }).fillna(0)
        h["proxy_requests"] = h["proxy_requests"].shift(lag)
        h["proxy_errors"] = h["proxy_errors"].shift(lag)
        st.line_chart(h)
        st.dataframe(h.corr().round(3), use_container_width=True)
        both = h[(h.proxy_requests > h.proxy_requests.quantile(.95)) & (h.ct_errors > h.ct_errors.quantile(.95))]
        st.write(f"Hər ikisi 95-ci percentildən yuxarı olan saatlar: **{len(both)}**")
        if len(both):
            st.dataframe(both, use_container_width=True)

# ------------------------------------------------------------------ Search
with tab_search:
    which = st.radio("Log", [n for n, d in (("CloudTrail", ct), ("Proxy", px)) if d is not None], horizontal=True)
    df = ct if which == "CloudTrail" else px
    q = st.text_input("Mətn axtarışı (bütün sahələr, böyük/kiçik hərf fərqsiz)")
    if q:
        mask = df.astype(str).apply(lambda col: col.str.contains(q, case=False, regex=False)).any(axis=1)
        df = df[mask]
    st.write(f"{len(df):,} nəticə")
    st.dataframe(df.head(2000), hide_index=True, use_container_width=True)
