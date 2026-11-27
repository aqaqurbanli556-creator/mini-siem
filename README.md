# 🛡️ Mini SIEM (Streamlit)

CloudTrail + Proxy loglarını analiz edən mini SIEM: dashboard, aşkarlama qaydaları, klasterləmə, entity risk skoru, drill-down və axtarış.

## Lokal işə salmaq
```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

## Struktur
```
app.py              # Streamlit UI (7 tab)
siem/loaders.py     # CSV/JSONL oxuma + normallaşdırma
siem/detections.py  # aşkarlama qaydaları + entity risk
siem/ml.py          # KMeans + IsolationForest + PCA
data/               # cloudtrail.csv, cloudtrail.jsonl, proxy.csv
```

## Aşkarlama qaydaları
| Qayda | Mənbə | Məntiq | MITRE |
|---|---|---|---|
| Error burst | CloudTrail | Pəncərədə çoxlu uğursuz çağırış | T1526/T1087 |
| Privilege chain | CloudTrail | AssumeRole → CreateUser → PutBucketPolicy | T1078.004→T1136.003→T1098 |
| Failed sensitive action | CloudTrail | Həssas əməliyyatda xəta | T1098 |
| Multi-region activity | CloudTrail | Qısa müddətdə ≥N region | T1078 |
| IAM mutation burst | CloudTrail | Qısa müddətdə çoxlu IAM dəyişikliyi | T1098 |
| Volume spike | CloudTrail | İstifadəçi-saat z-score | T1530 |
| Large transfer | Proxy | Bayt üzrə yüksək percentil | T1048 |
| Traffic spike / 5xx rate spike | Proxy | Saatlıq z-score | T1071/T1499 |
| High error-rate subnet | Proxy | /16 subnet xəta nisbəti z-score | T1595 |
| Repeated failing client | Proxy | Təkrarlanan uğursuz sorğular | T1110 |

Parametrlər sol paneldə dəyişdirilir. Risk skoru: Low=1, Medium=3, High=7, Critical=15 cəmi.

## Qeyd
- Proxy və CloudTrail-də ortaq açar yoxdur (proxy `client_ip` daxili, CloudTrail `source_ip` xarici), buna görə korrelyasiya zaman üzrə aparılır.
- Verilən dataset praktiki olaraq bərabər paylanmış sintetik datadır; qəti "hücum" izi yoxdur, nəticələr statistik kənarlaşmaları göstərir.
- Öz logunu yükləmək üçün sol paneldən **Fayl yüklə** seç (sütunlar `SCHEMA.json` ilə eyni olmalıdır).

## Streamlit Community Cloud
1. Repo-nu GitHub-a push et.
2. https://share.streamlit.io → **New app** → repo, branch `main`, main file `app.py`.
