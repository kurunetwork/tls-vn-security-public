import altair as alt
import streamlit as st

from dashboard.labels import RULE_LABELS, STANDARD_LABELS, SUFFIX_INDICATOR_LABELS, SUMMARY_STATUS_LABELS
from dashboard.view import MISSING, baseline_date_text, format_int, format_risk_score, mode_label, version_transition_rows


STAT_MODES = ("live", "baseline")
INDICATORS = {
    "tls13_supported": "Hỗ trợ TLS 1.3",
    "hsts": "Đạt quy tắc HSTS",
    "tls10_accepted": "Chấp nhận TLS 1.0",
}
TLS_LABELS = {"TLSv1": "TLS 1.0", "TLSv1.1": "TLS 1.1", "TLSv1.2": "TLS 1.2", "TLSv1.3": "TLS 1.3"}
RISK_LABELS = {"0": "0", "1-19": "1–19", "20-39": "20–39", "40-59": "40–59",
               "60-79": "60–79", "80+": "80 trở lên", "null": "Chưa có điểm"}
BAR_COLOR = "#1E3A8A"


def indicator_value(indicator, total=None):
    if not indicator["measured"]:
        return MISSING
    value = f'{indicator["share"]:.1%}'.replace(".", ",").replace(",0%", "%")
    if total and indicator["measured"] < total:
        # A share over a small measured subset must not read as a share of every domain.
        value += f' ({indicator["measured"]:,}/{total:,} có dữ liệu)'.replace(",", ".")
    return value


def suffix_rows(by_suffix):
    rows = []
    for suffix, group in by_suffix.items():
        row = {"Hậu tố": suffix, "Số tên miền": group["domains"]}
        for key, label in SUFFIX_INDICATOR_LABELS.items():
            indicator = group[key]
            count = format_int(indicator["count"])
            measured = format_int(indicator["measured"])
            row[label] = f"{indicator_value(indicator)} ({count}/{measured})"
        rows.append(row)
    return rows


def show_bars(title, rows, category_title, value_title="Số tên miền", detail_tooltips=()):
    st.subheader(title)
    if not rows:
        st.caption("Chưa có dữ liệu.")
        return
    chart = alt.Chart(alt.Data(values=rows)).encode(
        x=alt.X("count:Q", title=value_title, axis=alt.Axis(tickMinStep=1),
                scale=alt.Scale(domain=[0, max(max(row["count"] for row in rows), 1) * 1.2])),
        y=alt.Y("label:N", title=category_title, sort=[row["label"] for row in rows],
                axis=alt.Axis(labelLimit=330)),
    )
    bars = chart.mark_bar(color=BAR_COLOR).encode(tooltip=[
        alt.Tooltip("label:N", title=category_title),
        alt.Tooltip("count:Q", title=value_title, format="d"),
        *detail_tooltips,
    ])
    labels = chart.mark_text(align="left", dx=5, color="#0F172A").encode(text=alt.Text("count:Q", format="d"))
    st.altair_chart((bars + labels).properties(height=alt.Step(28)), width="stretch")


def show_statistics(api):
    datasets = {key: api("GET", "/statistics", params={"mode": key}) for key in STAT_MODES}
    baseline_date = baseline_date_text(datasets.get("baseline"))
    mode_labels = {
        "live": mode_label("live"),
        "baseline": f'{mode_label("baseline")} · {baseline_date}',
    }
    mode = st.radio("Bộ dữ liệu thống kê", list(STAT_MODES), format_func=mode_labels.__getitem__, horizontal=True)
    data = datasets[mode]
    if data is not None:
        if data.get("baseline_note"):
            st.caption(data["baseline_note"])
        columns = st.columns(4)
        columns[0].metric(
            "Số tên miền",
            format_int(data["domains"]),
            help="Số tên miền có đánh giá mới nhất trong bộ dữ liệu này.",
        )
        for column, key in zip(columns[1:3], ("tls13_supported", "hsts")):
            indicator = data[key]
            column.metric(INDICATORS[key], indicator_value(indicator),
                          help=f'Đo được trên {format_int(indicator["measured"])} tên miền.')
        median = data["risk_score"]["median"]
        columns[3].metric(
            "Điểm rủi ro trung vị",
            format_risk_score(median, missing=MISSING),
            help="Trung vị điểm rủi ro quan sát; điểm có thể vượt 100 khi nhiều quy tắc không đạt.",
        )
        partial = [f'{INDICATORS[key]}: {data[key]["measured"]:,}/{data["domains"]:,}'.replace(",", ".")
                   for key in ("tls13_supported", "hsts") if 0 < data[key]["measured"] < data["domains"]]
        if partial:
            st.caption("Tỷ lệ chỉ tính trên các tên miền có dữ liệu cho chỉ số đó: " + "; ".join(partial) + ".")

        if data.get("by_suffix"):
            st.subheader("Thống kê theo hậu tố tên miền .vn")
            st.table(suffix_rows(data["by_suffix"]))
            st.caption("Mẫu không ngẫu nhiên. Tỷ lệ tính trên số tên miền đo được. "
                       "Trong ngoặc là số tên miền có đặc tính đó / số đo được. "
                       "TLS 1.0 hoặc 1.1 chỉ tính khi đo được cả hai phiên bản. "
                       "P-256 chỉ thấy CA trong chuỗi máy chủ gửi.")

        show_bars("Phiên bản TLS đàm phán", [
            {"label": TLS_LABELS.get(version, version), **counts}
            for version, counts in sorted(data["tls_version"].items(), key=lambda item: TLS_LABELS.get(item[0], item[0]))
        ], "Phiên bản TLS", detail_tooltips=[alt.Tooltip("share:Q", title="Tỷ lệ trong số đã đo", format=".1%")])
        show_bars("Phân bố điểm rủi ro", [
            {"label": label, "count": data["risk_score"]["histogram"][key]} for key, label in RISK_LABELS.items()
        ] if data["domains"] else [], "Khoảng điểm rủi ro")
        for column, standard in zip(st.columns(2), ("nist-2019", "bsi-2026")):
            with column:
                show_bars(STANDARD_LABELS[standard], [
                    {"label": SUMMARY_STATUS_LABELS.get(status, status), "count": count}
                    for status, count in sorted(data["standards"][standard].items(), key=lambda item: (-item[1], item[0]))
                ], "Trạng thái")
        show_bars("10 quy tắc có nhiều tên miền không đạt nhất", [
            {**rule, "label": f'{RULE_LABELS.get(rule["rule_id"], rule["rule_id"])} · {rule["rule_id"]}',
             "measurement": f'Đo được trên {rule["measured"]} tên miền'}
            for rule in data["top_failing_rules"]
        ], "Quy tắc", "Số tên miền không đạt", [
            alt.Tooltip("measurement:N", title="Phạm vi đo"),
            alt.Tooltip("share:Q", title="Tỷ lệ không đạt trong số đã đo", format=".1%"),
        ])

    if all(dataset is not None for dataset in datasets.values()):
        st.subheader(f'{mode_label("live")} vs {mode_label("baseline")}')
        st.table([
            {"Chỉ số": label, **{
                mode_labels[key]: indicator_value(dataset[indicator], dataset["domains"]) for key, dataset in datasets.items()
            }}
            for indicator, label in INDICATORS.items()
            if indicator != "tls10_accepted" or all(dataset[indicator]["measured"] for dataset in datasets.values())
        ])
        st.caption("Hai bộ dữ liệu khác nhau về tập tên miền, thời điểm và công cụ đo. "
                   "Chênh lệch chỉ mang tính tham khảo.")

    transition = next((dataset["version_transition"] for dataset in datasets.values()
                       if dataset is not None and "version_transition" in dataset), None)
    if transition is not None:
        st.subheader("Baseline → Live")
        st.caption(f'{format_int(transition["pairs"])} cặp bản đo cùng tên miền có phiên bản TLS ở cả hai bộ dữ liệu.')
        rows = version_transition_rows(transition["matrix"])
        if rows:
            st.table(rows)
        st.caption("Hai bộ dữ liệu khác công cụ và thời điểm đo. Kết quả chỉ là tham khảo.")
