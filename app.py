import re

import pandas as pd
import streamlit as st

from detector import THRESHOLD, WINDOW_MINUTES, build_alerts, parse_lines

SUCCESS_PATTERNS = {
    "simple": re.compile(r"LOGIN SUCCESS"),
    "linux": re.compile(r"sshd\[\d+\]: Accepted "),
}


def analyze(text, fmt="simple", threshold=THRESHOLD, window=WINDOW_MINUTES):
    """Log text ko analyse karke summary dict return karo."""
    lines = text.splitlines()
    events, ignored = parse_lines(lines, fmt)
    success = sum(1 for line in lines if SUCCESS_PATTERNS[fmt].search(line))
    failed = len(events)
    alerts = build_alerts(events, threshold, window)

    df = pd.DataFrame(events, columns=["time", "user", "ip"])
    if df.empty:
        per_minute = pd.Series(dtype=int)
    else:
        per_minute = df.groupby(df["time"].dt.floor("min")).size()

    return {
        "total": failed + success,
        "success": success,
        "failed": failed,
        "ignored": max(ignored - success, 0),
        "alerts": alerts,
        "per_minute": per_minute,
    }


def main():
    st.set_page_config(page_title="LogSentry Dashboard", page_icon="🛡️")
    st.title("🛡️ LogSentry Dashboard")
    st.caption("Upload an authentication log to see login activity and alerts.")

    fmt = st.selectbox("Log format", ["simple", "linux"])
    threshold = st.number_input("Threshold (failures)", 1, 100, THRESHOLD)
    window = st.number_input("Window (minutes)", 1, 60, WINDOW_MINUTES)
    uploaded = st.file_uploader("Upload log file", type=["log", "txt"])

    if uploaded is None:
        st.info("Upload a log file to begin. Try sample_auth.log (simple format).")
        return

    text = uploaded.getvalue().decode("utf-8", errors="replace")
    if not text.strip():
        st.error("The uploaded file is empty.")
        return

    result = analyze(text, fmt, int(threshold), int(window))
    if result["total"] == 0:
        st.error(f"No login lines found. Is the '{fmt}' format correct?")
        return

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total logins", result["total"])
    c2.metric("Failures", result["failed"])
    c3.metric("Successes", result["success"])
    c4.metric("Alerts", len(result["alerts"]))
    if result["ignored"]:
        st.caption(f"{result['ignored']} line(s) ignored (malformed or not a failed login).")

    st.subheader("Failed logins per minute")
    if result["per_minute"].empty:
        st.write("No failed logins.")
    else:
        st.bar_chart(result["per_minute"])

    st.subheader("Flagged IPs")
    if result["alerts"]:
        st.dataframe(pd.DataFrame(result["alerts"]), use_container_width=True)
    else:
        st.success("No IPs flagged.")


if __name__ == "__main__":
    main()
