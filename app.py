import io
import html as html_lib
import math
from datetime import datetime
import streamlit as st
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.pdfgen import canvas
from analyzer import decode_qr_image, analyze_input

st.set_page_config(
    page_title="ScamShield — Digital Financial Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)


# =============================================================================
# HELPERS
# =============================================================================
def build_comparison_rows(report: dict) -> list:
    rows = []
    if report["input_type"] == "URL":
        comp = report.get("comparison")
        if comp:
            status = "MATCH" if comp["suspicious"] == comp["official"] else "MISMATCH"
            rows.append(("Root Domain", comp["suspicious"], comp["official"], status))
        else:
            rows.append(("Scanned Link", report["raw_payload"][:42], "Official bank HTTPS domain", "CHECK"))
        scheme = "HTTPS (Encrypted)" if report["raw_payload"].lower().startswith("https://") else "HTTP (Unencrypted)"
        rows.append(("Connection", scheme, "HTTPS (Encrypted)", "MATCH" if "HTTPS" in scheme else "MISMATCH"))
    else:
        d = report.get("upi_details", {})
        note = d.get("Note (tn)", "None")
        amt = d.get("Amount (am)", "Not pre-filled")
        pn = d.get("Payee Name (pn)", "Unknown")
        rows.append(("Payee Name", pn, "Matches real shop/merchant", "CHECK" if report["risk_score"] < 66 else "MISMATCH"))
        rows.append(("Transaction Note", note, "No refund/cashback/KYC claim", "MATCH" if note == "None" or report["risk_score"] < 66 else "MISMATCH"))
        rows.append(("Amount Field", amt, "Usually entered by you", "MATCH" if amt == "Not pre-filled" else "WARNING"))
    return rows


def build_signal_bars(report: dict) -> list:
    joined = " ".join(report["flags"]).lower()
    bars = []
    if report["input_type"] == "URL":
        bars.append(("Domain / Extension Risk", 90 if ".xyz" in joined or "ip address" in joined else (50 if "unencrypted" in joined else 10)))
        bars.append(("Brand Impersonation", 85 if "not '" in joined or "lookalike" in joined else 10))
        bars.append(("Urgent / Scam Keywords", 80 if "keywords" in joined else 10))
    else:
        bars.append(("Refund / KYC Trap", 95 if "trap wording" in joined else 10))
        bars.append(("Name vs. UPI Mismatch", 80 if "claims" in joined else 15))
        bars.append(("Pre-filled Amount", 70 if "pre-filled" in joined else 5))
    return bars


# =============================================================================
# PDF REPORT
# =============================================================================
def _draw_speedometer_gauge(c, cx, cy, radius, score):
    thickness = 16
    for start_deg, extent_deg, hex_col in [
        (120, 60, "#16A34A"),
        (60, 60, "#F59E0B"),
        (0, 60, "#DC2626"),
    ]:
        c.setStrokeColor(colors.HexColor(hex_col))
        c.setLineWidth(thickness)
        c.arc(cx - radius, cy - radius, cx + radius, cy + radius, startAng=start_deg, extent=extent_deg)

    angle_deg = 180 - (max(0, min(100, score)) * 1.8)
    angle_rad = math.radians(angle_deg)
    needle_len = radius - 6
    nx = cx + needle_len * math.cos(angle_rad)
    ny = cy + needle_len * math.sin(angle_rad)

    c.setStrokeColor(colors.HexColor("#0A0A0A"))
    c.setLineWidth(3)
    c.line(cx, cy, nx, ny)
    c.setFillColor(colors.HexColor("#0A0A0A"))
    c.circle(cx, cy, 5.5, fill=1, stroke=0)

    c.setFillColor(colors.HexColor("#6B7280"))
    c.setFont("Helvetica-Bold", 8)
    c.drawCentredString(cx - radius, cy - 14, "0")
    c.drawCentredString(cx, cy - 21, f"Score: {score}/100")
    c.drawCentredString(cx + radius, cy - 14, "100")


def generate_pdf_bytes(report: dict) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    width, height = A4
    margin = 34

    c.setStrokeColor(colors.HexColor("#0A0A0A"))
    c.setLineWidth(1.2)
    c.rect(margin - 10, margin - 10, width - 2 * (margin - 10), height - 2 * (margin - 10), fill=0, stroke=1)

    header_top = height - margin - 6
    header_h = 68
    c.setFillColor(colors.HexColor("#0A0A0A"))
    c.rect(margin, header_top - header_h, width - 2 * margin, header_h, fill=1, stroke=0)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 22)
    c.drawString(margin + 18, header_top - 34, "ScamShield")
    c.setFont("Helvetica", 10.5)
    c.drawString(margin + 18, header_top - 54, "Digital Financial Scam & QR Verification Report")
    c.setFont("Helvetica", 9)
    c.drawRightString(width - margin - 18, header_top - 34, datetime.now().strftime("%d %b %Y, %I:%M %p"))

    risk = report["risk_level"]
    box_bg = "#FEF2F2" if risk == "HIGH" else "#FFFBEB" if risk == "MEDIUM" else "#F0FDF4"
    accent = "#DC2626" if risk == "HIGH" else "#D97706" if risk == "MEDIUM" else "#16A34A"

    verdict_y = header_top - header_h - 126
    verdict_h = 100
    c.setFillColor(colors.HexColor(box_bg))
    c.setStrokeColor(colors.HexColor(accent))
    c.setLineWidth(1)
    c.roundRect(margin, verdict_y, width - 2 * margin, verdict_h, 8, fill=1, stroke=1)

    c.setFillColor(colors.HexColor(accent))
    c.setFont("Helvetica-Bold", 10.5)
    c.drawString(margin + 20, verdict_y + 74, f"{risk} RISK ASSESSMENT  •  {report['input_type'].upper()}")
    c.setFillColor(colors.HexColor("#0A0A0A"))
    c.setFont("Helvetica-Bold", 16)
    c.drawString(margin + 20, verdict_y + 46, f"{report['scam_type']}")
    c.setFont("Helvetica", 10.5)
    c.drawString(margin + 20, verdict_y + 22, f"Overall Risk Score: {report['risk_score']} out of 100")

    _draw_speedometer_gauge(c, width - margin - 95, verdict_y + 30, 50, report["risk_score"])

    y = verdict_y - 42
    c.setFillColor(colors.HexColor("#0A0A0A"))
    c.setFont("Helvetica-Bold", 13.5)
    c.drawString(margin, y, "Comparison: Scanned Input vs. Safe Standard")
    y -= 24

    col_x = [margin, margin + 125, margin + 285, margin + 455]
    table_w = width - 2 * margin
    c.setFillColor(colors.HexColor("#0A0A0A"))
    c.rect(margin, y - 24, table_w, 24, fill=1, stroke=0)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 9)
    c.drawString(col_x[0] + 8, y - 16, "CHECK")
    c.drawString(col_x[1] + 8, y - 16, "SCANNED INPUT")
    c.drawString(col_x[2] + 8, y - 16, "SAFE / OFFICIAL")
    c.drawString(col_x[3] + 8, y - 16, "STATUS")
    y -= 24

    for idx, (chk, scanned, safe, status) in enumerate(build_comparison_rows(report)):
        row_bg = "#F9FAFB" if idx % 2 == 0 else "#FFFFFF"
        c.setFillColor(colors.HexColor(row_bg))
        c.rect(margin, y - 28, table_w, 28, fill=1, stroke=0)
        c.setStrokeColor(colors.HexColor("#E5E7EB"))
        c.setLineWidth(0.7)
        c.line(margin, y - 28, width - margin, y - 28)

        c.setFillColor(colors.HexColor("#0A0A0A"))
        c.setFont("Helvetica-Bold", 9)
        c.drawString(col_x[0] + 8, y - 18, chk)
        c.setFont("Helvetica", 9)
        c.drawString(col_x[1] + 8, y - 18, str(scanned)[:25])
        c.drawString(col_x[2] + 8, y - 18, str(safe)[:28])
        st_color = "#DC2626" if status == "MISMATCH" else "#D97706" if status in ("WARNING", "CHECK") else "#16A34A"
        c.setFillColor(colors.HexColor(st_color))
        c.setFont("Helvetica-Bold", 9)
        c.drawString(col_x[3] + 8, y - 18, status)
        y -= 28

    y -= 42
    c.setFillColor(colors.HexColor("#0A0A0A"))
    c.setFont("Helvetica-Bold", 13.5)
    c.drawString(margin, y, "Risk Signal Breakdown")
    y -= 26
    for label, val in build_signal_bars(report):
        c.setFillColor(colors.HexColor("#0A0A0A"))
        c.setFont("Helvetica", 10)
        c.drawString(margin, y, label)
        chart_x = margin + 175
        chart_w = 290
        c.setFillColor(colors.HexColor("#E5E7EB"))
        c.roundRect(chart_x, y - 2, chart_w, 12, 4, fill=1, stroke=0)
        b_col = "#DC2626" if val >= 66 else "#D97706" if val >= 35 else "#16A34A"
        c.setFillColor(colors.HexColor(b_col))
        c.roundRect(chart_x, y - 2, max(10, chart_w * (val / 100.0)), 12, 4, fill=1, stroke=0)
        c.setFillColor(colors.HexColor("#0A0A0A"))
        c.setFont("Helvetica-Bold", 10)
        c.drawString(chart_x + chart_w + 12, y, f"{val}%")
        y -= 28

    y -= 24
    c.setFillColor(colors.HexColor("#0A0A0A"))
    c.setFont("Helvetica-Bold", 13.5)
    c.drawString(margin, y, "Why This Was Flagged")
    y -= 20
    c.setFillColor(colors.HexColor("#0A0A0A"))
    c.setFont("Helvetica", 10)
    for flag in report["flags"]:
        for i in range(0, len(flag), 80):
            prefix = "•  " if i == 0 else "   "
            c.drawString(margin + 6, y, prefix + flag[i : i + 80])
            y -= 15
        y -= 5

    y -= 20
    c.setFillColor(colors.HexColor("#0A0A0A"))
    c.setFont("Helvetica-Bold", 13.5)
    c.drawString(margin, y, "Recommended Safe Actions")
    y -= 20
    c.setFillColor(colors.HexColor("#0A0A0A"))
    c.setFont("Helvetica", 10)
    for action in report["safe_actions"]:
        for i in range(0, len(action), 80):
            prefix = "•  " if i == 0 else "   "
            c.drawString(margin + 6, y, prefix + action[i : i + 80])
            y -= 15
        y -= 5

    footer_h = 52
    footer_y = margin + 4
    c.setFillColor(colors.HexColor("#F9FAFB"))
    c.setStrokeColor(colors.HexColor("#D1D5DB"))
    c.setLineWidth(1)
    c.rect(margin, footer_y, width - 2 * margin, footer_h, fill=1, stroke=1)
    c.setFillColor(colors.HexColor("#0A0A0A"))
    c.setFont("Helvetica-Bold", 9)
    c.drawString(
        margin + 14,
        footer_y + 32,
        "Official Reporting Channels (India):  Helpline 1930   |   cybercrime.gov.in   |   sancharsaathi.gov.in (Chakshu)",
    )
    c.setFillColor(colors.HexColor("#6B7280"))
    c.setFont("Helvetica", 8.5)
    c.drawString(
        margin + 14,
        footer_y + 14,
        "Disclaimer: Automated risk assessment for informational protection only. Always verify transactions directly with your bank.",
    )

    c.showPage()
    c.save()
    return buf.getvalue()


# =============================================================================
# GLOBAL THEME (fully responsive, no layout switcher)
# =============================================================================
st.markdown(
    """<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Playfair+Display:wght@500;600;700&display=swap');

#MainMenu, footer, header {visibility: hidden;}

:root {
    --lxb: #0A0A0A;
    --lxt: #111827;
    --lxm: #4B5563;
    --lxs: #6B7280;
    --lxb2: #E5E7EB;
    --lxs2: #F3F4F6;
    --lxs3: #F9FAFB;
    --lxblue: #2563EB;
    --lxgreen: #16A34A;
    --lxamber: #D97706;
    --lxred: #DC2626;
}

* { box-sizing: border-box; }

html, body, .stApp {
    background-color: #FFFFFF;
    color: var(--lxt);
    font-family: 'Inter', system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
    scroll-behavior: smooth;
    overflow-x: hidden;
    max-width: 100vw;
}

.block-container {
    max-width: 100% !important;
    padding: 0 !important;
    margin: 0 !important;
    overflow-x: hidden;
}

/* ===== STICKY NAV ===== */
.lx-nav {
    position: sticky;
    top: 0;
    z-index: 100;
    width: 100%;
    min-height: 64px;
    background: rgba(255, 255, 255, 0.96);
    backdrop-filter: blur(10px);
    -webkit-backdrop-filter: blur(10px);
    border-bottom: 1px solid var(--lxb2);
    padding: 0 32px;
    display: grid;
    grid-template-columns: auto 1fr auto;
    align-items: center;
    gap: 16px;
}
.lx-brand {
    display: flex;
    align-items: center;
    gap: 10px;
    font-weight: 800;
    font-size: 20px;
    letter-spacing: -0.01em;
    color: var(--lxb);
    text-decoration: none;
    white-space: nowrap;
}
.lx-brand-dot {
    width: 18px;
    height: 18px;
    border-radius: 50%;
    background: radial-gradient(circle at 30% 30%, #3B82F6, #1E40AF);
    flex: none;
}
.lx-navlinks {
    display: flex;
    align-items: center;
    gap: 24px;
    font-size: 13px;
    font-weight: 500;
    min-width: 0;
    overflow-x: auto;
    scrollbar-width: none;
}
.lx-navlinks::-webkit-scrollbar { display: none; }
.lx-navlinks a,
.lx-navlinks a:visited,
.lx-navlinks a:active {
    color: var(--lxm) !important;
    text-decoration: none !important;
    transition: color 0.18s ease;
    white-space: nowrap;
}
.lx-navlinks a:hover { color: var(--lxb) !important; }
.lx-nav-actions {
    display: flex;
    align-items: center;
    gap: 12px;
    flex: none;
}
.lx-nav-login {
    font-size: 13px;
    color: var(--lxt);
    font-weight: 500;
    white-space: nowrap;
}
.lx-nav-cta,
.lx-nav-cta:visited,
.lx-nav-cta:hover,
.lx-nav-cta:active {
    display: inline-flex;
    align-items: center;
    height: 36px;
    padding: 0 16px;
    border-radius: 8px;
    background: var(--lxb) !important;
    color: #fff !important;
    font-size: 13px;
    font-weight: 600;
    text-decoration: none;
    white-space: nowrap;
    transition: background-color 0.18s ease, transform 0.15s ease;
}
.lx-nav-cta:hover {
    background: #1F2937 !important;
    transform: translateY(-1px);
}

/* ===== ROTATING TAGLINE TICKER ===== */
.lx-ticker {
    width: 100%;
    background: linear-gradient(90deg, #F9FAFB 0%, #F3F4F6 50%, #F9FAFB 100%);
    border-bottom: 1px solid #E5E7EB;
    padding: 10px 32px;
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 12px;
    font-size: 12.5px;
    font-weight: 500;
    color: #4B5563;
    letter-spacing: 0.01em;
    overflow: hidden;
    height: 40px;
}
.lx-ticker-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #16A34A;
    box-shadow: 0 0 0 0 rgba(22, 163, 74, 0.5);
    animation: lxPulse 2s ease-out infinite;
    flex: none;
}
@keyframes lxPulse {
    0%   { box-shadow: 0 0 0 0 rgba(22, 163, 74, 0.5); }
    70%  { box-shadow: 0 0 0 8px rgba(22, 163, 74, 0); }
    100% { box-shadow: 0 0 0 0 rgba(22, 163, 74, 0); }
}
.lx-ticker-track {
    position: relative;
    height: 20px;
    width: 100%;
    max-width: 760px;
    display: flex;
    align-items: center;
    justify-content: center;
    min-width: 0;
}
.lx-ticker-item {
    position: absolute;
    inset: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    opacity: 0;
    transform: translateY(10px);
    animation: lxTickerCycle 21s infinite;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    padding: 0 12px;
}
.lx-ticker-item:nth-child(1) { animation-delay: 0s; }
.lx-ticker-item:nth-child(2) { animation-delay: 3.5s; }
.lx-ticker-item:nth-child(3) { animation-delay: 7s; }
.lx-ticker-item:nth-child(4) { animation-delay: 10.5s; }
.lx-ticker-item:nth-child(5) { animation-delay: 14s; }
.lx-ticker-item:nth-child(6) { animation-delay: 17.5s; }
@keyframes lxTickerCycle {
    0%   { opacity: 0; transform: translateY(10px); }
    2%   { opacity: 1; transform: translateY(0); }
    15%  { opacity: 1; transform: translateY(0); }
    17%  { opacity: 0; transform: translateY(-10px); }
    100% { opacity: 0; transform: translateY(-10px); }
}
.lx-ticker-item strong { color: #0A0A0A; font-weight: 700; }
.lx-ticker-item .sep { color: #D1D5DB; margin: 0 8px; }

/* ===== SPLIT HERO ===== */
.lx-hero {
    display: grid;
    grid-template-columns: 1fr 1fr;
    border-bottom: 1px solid var(--lxb2);
    position: relative;
}
.lx-hero-left {
    padding: clamp(40px, 6vw, 72px) clamp(24px, 4vw, 48px) clamp(40px, 6vw, 64px) clamp(24px, 6vw, 80px);
    display: flex;
    flex-direction: column;
    justify-content: center;
    position: relative;
    overflow: hidden;
    min-width: 0;
    background:
        radial-gradient(circle at 0% 0%, rgba(37, 99, 235, 0.06), transparent 55%),
        radial-gradient(circle at 100% 100%, rgba(22, 163, 74, 0.06), transparent 55%),
        #FFFFFF;
}
.lx-hero-left::before {
    content: "";
    position: absolute;
    inset: -50% -50% 0 -50%;
    background-image:
        linear-gradient(rgba(10,10,10,0.04) 1px, transparent 1px),
        linear-gradient(90deg, rgba(10,10,10,0.04) 1px, transparent 1px);
    background-size: 38px 38px;
    transform: perspective(600px) rotateX(58deg) translateY(-40px);
    transform-origin: top center;
    opacity: 0.55;
    pointer-events: none;
    animation: lxGridShift 14s linear infinite;
    mask-image: linear-gradient(180deg, rgba(0,0,0,0.85) 0%, transparent 80%);
    -webkit-mask-image: linear-gradient(180deg, rgba(0,0,0,0.85) 0%, transparent 80%);
}
@keyframes lxGridShift {
    0%   { background-position: 0 0, 0 0; }
    100% { background-position: 0 38px, 38px 0; }
}
.lx-hero-left > * { position: relative; z-index: 2; }

.lx-eyebrow {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--lxm);
    margin-bottom: 24px;
}
.lx-eyebrow::before {
    content: "";
    width: 7px;
    height: 7px;
    background: var(--lxblue);
    border-radius: 1px;
    flex: none;
}
.lx-h1 {
    font-family: 'Playfair Display', Georgia, serif;
    font-size: clamp(2rem, 4.2vw, 3.6rem);
    font-weight: 600;
    line-height: 1.08;
    letter-spacing: -0.02em;
    color: var(--lxb);
    margin: 0 0 22px 0;
    max-width: 12ch;
}
.lx-sub {
    font-size: clamp(14px, 1.4vw, 15.5px);
    line-height: 1.65;
    color: var(--lxm);
    max-width: 44ch;
    margin: 0 0 32px 0;
}
.lx-hero-ctas {
    display: flex;
    align-items: center;
    gap: 12px;
    margin-bottom: 48px;
    flex-wrap: wrap;
}
.lx-btn {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    height: 44px;
    padding: 0 20px;
    border-radius: 8px;
    font-size: 14px;
    font-weight: 600;
    text-decoration: none;
    border: 1px solid transparent;
    white-space: nowrap;
    transition: transform 0.15s ease, background-color 0.2s ease, box-shadow 0.2s ease;
}
.lx-btn-dark { background: var(--lxb); color: #fff !important; }
.lx-btn-dark:hover { background: #1F2937; transform: translateY(-1px); box-shadow: 0 6px 16px rgba(0,0,0,0.22); }
.lx-btn-ghost { background: #fff; color: var(--lxb) !important; border-color: var(--lxb2); }
.lx-btn-ghost:hover { background: #F9FAFB; transform: translateY(-1px); }

.lx-powered-label {
    font-size: 10px;
    font-weight: 600;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--lxs);
    margin-bottom: 14px;
}
.lx-powered-row {
    display: flex;
    align-items: center;
    gap: 24px;
    font-size: 13px;
    font-weight: 600;
    color: var(--lxs);
    flex-wrap: wrap;
}

/* Right hero visual — animated CSS */
.lx-hero-right {
    position: relative;
    min-height: 560px;
    border-left: 1px solid var(--lxb2);
    overflow: hidden;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 40px;
    min-width: 0;
    background:
        radial-gradient(circle at 20% 30%, rgba(37, 99, 235, 0.35), transparent 45%),
        radial-gradient(circle at 80% 70%, rgba(22, 163, 74, 0.28), transparent 45%),
        linear-gradient(140deg, #0F172A 0%, #111827 45%, #0A0A0A 100%);
}
.lx-hero-right::before {
    content: "";
    position: absolute;
    inset: 0;
    background-image: radial-gradient(rgba(255,255,255,0.09) 1px, transparent 1px);
    background-size: 22px 22px;
    pointer-events: none;
    animation: lxDotDrift 22s linear infinite;
}
.lx-hero-right::after {
    content: "";
    position: absolute;
    width: 520px;
    height: 520px;
    border-radius: 50%;
    top: -160px;
    right: -160px;
    background: radial-gradient(circle, rgba(59, 130, 246, 0.35), transparent 70%);
    filter: blur(20px);
    pointer-events: none;
    animation: lxBlobFloat 12s ease-in-out infinite alternate;
}
@keyframes lxDotDrift {
    0%   { background-position: 0 0; }
    100% { background-position: 44px 44px; }
}
@keyframes lxBlobFloat {
    0%   { transform: translate(0, 0) scale(1); }
    100% { transform: translate(-40px, 40px) scale(1.15); }
}
.lx-hero-right .lx-blob-2 {
    position: absolute;
    width: 360px;
    height: 360px;
    border-radius: 50%;
    bottom: -120px;
    left: -120px;
    background: radial-gradient(circle, rgba(22, 163, 74, 0.35), transparent 70%);
    filter: blur(20px);
    pointer-events: none;
    animation: lxBlobFloat2 14s ease-in-out infinite alternate;
}
@keyframes lxBlobFloat2 {
    0%   { transform: translate(0, 0) scale(1); }
    100% { transform: translate(50px, -30px) scale(1.18); }
}

.lx-overview {
    position: relative;
    z-index: 3;
    width: 340px;
    max-width: 100%;
    background: #FFFFFF;
    border-radius: 14px;
    padding: 18px 18px 16px;
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.28);
    border: 1px solid rgba(255,255,255,0.5);
    animation: lxFloat 4.5s ease-in-out infinite;
}
@keyframes lxFloat {
    0%, 100% { transform: translateY(0); }
    50% { transform: translateY(-8px); }
}
.lx-ov-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 14px;
}
.lx-ov-title {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 12px;
    font-weight: 700;
    color: var(--lxb);
}
.lx-ov-icon {
    display: inline-flex;
    width: 18px;
    height: 18px;
    border-radius: 5px;
    background: #0A0A0A;
    color: #fff;
    font-size: 10px;
    font-weight: 800;
    align-items: center;
    justify-content: center;
}
.lx-ov-badge {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 9.5px;
    font-weight: 700;
    letter-spacing: 0.06em;
    color: #15803D;
    background: #DCFCE7;
    padding: 3px 8px;
    border-radius: 999px;
}
.lx-ov-badge::before {
    content: "";
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: #16A34A;
}
.lx-ov-score-row {
    display: flex;
    align-items: baseline;
    gap: 6px;
    margin-bottom: 4px;
}
.lx-ov-score {
    font-size: 40px;
    font-weight: 700;
    line-height: 1;
    letter-spacing: -0.03em;
    color: var(--lxb);
}
.lx-ov-score-max { font-size: 12px; color: var(--lxs); font-weight: 500; }
.lx-ov-label { font-size: 10.5px; color: var(--lxs); margin-bottom: 12px; }
.lx-ov-spectrum {
    height: 6px;
    border-radius: 3px;
    background: linear-gradient(90deg, #16A34A 0%, #F59E0B 50%, #DC2626 100%);
    margin-bottom: 10px;
    position: relative;
}
.lx-ov-spectrum-pin {
    position: absolute;
    top: -4px;
    width: 2px;
    height: 14px;
    background: var(--lxb);
    border-radius: 1px;
}
.lx-ov-counts {
    display: flex;
    gap: 14px;
    font-size: 10.5px;
    color: var(--lxm);
    margin-bottom: 14px;
    flex-wrap: wrap;
}
.lx-ov-counts strong { color: var(--lxb); }
.lx-ov-finding {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 9px 0;
    border-top: 1px solid var(--lxb2);
    font-size: 12px;
    gap: 8px;
}
.lx-ov-finding strong { color: var(--lxb); font-weight: 600; }
.lx-ov-finding small { display: block; color: var(--lxs); font-size: 10.5px; margin-top: 1px; word-break: break-all; }
.lx-ov-tag {
    font-size: 10px;
    font-weight: 700;
    padding: 2px 7px;
    border-radius: 4px;
    white-space: nowrap;
    flex: none;
}
.lx-ov-tag.critical { background: #FEE2E2; color: #B91C1C; }
.lx-ov-tag.medium { background: #FEF3C7; color: #B45309; }
.lx-ov-fix {
    margin-top: 12px;
    text-align: center;
    font-size: 12px;
    font-weight: 600;
    color: var(--lxb);
    padding: 10px;
    border-top: 1px solid var(--lxb2);
}

/* ===== TRUST STRIP ===== */
.lx-trust {
    background: #F9FAFB;
    padding: clamp(24px, 3vw, 36px) clamp(24px, 4vw, 64px);
    border-bottom: 1px solid var(--lxb2);
}
.lx-trust-inner {
    max-width: 1120px;
    margin: 0 auto;
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 24px;
}
.lx-trust-stat { text-align: center; }
.lx-trust-stat .num {
    font-family: 'Playfair Display', Georgia, serif;
    font-size: clamp(24px, 3vw, 32px);
    font-weight: 600;
    color: var(--lxb);
    letter-spacing: -0.02em;
    line-height: 1;
}
.lx-trust-stat .lbl {
    font-size: 11.5px;
    color: var(--lxs);
    margin-top: 8px;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    font-weight: 500;
}

/* ===== BLACK BAND ===== */
.lx-black {
    background: #0A0A0A;
    color: #fff;
    padding: clamp(48px, 6vw, 80px) clamp(24px, 4vw, 64px) 0;
    position: relative;
    overflow: hidden;
}
.lx-black::before {
    content: "";
    position: absolute;
    inset: 0;
    background-image: radial-gradient(rgba(255,255,255,0.06) 1px, transparent 1px);
    background-size: 24px 24px;
    pointer-events: none;
    animation: lxDotDrift 26s linear infinite;
}
.lx-black-head {
    position: relative;
    text-align: center;
    max-width: 720px;
    margin: 0 auto 56px;
}
.lx-black-eyebrow {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 10.5px;
    font-weight: 600;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: #9CA3AF;
    border: 1px solid #374151;
    background: #111827;
    padding: 5px 12px;
    border-radius: 999px;
    margin-bottom: 20px;
}
.lx-black-eyebrow::before {
    content: "";
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: #3B82F6;
}
.lx-black h2 {
    font-family: 'Playfair Display', Georgia, serif;
    font-size: clamp(1.6rem, 3.4vw, 2.8rem);
    font-weight: 600;
    line-height: 1.15;
    letter-spacing: -0.015em;
    margin: 0 0 14px;
    color: #fff;
}
.lx-black p {
    font-size: 14.5px;
    color: #9CA3AF;
    line-height: 1.6;
    margin: 0 auto;
    max-width: 52ch;
}
.lx-black-grid {
    position: relative;
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    border-top: 1px solid #1F2937;
}
.lx-black-col {
    padding: 36px 32px 44px;
    border-right: 1px solid #1F2937;
    min-width: 0;
}
.lx-black-col:last-child { border-right: none; }
.lx-black-icon {
    width: 44px;
    height: 44px;
    border-radius: 10px;
    background: #111827;
    border: 1px solid #374151;
    display: flex;
    align-items: center;
    justify-content: center;
    margin-bottom: 18px;
    color: #3B82F6;
}
.lx-black-col h3 {
    font-size: 15px;
    font-weight: 600;
    color: #fff;
    margin: 0 0 6px;
}
.lx-black-col p {
    font-size: 13px;
    color: #9CA3AF;
    line-height: 1.55;
    margin: 0;
    text-align: left;
}

/* ===== WHITE PLATFORM ===== */
.lx-white {
    background: #fff;
    padding: clamp(48px, 6vw, 96px) clamp(24px, 4vw, 64px);
}
.lx-sec-head {
    text-align: center;
    max-width: 720px;
    margin: 0 auto 56px;
}
.lx-sec-eyebrow {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 10.5px;
    font-weight: 600;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: var(--lxm);
    margin-bottom: 16px;
}
.lx-sec-eyebrow::before {
    content: "";
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--lxblue);
}
.lx-sec-head h2 {
    font-family: 'Playfair Display', Georgia, serif;
    font-size: clamp(1.6rem, 3vw, 2.6rem);
    font-weight: 600;
    line-height: 1.15;
    letter-spacing: -0.015em;
    color: var(--lxb);
    margin: 0 0 14px;
}
.lx-sec-head p {
    font-size: 14.5px;
    color: var(--lxm);
    line-height: 1.6;
    margin: 0 auto;
    max-width: 52ch;
}

.lx-term {
    max-width: 820px;
    margin: 0 auto 20px;
    background: #0A0A0A;
    border-radius: 12px;
    overflow: hidden;
    box-shadow: 0 24px 60px rgba(0,0,0,0.18);
    border: 1px solid #1F2937;
}
.lx-term-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 12px 16px;
    background: #111827;
    border-bottom: 1px solid #1F2937;
    gap: 12px;
}
.lx-term-dots { display: flex; gap: 6px; flex: none; }
.lx-term-dots span { width: 10px; height: 10px; border-radius: 50%; background: #374151; }
.lx-term-dots span:nth-child(1) { background: #EF4444; }
.lx-term-dots span:nth-child(2) { background: #F59E0B; }
.lx-term-dots span:nth-child(3) { background: #16A34A; }
.lx-term-title {
    font-size: 11px;
    color: #9CA3AF;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}
.lx-term-body {
    padding: 22px 24px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12.5px;
    line-height: 1.75;
    color: #D1D5DB;
    overflow-x: auto;
    white-space: nowrap;
}
.lx-term-body .kw { color: #93C5FD; }
.lx-term-body .str { color: #86EFAC; }
.lx-term-body .num { color: #FCD34D; }
.lx-term-body .cm { color: #6B7280; }
.lx-term-body .hl {
    background: rgba(59, 130, 246, 0.18);
    border: 1px solid rgba(59, 130, 246, 0.35);
    padding: 1px 6px;
    border-radius: 4px;
    color: #93C5FD;
}
.lx-term-caption {
    max-width: 640px;
    margin: 0 auto 56px;
    text-align: center;
}
.lx-term-caption strong {
    display: block;
    font-size: 13px;
    color: var(--lxb);
    margin-bottom: 6px;
}
.lx-term-caption p {
    font-size: 13px;
    color: var(--lxm);
    line-height: 1.6;
    margin: 0;
}

.lx-grid2 {
    max-width: 1080px;
    margin: 0 auto;
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 28px;
}
.lx-feature {
    border: 1px solid var(--lxb2);
    border-radius: 12px;
    padding: 26px;
    background: #fff;
    transition: box-shadow 0.2s ease, transform 0.2s ease;
    animation: lxPanelIn 0.6s cubic-bezier(0.22, 1, 0.36, 1) both;
    min-width: 0;
}
.lx-feature:hover {
    box-shadow: 0 12px 32px rgba(0,0,0,0.08);
    transform: translateY(-2px);
}
.lx-feature-mock {
    height: 120px;
    border-radius: 8px;
    background: var(--lxs3);
    border: 1px solid var(--lxb2);
    margin-bottom: 18px;
    position: relative;
    overflow: hidden;
    padding: 12px 14px;
}
.lx-feature-mock .row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 11px;
    color: var(--lxm);
    padding: 6px 0;
    border-bottom: 1px solid var(--lxb2);
    gap: 8px;
}
.lx-feature-mock .row:last-child { border-bottom: none; }
.lx-feature-mock .ok { color: #16A34A; font-weight: 600; }
.lx-feature-mock .warn { color: #D97706; font-weight: 600; text-align: right; }
.lx-feature h3 {
    font-size: 15px;
    font-weight: 600;
    color: var(--lxb);
    margin: 0 0 6px;
}
.lx-feature p {
    font-size: 13px;
    color: var(--lxm);
    line-height: 1.6;
    margin: 0;
}

/* ===== SCAN SECTION ===== */
.lx-scan {
    background: var(--lxs3);
    border-top: 1px solid var(--lxb2);
    border-bottom: 1px solid var(--lxb2);
    padding: clamp(48px, 6vw, 96px) clamp(24px, 4vw, 64px);
    background-image:
        radial-gradient(rgba(10,10,10,0.04) 1px, transparent 1px);
    background-size: 22px 22px;
    animation: lxDotDrift 30s linear infinite;
}
.lx-scan-head {
    text-align: center;
    max-width: 720px;
    margin: 0 auto 32px;
}
.lx-scan-head h2 {
    font-family: 'Playfair Display', Georgia, serif;
    font-size: clamp(1.6rem, 3vw, 2.6rem);
    font-weight: 600;
    line-height: 1.15;
    letter-spacing: -0.015em;
    color: var(--lxb);
    margin: 0 0 14px;
}
.lx-scan-head p {
    font-size: 14.5px;
    color: var(--lxm);
    line-height: 1.6;
    margin: 0 auto;
    max-width: 52ch;
}
.lx-scan-eyebrow {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 10.5px;
    font-weight: 600;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: var(--lxm);
    margin-bottom: 16px;
}
.lx-scan-eyebrow::before {
    content: "";
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--lxgreen);
}

/* ===== STREAMLIT WIDGETS ===== */
div[data-testid="stTextInput"] input {
    background-color: #FFFFFF !important;
    color: var(--lxb) !important;
    border: 1px solid var(--lxb2) !important;
    border-radius: 8px !important;
    padding: 12px 14px !important;
    font-size: 14px !important;
    font-weight: 400 !important;
    caret-color: var(--lxb) !important;
    width: 100% !important;
    box-sizing: border-box !important;
}
div[data-testid="stTextInput"] input:focus {
    border-color: var(--lxb) !important;
    box-shadow: 0 0 0 2px rgba(37, 99, 235, 0.18) !important;
    outline: none !important;
}
div[data-testid="stTextInput"] input::placeholder {
    color: #9CA3AF !important;
    opacity: 1 !important;
}

div[data-testid="stFileUploader"] section {
    background-color: #FFFFFF !important;
    border: 1px dashed #D1D5DB !important;
    border-radius: 8px !important;
    padding: 18px 20px !important;
    color: var(--lxb) !important;
}
div[data-testid="stFileUploader"] section > div,
div[data-testid="stFileUploader"] section span,
div[data-testid="stFileUploader"] section small {
    color: var(--lxm) !important;
}
div[data-testid="stFileUploaderFile"] {
    background-color: #F9FAFB !important;
    border: 1px solid #E5E7EB !important;
    border-radius: 8px !important;
    padding: 8px 12px !important;
    color: var(--lxb) !important;
}
div[data-testid="stFileUploaderFileName"],
div[data-testid="stFileUploaderFile"] small {
    color: var(--lxb) !important;
    font-weight: 600 !important;
}
div[data-testid="stFileUploaderDropzone"] button {
    background-color: #0A0A0A !important;
    color: #FFFFFF !important;
    border: none !important;
    border-radius: 8px !important;
    padding: 6px 14px !important;
    font-weight: 600 !important;
}
div[data-testid="stFileUploaderDeleteBtn"] button {
    background-color: #FEE2E2 !important;
    color: #B91C1C !important;
    border: 1px solid #FCA5A5 !important;
    border-radius: 6px !important;
}
div[data-testid="stFileUploaderDeleteBtn"] button svg {
    fill: #B91C1C !important;
    color: #B91C1C !important;
}

/* ===== BUTTONS & TABS ===== */
div.stButton > button[kind="primary"],
div.stButton > button[kind="primary"] * {
    color: #FFFFFF !important;
    -webkit-text-fill-color: #FFFFFF !important;
}
div.stButton > button[kind="primary"]:hover,
div.stButton > button[kind="primary"]:hover *,
div.stButton > button[kind="primary"]:focus,
div.stButton > button[kind="primary"]:focus *,
div.stButton > button[kind="primary"]:active,
div.stButton > button[kind="primary"]:active * {
    color: #FFFFFF !important;
    -webkit-text-fill-color: #FFFFFF !important;
}
div.stButton > button[kind="primary"] {
    background-color: #0A0A0A !important;
    border: none !important;
    border-radius: 8px !important;
    padding: 0.52rem 1.25rem !important;
    font-size: 13.5px !important;
    font-weight: 600 !important;
    min-height: 42px !important;
    width: auto !important;
    transition: transform 0.15s ease, background-color 0.2s ease, box-shadow 0.2s ease !important;
}
div.stButton > button[kind="primary"]:hover:not(:disabled) {
    background-color: #1F2937 !important;
    transform: translateY(-1px);
    box-shadow: 0 6px 16px rgba(0,0,0,0.22) !important;
}

div.stDownloadButton > button,
div.stDownloadButton > button * {
    color: #0A0A0A !important;
    -webkit-text-fill-color: #0A0A0A !important;
}
div.stDownloadButton > button:hover,
div.stDownloadButton > button:hover *,
div.stDownloadButton > button:focus,
div.stDownloadButton > button:focus * {
    color: #0A0A0A !important;
    -webkit-text-fill-color: #0A0A0A !important;
}
div.stDownloadButton > button {
    background-color: #FFFFFF !important;
    border: 1px solid #E5E7EB !important;
    border-radius: 8px !important;
    padding: 0.52rem 1.25rem !important;
    font-size: 13.5px !important;
    font-weight: 600 !important;
    min-height: 42px !important;
    width: auto !important;
    transition: transform 0.15s ease, background-color 0.2s ease, box-shadow 0.2s ease !important;
}
div.stDownloadButton > button:hover {
    background-color: #F9FAFB !important;
    transform: translateY(-1px);
    box-shadow: 0 4px 12px rgba(0,0,0,0.08) !important;
}

div.stButton > button:disabled,
div.stButton > button:disabled * {
    color: #9CA3AF !important;
    -webkit-text-fill-color: #9CA3AF !important;
    background-color: #F3F4F6 !important;
    border: 1px solid #E5E7EB !important;
    border-radius: 8px !important;
    padding: 0.52rem 1.25rem !important;
    font-size: 13.5px !important;
    font-weight: 600 !important;
    min-height: 42px !important;
    width: auto !important;
}

.ss-sec-heading {
    font-size: 16px;
    font-weight: 700;
    color: var(--lxb);
    margin: 0 0 4px 0;
    letter-spacing: -0.01em;
}
.ss-sec-desc {
    font-size: 13px;
    color: var(--lxm);
    margin: 0 0 14px 0;
}

/* ===== TABS ===== */
div[data-baseweb="tab-list"] {
    gap: 0;
    background: transparent;
    border-bottom: 1px solid var(--lxb2);
    padding: 0;
    flex-wrap: wrap;
}
div[data-baseweb="tab"] {
    background: transparent;
    border: none;
    border-bottom: 2px solid transparent;
    border-radius: 0;
    padding: 12px 22px;
    font-weight: 600;
    font-size: 13.5px;
    transition: color 0.2s ease, border-color 0.2s ease;
    min-height: 44px;
}
div[data-baseweb="tab"],
div[data-baseweb="tab"] *,
div[data-baseweb="tab"] p,
div[data-baseweb="tab"] span,
div[data-baseweb="tab"] > div,
div[data-baseweb="tab"] > div > p {
    color: #4B5563 !important;
    -webkit-text-fill-color: #4B5563 !important;
}
div[data-baseweb="tab"]:hover,
div[data-baseweb="tab"]:hover *,
div[data-baseweb="tab"]:hover p,
div[data-baseweb="tab"]:hover span {
    color: #0A0A0A !important;
    -webkit-text-fill-color: #0A0A0A !important;
}
div[data-baseweb="tab"][aria-selected="true"],
div[data-baseweb="tab"][aria-selected="true"] *,
div[data-baseweb="tab"][aria-selected="true"] p,
div[data-baseweb="tab"][aria-selected="true"] span {
    color: #0A0A0A !important;
    -webkit-text-fill-color: #0A0A0A !important;
    border-bottom-color: #0A0A0A !important;
}
div[data-baseweb="tab-highlight"] { display: none; }

/* ===== REPORT CARDS ===== */
.ss-report-card {
    background: #FFFFFF;
    border: 1px solid var(--lxb2);
    border-radius: 12px;
    padding: 20px 22px;
    margin-top: 16px;
    animation: lxPanelIn 0.45s cubic-bezier(0.22, 1, 0.36, 1) both;
    overflow-x: auto;
}
.ss-comp-table {
    width: 100%;
    border-collapse: collapse;
    margin-top: 12px;
    font-size: 12.5px;
    min-width: 520px;
}
.ss-comp-table th {
    background-color: #0A0A0A;
    color: #FFFFFF;
    text-align: left;
    padding: 9px 12px;
    font-weight: 600;
    font-size: 10.5px;
    letter-spacing: 0.06em;
    text-transform: uppercase;
}
.ss-comp-table th:first-child { border-radius: 6px 0 0 6px; }
.ss-comp-table th:last-child { border-radius: 0 6px 6px 0; }
.ss-comp-table td {
    padding: 10px 12px;
    border-bottom: 1px solid var(--lxb2);
    color: var(--lxb);
}
.ss-comp-table code {
    background: #F3F4F6;
    padding: 2px 6px;
    border-radius: 4px;
    font-size: 11.5px;
    color: var(--lxb);
    word-break: break-all;
}

/* ===== FAQ ===== */
.lx-faq {
    background: var(--lxs3);
    padding: clamp(48px, 6vw, 96px) clamp(24px, 4vw, 64px);
    border-top: 1px solid var(--lxb2);
}
.lx-faq-grid {
    max-width: 1080px;
    margin: 0 auto;
    display: grid;
    grid-template-columns: 280px 1fr;
    gap: 48px;
}
.lx-faq-side h3 {
    font-size: 18px;
    font-weight: 700;
    color: var(--lxb);
    margin: 20px 0 8px;
    line-height: 1.3;
}
.lx-faq-side p {
    font-size: 13px;
    color: var(--lxm);
    line-height: 1.6;
    margin: 0 0 16px;
}
.lx-faq-contact {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 12.5px;
    color: var(--lxb);
    font-weight: 600;
    word-break: break-all;
}
.lx-faq-contact-icon {
    width: 30px;
    height: 30px;
    border-radius: 8px;
    background: #DBEAFE;
    color: #2563EB;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 14px;
    margin-bottom: 4px;
    flex: none;
}
.lx-faq-item {
    border-bottom: 1px solid var(--lxb2);
    padding: 18px 0;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 24px;
    font-size: 14.5px;
    font-weight: 500;
    color: var(--lxb);
}
.lx-faq-item .marker {
    font-size: 18px;
    color: var(--lxs);
    font-weight: 300;
    flex: none;
}

/* ===== CTA BAND ===== */
.lx-cta-band {
    position: relative;
    padding: clamp(56px, 7vw, 96px) clamp(24px, 4vw, 64px);
    text-align: center;
    color: #fff;
    overflow: hidden;
    background:
        radial-gradient(circle at 15% 20%, rgba(37, 99, 235, 0.55), transparent 45%),
        radial-gradient(circle at 85% 80%, rgba(22, 163, 74, 0.45), transparent 45%),
        linear-gradient(135deg, #0A0A0A 0%, #111827 50%, #0F172A 100%);
    background-size: 200% 200%;
    animation: lxBandShift 18s ease-in-out infinite alternate;
}
@keyframes lxBandShift {
    0%   { background-position: 0% 50%; }
    100% { background-position: 100% 50%; }
}
.lx-cta-band::before {
    content: "";
    position: absolute;
    inset: 0;
    background-image:
        linear-gradient(rgba(255,255,255,0.05) 1px, transparent 1px),
        linear-gradient(90deg, rgba(255,255,255,0.05) 1px, transparent 1px);
    background-size: 40px 40px;
    animation: lxGridShift 20s linear infinite;
    pointer-events: none;
    mask-image: radial-gradient(circle at center, black 30%, transparent 80%);
    -webkit-mask-image: radial-gradient(circle at center, black 30%, transparent 80%);
}
.lx-cta-band h2 {
    position: relative;
    font-family: 'Playfair Display', Georgia, serif;
    font-size: clamp(1.5rem, 3.2vw, 2.6rem);
    font-weight: 600;
    line-height: 1.15;
    letter-spacing: -0.015em;
    margin: 0 0 14px;
}
.lx-cta-band p {
    position: relative;
    font-size: 14px;
    color: rgba(255,255,255,0.85);
    margin: 0 0 28px;
    line-height: 1.6;
}
.lx-cta-band-btn {
    position: relative;
    display: inline-flex;
    align-items: center;
    gap: 8px;
    height: 44px;
    padding: 0 22px;
    border-radius: 8px;
    background: #0A0A0A;
    color: #fff !important;
    font-size: 13.5px;
    font-weight: 600;
    text-decoration: none;
    border: 1px solid rgba(255,255,255,0.2);
    transition: transform 0.15s ease, background-color 0.2s ease;
}
.lx-cta-band-btn:hover {
    background: #1F2937;
    transform: translateY(-1px);
}

/* ===== BLACK FOOTER ===== */
.lx-footer {
    background: #0A0A0A;
    color: #9CA3AF;
    padding: clamp(36px, 5vw, 56px) clamp(24px, 4vw, 64px) 0;
    font-size: 12.5px;
    line-height: 1.7;
}
.lx-footer-grid {
    max-width: 1120px;
    margin: 0 auto;
    display: grid;
    grid-template-columns: 1.6fr 1fr 1fr 1fr 1fr;
    gap: 40px;
    padding-bottom: 40px;
    border-bottom: 1px solid #1F2937;
}
.lx-footer-brand {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 15px;
    font-weight: 700;
    color: #fff;
    margin-bottom: 10px;
}
.lx-footer h4 {
    font-size: 10.5px;
    font-weight: 600;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: #fff;
    margin: 0 0 14px;
}
.lx-footer ul { list-style: none; padding: 0; margin: 0; }
.lx-footer li { font-size: 12.5px; color: #9CA3AF; padding: 4px 0; }
.lx-footer-bottom {
    max-width: 1120px;
    margin: 0 auto;
    padding: 22px 0 28px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 11.5px;
    color: #6B7280;
    flex-wrap: wrap;
    gap: 12px;
}
.lx-footer-socials { display: flex; gap: 10px; }
.lx-footer-socials span {
    width: 28px;
    height: 28px;
    border-radius: 6px;
    background: #111827;
    border: 1px solid #1F2937;
    display: flex;
    align-items: center;
    justify-content: center;
    color: #9CA3AF;
    font-size: 12px;
}

/* ===== ANIMATIONS ===== */
@keyframes lxPanelIn {
    from { opacity: 0; transform: translateY(14px); }
    to   { opacity: 1; transform: translateY(0); }
}
@keyframes lxNeedleSweep {
    from { transform: rotate(-90deg); }
}
@keyframes lxBarGrow {
    from { width: 0% !important; }
}
.ss-gauge-needle {
    transform-box: fill-box;
    transform-origin: 100px 100px;
    animation: lxNeedleSweep 0.95s cubic-bezier(0.34, 1.56, 0.64, 1) both;
}
.ss-signal-fill {
    animation: lxBarGrow 0.9s cubic-bezier(0.22, 1, 0.36, 1) both;
}
div[data-baseweb="tab-panel"] > div {
    animation: lxPanelIn 0.5s cubic-bezier(0.22, 1, 0.36, 1) both;
}

/* ===== AUTO RESPONSIVE BREAKPOINTS ===== */
@media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation: none !important; transition: none !important; }
    .lx-ticker-item { opacity: 1; transform: none; position: static; }
    .lx-ticker-item:not(:first-child) { display: none; }
}

@media (max-width: 1024px) {
    .lx-nav { padding: 0 20px; }
    .lx-navlinks { gap: 18px; }
    .lx-hero { grid-template-columns: 1fr; }
    .lx-hero-left { padding: 48px 32px; }
    .lx-hero-right { min-height: 420px; border-left: none; border-top: 1px solid var(--lxb2); }
    .lx-trust-inner { grid-template-columns: 1fr 1fr; gap: 18px; }
    .lx-black-grid { grid-template-columns: 1fr; }
    .lx-black-col { border-right: none; border-bottom: 1px solid #1F2937; }
    .lx-grid2 { grid-template-columns: 1fr; }
    .lx-faq-grid { grid-template-columns: 1fr; gap: 28px; }
    .lx-footer-grid { grid-template-columns: 1fr 1fr; gap: 28px; }
    .lx-footer-grid > div:first-child { grid-column: 1 / -1; }
}

@media (max-width: 768px) {
    .lx-nav { padding: 0 16px; grid-template-columns: auto 1fr; min-height: 58px; gap: 10px; }
    .lx-navlinks { display: none; }
    .lx-nav-login { display: none; }
    .lx-nav-cta { height: 34px; padding: 0 12px; font-size: 12px; }
    .lx-brand { font-size: 14px; }
    .lx-ticker { font-size: 11.5px; height: 44px; padding: 8px 12px; }
    .lx-ticker-item { white-space: normal; text-align: center; line-height: 1.35; }
    .lx-ticker-item strong { display: block; }
    .lx-ticker-item .sep { display: none; }
    .lx-hero-left { padding: 36px 20px; }
    .lx-hero-right { padding: 28px 16px; min-height: 380px; }
    .lx-h1 { font-size: clamp(1.8rem, 8vw, 2.4rem); max-width: 100%; }
    .lx-overview { width: 100%; max-width: 320px; }
    .lx-powered-row { gap: 14px; font-size: 12px; }
    .lx-sec-head { margin-bottom: 32px; }
    .lx-term-body { padding: 16px; font-size: 11px; }
    .lx-grid2 { gap: 18px; }
    .lx-feature { padding: 20px; }
    .lx-feature-mock { height: 108px; }
    .lx-faq-item { font-size: 13.5px; padding: 14px 0; gap: 12px; }
    .lx-cta-band { padding: 56px 20px; }
    .lx-footer { padding: 40px 20px 0; }
    .lx-footer-grid { gap: 24px; }
    .lx-footer-bottom { flex-direction: column; align-items: flex-start; }
    div[data-baseweb="tab"] {
        flex: 1 1 100%;
        border-bottom: 1px solid var(--lxb2);
        border-left: 2px solid transparent;
        padding: 12px 16px;
        text-align: left;
    }
    div[data-baseweb="tab"][aria-selected="true"] {
        border-bottom-color: var(--lxb2) !important;
        border-left-color: #0A0A0A !important;
        background: #F9FAFB;
    }
    .ss-report-card { padding: 16px; }
}

@media (max-width: 420px) {
    .lx-trust-inner { grid-template-columns: 1fr; gap: 14px; }
    .lx-hero-ctas { flex-direction: column; align-items: stretch; }
    .lx-hero-ctas .lx-btn { width: 100%; }
    .lx-footer-grid { grid-template-columns: 1fr; }
}
</style>""",
    unsafe_allow_html=True,
)



# =============================================================================
# ACCESSIBILITY + STREAMLIT COMPONENT THEME OVERRIDES
# These selectors target native Streamlit widgets whose text otherwise inherits
# the user's dark/light theme and can become low-contrast against custom cards.
# =============================================================================
st.markdown(
    """<style>
:root { color-scheme: light; }
html, body, .stApp, [data-testid="stAppViewContainer"] {
    background: #F7F9FC !important;
    color: #172033 !important;
}
.stApp { color-scheme: light; }
[data-testid="stHeader"] { background: transparent !important; }
[data-testid="stMain"] { background: #F7F9FC !important; }
.block-container {
    padding: 0 0 3rem !important;
    color: #172033 !important;
}

/* Native Streamlit text: headings, paragraphs, captions and markdown */
.stApp [data-testid="stMarkdownContainer"],
.stApp [data-testid="stMarkdownContainer"] p,
.stApp [data-testid="stMarkdownContainer"] li,
.stApp [data-testid="stMarkdownContainer"] span,
.stApp [data-testid="stCaptionContainer"],
.stApp [data-testid="stCaptionContainer"] p,
.stApp .stText,
.stApp label,
.stApp [data-testid="stWidgetLabel"] p {
    color: #263449 !important;
    -webkit-text-fill-color: #263449 !important;
}
.stApp h1, .stApp h2, .stApp h3, .stApp h4 {
    color: #101828 !important;
    -webkit-text-fill-color: #101828 !important;
    letter-spacing: -0.025em;
}
.stApp small, .stApp [data-testid="stCaptionContainer"] {
    color: #526176 !important;
    -webkit-text-fill-color: #526176 !important;
}

/* Form fields */
.stApp input, .stApp textarea,
.stApp [data-baseweb="select"] > div,
.stApp [data-baseweb="input"] > div,
.stApp [data-baseweb="textarea"] > div {
    background: #FFFFFF !important;
    color: #172033 !important;
    -webkit-text-fill-color: #172033 !important;
    border-color: #CBD5E1 !important;
    border-radius: 10px !important;
}
.stApp input::placeholder, .stApp textarea::placeholder {
    color: #738197 !important;
    -webkit-text-fill-color: #738197 !important;
    opacity: 1 !important;
}
.stApp [data-baseweb="select"] *,
.stApp [data-baseweb="popover"] *,
.stApp [role="listbox"] *,
.stApp [role="option"] {
    color: #172033 !important;
    -webkit-text-fill-color: #172033 !important;
}
.stApp [data-baseweb="popover"] [aria-selected="true"],
.stApp [role="option"][aria-selected="true"] {
    background: #EAF1FF !important;
}

/* Upload area and uploaded-file details */
.stApp [data-testid="stFileUploader"] section,
.stApp [data-testid="stFileUploaderDropzone"] {
    background: #FFFFFF !important;
    color: #263449 !important;
    border: 1px dashed #AAB8CA !important;
    border-radius: 12px !important;
}
.stApp [data-testid="stFileUploader"] section *,
.stApp [data-testid="stFileUploaderDropzone"] * {
    color: #34445B !important;
    -webkit-text-fill-color: #34445B !important;
}
.stApp [data-testid="stFileUploaderDropzone"] button {
    background: #172033 !important;
    color: #FFFFFF !important;
    -webkit-text-fill-color: #FFFFFF !important;
    border: 0 !important;
}
.stApp [data-testid="stFileUploaderFile"] {
    background: #F1F5F9 !important;
    border: 1px solid #D7E0EA !important;
    border-radius: 9px !important;
}

/* Tabs: visible inactive and active states */
.stApp [data-baseweb="tab-list"] {
    background: #FFFFFF !important;
    border-bottom: 1px solid #DCE3EC !important;
    border-radius: 12px 12px 0 0;
    padding: 4px 8px 0 !important;
}
.stApp [data-baseweb="tab"] {
    color: #526176 !important;
    background: transparent !important;
    border-radius: 8px 8px 0 0 !important;
}
.stApp [data-baseweb="tab"] *,
.stApp [data-baseweb="tab"] p {
    color: #526176 !important;
    -webkit-text-fill-color: #526176 !important;
}
.stApp [data-baseweb="tab"][aria-selected="true"] {
    background: #EEF4FF !important;
    border-bottom: 2px solid #2563EB !important;
}
.stApp [data-baseweb="tab"][aria-selected="true"] *,
.stApp [data-baseweb="tab"][aria-selected="true"] p {
    color: #1746A2 !important;
    -webkit-text-fill-color: #1746A2 !important;
}
.stApp [data-baseweb="tab-panel"] {
    background: #FFFFFF !important;
    border: 1px solid #E1E7EF;
    border-top: 0;
    border-radius: 0 0 14px 14px;
    padding: 20px !important;
}

/* Expanders and status messages */
.stApp [data-testid="stExpander"] {
    background: #FFFFFF !important;
    border: 1px solid #DCE3EC !important;
    border-radius: 12px !important;
}
.stApp [data-testid="stExpander"] summary,
.stApp [data-testid="stExpander"] summary p,
.stApp [data-testid="stExpander"] summary span {
    color: #172033 !important;
    -webkit-text-fill-color: #172033 !important;
    font-weight: 600 !important;
}
.stApp [data-testid="stAlert"] {
    border-radius: 10px !important;
}
.stApp [data-testid="stAlert"] p,
.stApp [data-testid="stAlert"] span {
    color: #263449 !important;
    -webkit-text-fill-color: #263449 !important;
}

/* Buttons */
.stApp div.stButton > button,
.stApp div.stDownloadButton > button {
    min-height: 42px !important;
    border-radius: 9px !important;
    font-weight: 650 !important;
    transition: transform .16s ease, box-shadow .16s ease !important;
}
.stApp div.stButton > button[kind="primary"] {
    background: #173B73 !important;
    border: 1px solid #173B73 !important;
    color: #FFFFFF !important;
    -webkit-text-fill-color: #FFFFFF !important;
}
.stApp div.stButton > button[kind="primary"]:hover {
    background: #102D59 !important;
    transform: translateY(-1px);
    box-shadow: 0 5px 14px rgba(23,59,115,.18) !important;
}
.stApp div.stDownloadButton > button {
    background: #FFFFFF !important;
    border: 1px solid #CBD5E1 !important;
    color: #172033 !important;
    -webkit-text-fill-color: #172033 !important;
}

/* Ensure the custom sections remain readable and don't clip long content */
.lx-hero, .lx-black, .lx-white, .lx-scan, .lx-faq, .lx-cta-band, .lx-footer {
    overflow-wrap: anywhere;
}
.lx-feature-mock .row span { min-width: 0; overflow-wrap: anywhere; }
.lx-term-body { white-space: normal !important; overflow-wrap: anywhere; }
.ss-report-card { color: #172033 !important; }
.ss-report-card * { max-width: 100%; }
.ss-comp-table td { overflow-wrap: anywhere; }

@media (max-width: 768px) {
    .stApp [data-baseweb="tab-list"] { flex-wrap: wrap !important; }
    .stApp [data-baseweb="tab"] { flex: 1 1 100% !important; }
    .stApp [data-baseweb="tab-panel"] { padding: 14px !important; }
    .lx-nav { grid-template-columns: 1fr auto !important; }
    .lx-hero-right { min-height: 340px !important; }
    .lx-black-col { padding: 26px 22px !important; }
}
@media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation-duration: .01ms !important; transition-duration: .01ms !important; }
}
</style>""",
    unsafe_allow_html=True,
)


# --- SESSION STATE ---
for key in ("url_report", "qr_report", "img_report"):
    if key not in st.session_state:
        st.session_state[key] = None

# =============================================================================
# 1. STICKY NAV
# =============================================================================
st.markdown(
    """<div class="lx-nav">
<a class="lx-brand" href="#top"><span class="lx-brand-dot"></span><span>ScamShield</span></a>
<div class="lx-navlinks">
<a href="#top">Home</a>
<a href="#how">How it works</a>
<a href="#platform">Platform</a>
<a href="#scan">Scan</a>
<a href="#faq">FAQ</a>
</div>
<div class="lx-nav-actions">
<span class="lx-nav-login">Helpline 1930</span>
<a class="lx-nav-cta" href="#scan">Start Scan</a>
</div>
</div>""",
    unsafe_allow_html=True,
)

# =============================================================================
# 1b. ROTATING TAGLINE TICKER
# =============================================================================
st.markdown(
    """<div class="lx-ticker">
<span class="lx-ticker-dot"></span>
<div class="lx-ticker-track">
<div class="lx-ticker-item"><strong>Fake KYC?</strong><span class="sep">&bull;</span>Scan before you click &mdash; never share OTPs or re-enter bank details on a link.</div>
<div class="lx-ticker-item"><strong>Refund QR?</strong><span class="sep">&bull;</span>You never need a QR or PIN to <em>receive</em> money. That's always a scam.</div>
<div class="lx-ticker-item"><strong>Urgent SMS?</strong><span class="sep">&bull;</span>Banks don't ask you to "verify in 24 hours." Pause, scan, then decide.</div>
<div class="lx-ticker-item"><strong>Cashback trap?</strong><span class="sep">&bull;</span>Real cashback never needs your UPI PIN or a payment to "unlock" it.</div>
<div class="lx-ticker-item"><strong>Fake support?</strong><span class="sep">&bull;</span>No genuine helpline asks you to install a screen-sharing app.</div>
<div class="lx-ticker-item"><strong>Spotted a scam?</strong><span class="sep">&bull;</span>Report it at <strong>cybercrime.gov.in</strong> or call <strong>1930</strong>.</div>
</div>
</div>""",
    unsafe_allow_html=True,
)

# =============================================================================
# 2. SPLIT HERO
# =============================================================================
st.markdown(
    """<div id="top"></div><section class="lx-hero">
<div class="lx-hero-left">
<div class="lx-eyebrow">Financial scam risk analysis</div>
<h1 class="lx-h1">Find scams before attackers do.</h1>
<p class="lx-sub">ScamShield scans suspicious URLs, UPI QR codes and payment screenshots with a real-time risk engine. Understand every finding, see the exact safe standard, and get safe actions.</p>
<div class="lx-hero-ctas">
<a class="lx-btn lx-btn-ghost" href="#scan">Try a scan</a>
<a class="lx-btn lx-btn-dark" href="#scan">Start Security Scan &rarr;</a>
</div>
<div class="lx-powered-label">Powered by privacy-first inspection</div>
<div class="lx-powered-row">
<span>&#9670; URL Scanner</span>
<span>&#9670; QR Decoder</span>
<span>&#9670; UPI Analyzer</span>
<span>&#9670; PDF Reports</span>
</div>
</div>
<div class="lx-hero-right">
<span class="lx-blob-2"></span>
<div class="lx-overview">
<div class="lx-ov-head">
<div class="lx-ov-title"><span class="lx-ov-icon">S</span>Security overview</div>
<span class="lx-ov-badge">COMPLETE</span>
</div>
<div class="lx-ov-score-row"><span class="lx-ov-score">72</span><span class="lx-ov-score-max">/100</span></div>
<div class="lx-ov-label">Live risk score for your latest scan</div>
<div class="lx-ov-spectrum"><span class="lx-ov-spectrum-pin" style="left:72%;"></span></div>
<div class="lx-ov-counts"><span><strong>2</strong> critical</span><span><strong>1</strong> high</span><span><strong>3</strong> resolved</span></div>
<div class="lx-ov-finding"><div><strong>Lookalike KYC URL</strong><small>hdfc-kyc-update.xyz/verify</small></div><span class="lx-ov-tag critical">Critical</span></div>
<div class="lx-ov-finding"><div><strong>Unencrypted connection</strong><small>HTTP instead of HTTPS</small></div><span class="lx-ov-tag medium">Medium</span></div>
<div class="lx-ov-fix">Fix 2 critical issues &rarr;</div>
</div>
</div>
</section>""",
    unsafe_allow_html=True,
)

# =============================================================================
# 3. TRUST STRIP
# =============================================================================
st.markdown(
    """<section class="lx-trust"><div class="lx-trust-inner">
<div class="lx-trust-stat"><div class="num">1,930</div><div class="lbl">India Helpline</div></div>
<div class="lx-trust-stat"><div class="num">&lt; 2s</div><div class="lbl">Typical scan time</div></div>
<div class="lx-trust-stat"><div class="num">0</div><div class="lbl">Bytes stored</div></div>
<div class="lx-trust-stat"><div class="num">3</div><div class="lbl">Scan methods</div></div>
</div></section>""",
    unsafe_allow_html=True,
)

# =============================================================================
# 4. BLACK INTEGRATIONS BAND
# =============================================================================
st.markdown(
    """<section id="how" class="lx-black">
<div class="lx-black-head">
<span class="lx-black-eyebrow">How it works</span>
<h2>Lives where your team already works.</h2>
<p>Run scans from a browser tab, a payment link, or a screenshot. No setup, no account, no data stored.</p>
</div>
<div class="lx-black-grid">
<div class="lx-black-col">
<div class="lx-black-icon"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.5 1.5"/><path d="M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.5-1.5"/></svg></div>
<h3>Scan on any link</h3>
<p>Paste suspicious URLs, fake KYC pages, or raw UPI payment links and get a verdict in seconds.</p>
</div>
<div class="lx-black-col">
<div class="lx-black-icon"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3h-3zM20 14v3M17 20h4"/></svg></div>
<h3>Decode QR codes safely</h3>
<p>Payment and KYC QR codes are decoded in memory and checked against known scam patterns.</p>
</div>
<div class="lx-black-col">
<div class="lx-black-icon"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></svg></div>
<h3>Export a formal PDF</h3>
<p>Download a bordered, comparative report with risk charts, safe actions and India reporting contacts.</p>
</div>
</div>
</section>""",
    unsafe_allow_html=True,
)

# =============================================================================
# 5. WHITE PLATFORM SECTION
# =============================================================================
st.markdown(
    """<section id="platform" class="lx-white">
<div class="lx-sec-head">
<span class="lx-sec-eyebrow">Platform</span>
<h2>Built to find what scanners miss.</h2>
<p>ScamShield reads your suspicious input the way a real attacker would and proves every finding before it reaches you.</p>
</div>
<div class="lx-term">
<div class="lx-term-bar">
<div class="lx-term-dots"><span></span><span></span><span></span></div>
<div class="lx-term-title">scan result &middot; hdfc-kyc-update.xyz</div>
</div>
<div class="lx-term-body">
<span class="cm"># ScamShield analysis</span><br>
<span class="kw">const</span> verdict = <span class="kw">await</span> shield.<span class="hl">analyze</span>(<span class="str">"hdfc-kyc-update.xyz/verify"</span>, {<br>
&nbsp;&nbsp;mode: <span class="str">"url"</span>, <span class="cm">// inspect domain, brand, keywords</span><br>
&nbsp;&nbsp;score: <span class="num">72</span>,<br>
});<br>
<span class="cm">// findings: lookalike brand &middot; unencrypted &middot; urgency keywords</span>
</div>
</div>
<div class="lx-term-caption">
<strong>Tests like a person, runs like a script.</strong>
<p>ScamShield reads the link the way a fraudster would, then proves every finding against the real safe standard.</p>
</div>
<div class="lx-grid2">
<div class="lx-feature">
<div class="lx-feature-mock">
<div class="row"><span>Root domain</span><span class="warn">hdfc-kyc-update.xyz</span></div>
<div class="row"><span>Official domain</span><span class="ok">hdfcbank.com</span></div>
<div class="row"><span>Connection</span><span class="warn">HTTP (unencrypted)</span></div>
</div>
<h3>Verified findings</h3>
<p>Every flag is tied to a specific signal &mdash; domain, brand, urgency, or payment intent &mdash; so you know why it matters.</p>
</div>
<div class="lx-feature">
<div class="lx-feature-mock">
<div class="row"><span>Refund / KYC trap wording</span><span class="warn">detected</span></div>
<div class="row"><span>Payee name vs. UPI handle</span><span class="warn">mismatch</span></div>
<div class="row"><span>Pre-filled amount</span><span class="ok">none</span></div>
</div>
<h3>Fixes, not just alerts</h3>
<p>Each report ends with recommended safe actions, reporting channels, and a PDF you can send to your bank.</p>
</div>
<div class="lx-feature">
<div class="lx-feature-mock">
<div class="row"><span>Overall risk score</span><span class="warn">72 / 100</span></div>
<div class="row"><span>Domain risk</span><span class="warn">high</span></div>
<div class="row"><span>Brand impersonation</span><span class="warn">high</span></div>
</div>
<h3>Risk score</h3>
<p>One score from 0 to 100, weighted by exploitability and what's exposed &mdash; so you can judge urgency at a glance.</p>
</div>
<div class="lx-feature">
<div class="lx-feature-mock">
<div class="row"><span>Uploaded files</span><span class="ok">in-memory</span></div>
<div class="row"><span>Stored anywhere</span><span class="ok">never</span></div>
<div class="row"><span>QR decoding</span><span class="ok">local</span></div>
</div>
<h3>Privacy-first scanning</h3>
<p>Uploads stay in memory. There's no account, no history, and no data retention &mdash; privacy is the default.</p>
</div>
</div>
</section>""",
    unsafe_allow_html=True,
)

# =============================================================================
# 6. SCAN SECTION — 3 TAB SCANNER
# =============================================================================
st.markdown(
    """<section id="scan" class="lx-scan">
<div class="lx-scan-head">
<span class="lx-scan-eyebrow">Live verification</span>
<h2>Start with a scan.</h2>
<p>Pick a method, drop in your suspicious input, and get the full report instantly. Nothing is stored.</p>
</div>
</section>""",
    unsafe_allow_html=True,
)


def render_inline_actions(prefix: str, report_key: str, primary_label: str):
    b_col, d_col, _ = st.columns([1.2, 1.5, 4.3])
    clicked = b_col.button(primary_label, type="primary", key=f"{prefix}_btn")
    report = st.session_state[report_key]
    if report:
        pdf_bytes = generate_pdf_bytes(report)
        d_col.download_button(
            label="📄 Download Report (PDF)",
            data=pdf_bytes,
            file_name=f"ScamShield_{prefix}_Report.pdf",
            mime="application/pdf",
            key=f"{prefix}_dl",
        )
    else:
        d_col.button("📄 Download Report (PDF)", disabled=True, key=f"{prefix}_dl_dis")
    return clicked


def show_interactive_report(report: dict):
    risk = report["risk_level"]
    if risk == "HIGH":
        icon, color, bg = "🚨", "#DC2626", "#FEF2F2"
    elif risk == "MEDIUM":
        icon, color, bg = "⚠️", "#D97706", "#FFFBEB"
    else:
        icon, color, bg = "✅", "#16A34A", "#F0FDF4"

    angle = -90 + (report["risk_score"] * 1.8)
    st.markdown(
        f"""<div class="ss-report-card" style="border-left:3px solid {color};display:flex;align-items:center;justify-content:space-between;gap:16px;padding:20px 22px;flex-wrap:wrap;">
<div style="min-width:0;flex:1 1 220px;">
<div style="background:{bg};color:{color};display:inline-block;padding:4px 12px;border-radius:999px;font-weight:700;font-size:11px;margin-bottom:8px;letter-spacing:0.02em;">{icon} {risk} RISK &bull; {report['risk_score']} / 100</div>
<div style="font-family:'Playfair Display',Georgia,serif;font-size:clamp(1.1rem,2.2vw,1.35rem);font-weight:600;color:#0A0A0A;margin-bottom:4px;letter-spacing:-0.01em;word-break:break-word;">{report['scam_type']}</div>
<div style="font-size:12.5px;color:#4B5563;">Input Type: <strong style="color:#0A0A0A;">{report['input_type']}</strong></div>
</div>
<svg width="150" height="88" viewBox="0 0 200 115" style="flex:none;max-width:100%;height:auto;">
<path d="M 20 100 A 80 80 0 0 1 60 31" fill="none" stroke="#16A34A" stroke-width="16"/>
<path d="M 60 31 A 80 80 0 0 1 140 31" fill="none" stroke="#F59E0B" stroke-width="16"/>
<path d="M 140 31 A 80 80 0 0 1 180 100" fill="none" stroke="#DC2626" stroke-width="16"/>
<g class="ss-gauge-needle" style="transform:rotate({angle}deg);"><line x1="100" y1="100" x2="100" y2="34" stroke="#0A0A0A" stroke-width="5" stroke-linecap="round"/></g>
<circle cx="100" cy="100" r="7" fill="#0A0A0A"/>
</svg>
</div>""",
        unsafe_allow_html=True,
    )

    rows_html = ""
    for chk, scanned, safe, status in build_comparison_rows(report):
        badge = "❌ MISMATCH" if status == "MISMATCH" else "⚠️ CHECK" if status in ("WARNING", "CHECK") else "✅ MATCH"
        rows_html += (
            f"<tr><td><strong>{html_lib.escape(str(chk))}</strong></td>"
            f"<td><code>{html_lib.escape(str(scanned))}</code></td>"
            f"<td>{html_lib.escape(str(safe))}</td>"
            f"<td><strong>{badge}</strong></td></tr>"
        )

    st.markdown(
        f"""<div class="ss-report-card">
<div style="font-size:13.5px;font-weight:700;color:#0A0A0A;margin-bottom:10px;">🔍 Side-by-Side Comparison: Scanned vs. Safe Standard</div>
<div style="overflow-x:auto;">
<table class="ss-comp-table">
<thead><tr><th>Check</th><th>Your Input (Scanned)</th><th>Safe / Official Standard</th><th>Status</th></tr></thead>
<tbody>{rows_html}</tbody>
</table>
</div>
</div>""",
        unsafe_allow_html=True,
    )

    bars_html = ""
    for i, (label, val) in enumerate(build_signal_bars(report)):
        b_color = "#DC2626" if val >= 66 else "#D97706" if val >= 35 else "#16A34A"
        bars_html += (
            f"<div style='margin-bottom:12px;'>"
            f"<div style='display:flex;justify-content:space-between;font-size:12.5px;font-weight:600;color:#0A0A0A;gap:8px;'>"
            f"<span>{label}</span><span>{val}%</span></div>"
            f"<div style='background:#E5E7EB;border-radius:5px;height:8px;margin-top:5px;'>"
            f"<div class='ss-signal-fill' style='background:{b_color};width:{val}%;height:8px;border-radius:5px;animation-delay:{0.1 + i * 0.12}s;'></div>"
            f"</div></div>"
        )
    st.markdown(
        f"""<div class="ss-report-card">
<div style="font-size:13.5px;font-weight:700;color:#0A0A0A;margin-bottom:12px;">📊 Risk Signal Breakdown</div>
{bars_html}
</div>""",
        unsafe_allow_html=True,
    )

    with st.expander("🛡️ View Detailed Warnings & Recommended Safe Actions"):
        c1, c2 = st.columns(2)
        with c1:
            st.markdown("**🔍 Why It Was Flagged**")
            for f in report["flags"]:
                st.write(f"• {f}")
        with c2:
            st.markdown("**✅ Recommended Safe Actions**")
            for a in report["safe_actions"]:
                st.write(f"• {a}")


_, center_col, _ = st.columns([0.9, 7.2, 0.9])
with center_col:
    tab_url, tab_qr, tab_img = st.tabs([
        "🔗  Verify URL",
        "📷  Verify QR Code",
        "🖼️  Verify Screenshot",
    ])

    with tab_url:
        st.markdown('<div class="ss-sec-heading">Verify a Suspicious URL</div>', unsafe_allow_html=True)
        st.markdown('<div class="ss-sec-desc">Paste any website link, fake KYC URL, or raw UPI payment link below.</div>', unsafe_allow_html=True)
        url_text = st.text_input(
            "URL Input",
            placeholder="e.g., http://hdfc-kyc-update.xyz/verify",
            label_visibility="collapsed",
            key="url_box",
        )
        if render_inline_actions("url", "url_report", "Verify URL"):
            if url_text.strip():
                with st.spinner("Analyzing URL…"):
                    st.session_state.url_report = analyze_input(url_text.strip())
                st.rerun()
            else:
                st.warning("Please paste a URL before clicking Verify URL.")
        if st.session_state.url_report:
            show_interactive_report(st.session_state.url_report)

    with tab_qr:
        st.markdown('<div class="ss-sec-heading">Verify a QR Code</div>', unsafe_allow_html=True)
        st.markdown('<div class="ss-sec-desc">Upload a PNG or JPG image of a payment or KYC QR code. Decoded safely and never auto-opened.</div>', unsafe_allow_html=True)
        qr_file = st.file_uploader(
            "Upload QR Code",
            type=["png", "jpg", "jpeg"],
            label_visibility="collapsed",
            key="qr_box",
        )
        if render_inline_actions("qr", "qr_report", "Verify QR Code"):
            if qr_file is not None:
                with st.spinner("Decoding QR code…"):
                    decoded = decode_qr_image(qr_file.read())
                if decoded:
                    st.session_state.qr_report = analyze_input(decoded)
                    st.rerun()
                else:
                    st.error("No readable QR code detected in that image. Please upload a clearer QR image.")
            else:
                st.warning("Please select a QR code image first.")
        if st.session_state.qr_report:
            show_interactive_report(st.session_state.qr_report)

    with tab_img:
        st.markdown('<div class="ss-sec-heading">Verify a Screenshot or Image</div>', unsafe_allow_html=True)
        st.markdown('<div class="ss-sec-desc">Upload a screenshot of a suspicious SMS, WhatsApp message, or payment request to extract any embedded QR code.</div>', unsafe_allow_html=True)
        img_file = st.file_uploader(
            "Upload Screenshot",
            type=["png", "jpg", "jpeg"],
            label_visibility="collapsed",
            key="img_box",
        )
        if render_inline_actions("img", "img_report", "Scan Screenshot"):
            if img_file is not None:
                with st.spinner("Scanning screenshot…"):
                    decoded_from_ss = decode_qr_image(img_file.read())
                if decoded_from_ss:
                    st.session_state.img_report = analyze_input(decoded_from_ss)
                    st.rerun()
                else:
                    st.info("No QR code found in this screenshot. Full OCR text scanning can be connected in the next step.")
            else:
                st.warning("Please upload a screenshot image first.")
        if st.session_state.img_report:
            show_interactive_report(st.session_state.img_report)

# =============================================================================
# 7. FAQ
# =============================================================================
st.markdown(
    """<section id="faq" class="lx-faq">
<div class="lx-sec-head">
<span class="lx-sec-eyebrow">FAQ</span>
<h2>Your questions, answered.</h2>
<p>Still unsure? Send us your URL and we'll walk you through a scan.</p>
</div>
<div class="lx-faq-grid">
<div class="lx-faq-side">
<div class="lx-faq-contact-icon">?</div>
<h3>Have another question?</h3>
<p>We reply within one business day.</p>
<div class="lx-faq-contact"><span>&#9993;</span><span>support@scamshield.in</span></div>
</div>
<div>
<div class="lx-faq-item"><span>Is it safe to scan my production link?</span><span class="marker">&minus;</span></div>
<div class="lx-faq-item"><span>How is this different from a regular antivirus?</span><span class="marker">+</span></div>
<div class="lx-faq-item"><span>Does it replace my bank's fraud team?</span><span class="marker">+</span></div>
<div class="lx-faq-item"><span>Can ScamShield scan links behind a login?</span><span class="marker">+</span></div>
<div class="lx-faq-item"><span>What do I need to install?</span><span class="marker">+</span></div>
<div class="lx-faq-item"><span>How long does a scan take?</span><span class="marker">+</span></div>
</div>
</div>
</section>""",
    unsafe_allow_html=True,
)

# =============================================================================
# 8. LANDSCAPE CTA BAND
# =============================================================================
st.markdown(
    """<section class="lx-cta-band">
<h2>See what an attacker would see.</h2>
<p>Run your first scan in minutes. No credit card, no account, no data stored.</p>
<a class="lx-cta-band-btn" href="#scan">&#128737; Start Security Scan</a>
</section>""",
    unsafe_allow_html=True,
)

# =============================================================================
# 9. BLACK FOOTER
# =============================================================================
st.markdown(
    """<footer class="lx-footer">
<div class="lx-footer-grid">
<div>
<div class="lx-footer-brand"><span class="lx-brand-dot"></span><span>ScamShield</span></div>
<p style="margin:0;font-size:12.5px;color:#9CA3AF;max-width:32ch;">AI-powered scam testing for everyday links, QR codes and payment screenshots.</p>
</div>
<div>
<h4>Product</h4>
<ul><li>URL Scanner</li><li>QR Decoder</li><li>Screenshot Scan</li><li>PDF Reports</li><li>Pricing</li></ul>
</div>
<div>
<h4>Resources</h4>
<ul><li>Docs</li><li>How it works</li><li>Blog</li><li>Status</li></ul>
</div>
<div>
<h4>Company</h4>
<ul><li>About</li><li>Careers</li><li>Contact</li><li>Responsible Disclosure</li></ul>
</div>
<div>
<h4>Legal</h4>
<ul><li>Privacy</li><li>Terms</li><li>Acceptable Use</li></ul>
</div>
</div>
<div class="lx-footer-bottom">
<span>&copy; 2026 ScamShield. All rights reserved. Informational verification only.</span>
<div class="lx-footer-socials"><span>&#120143;</span><span>in</span><span>&#9673;</span></div>
</div>
</footer>""",
    unsafe_allow_html=True,
)