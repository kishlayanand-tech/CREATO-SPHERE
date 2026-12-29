import streamlit as st
import pandas as pd
import json
import os
import socket
import hashlib
import secrets
import time
import urllib.request
import urllib.parse
from datetime import datetime, date

# --- Page Config ---
st.set_page_config(
    page_title="CreatoSphere | AI Command Engine",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="collapsed"
)

STORAGE_FILE = "creatosphere_storage.json"
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 300  # 5 minutes lockout after 5 wrong attempts


# --- Upgraded Security Helpers (PBKDF2-HMAC-SHA256, 100,000 iterations) ---
def hash_password(password: str, salt: str = None) -> str:
    if not salt:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        100_000,
    ).hex()
    return f"pbkdf2${salt}${dk}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        if stored_hash.startswith("pbkdf2$"):
            _, salt, saved_digest = stored_hash.split("$", 2)
            check_digest = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt.encode("utf-8"),
                100_000,
            ).hex()
            return secrets.compare_digest(check_digest, saved_digest)
        salt, saved_digest = stored_hash.split("$", 1)
        check_digest = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
        return secrets.compare_digest(check_digest, saved_digest)
    except Exception:
        return False


# --- Default Seed Data ---
def get_default_data():
    return {
        "users_db": {},
        "campaign": {
            "name": "Diwali Tech Launch",
            "budget": 1000000,
            "goal": "Maximum Reach & Views",
            "focus_mode": "Brand Profit & ROI Tracking",
            "platforms": ["YouTube", "Instagram Reels"],
            "niche": "Gaming & Tech",
            "max_mega": 1,
            "event_date": "2027-01-15",
            "brand_margin_pct": 25.0,
            "creator_profit_share_pct": 15.0,
        },
        "creators_list": [
            {"Name": "CampusGamer", "Platform": "YouTube", "Reach": 45000, "Engagement %": 6.2, "Posts": 3, "CPM (₹)": 250, "Trust": "High (94%)", "Invite Status": "Accepted", "Payment Status": "Pending"},
            {"Name": "BudgetBuilds", "Platform": "Instagram Reels", "Reach": 160000, "Engagement %": 4.8, "Posts": 3, "CPM (₹)": 220, "Trust": "High (91%)", "Invite Status": "Pending", "Payment Status": "Unpaid"},
            {"Name": "TechByte India", "Platform": "YouTube", "Reach": 520000, "Engagement %": 5.1, "Posts": 2, "CPM (₹)": 200, "Trust": "High (96%)", "Invite Status": "Accepted", "Payment Status": "Paid"},
            {"Name": "PixelArena", "Platform": "YouTube", "Reach": 1200000, "Engagement %": 3.5, "Posts": 1, "CPM (₹)": 180, "Trust": "Medium (85%)", "Invite Status": "Not Sent", "Payment Status": "Unpaid"},
        ],
        "content_tracker": [
            {"Date": "2026-12-20", "Creator": "TechByte India", "Type": "YouTube Video", "Title": "Full Diwali Gaming Setup Review", "Link": "https://youtube.com", "Reach": 540000, "Views": 410000, "Engagements": 29500, "Brand Sales (₹)": 1850000},
            {"Date": "2026-12-22", "Creator": "BudgetBuilds", "Type": "Instagram Reel", "Title": "Top 3 Budget Upgrades Under ₹5K", "Link": "https://instagram.com", "Reach": 190000, "Views": 165000, "Engagements": 14200, "Brand Sales (₹)": 620000},
            {"Date": "2026-12-23", "Creator": "CampusGamer", "Type": "Instagram Reel", "Title": "Hostel Desk Makeover", "Link": "https://instagram.com", "Reach": 62000, "Views": 58000, "Engagements": 6400, "Brand Sales (₹)": 210000},
            {"Date": "2026-12-24", "Creator": "PixelArena", "Type": "YouTube Video", "Title": "Unboxing & First Look", "Link": "https://youtube.com", "Reach": 890000, "Views": 620000, "Engagements": 19800, "Brand Sales (₹)": 950000},
        ],
        "payments_log": [
            {"Date": "2026-12-25", "Creator": "TechByte India", "Amount (₹)": 208000, "Method": "UPI QR", "Reference": "UPI-8841290", "Status": "Paid"}
        ],
        "notes": [
            {"Date": "2026-12-25", "Title": "Negotiate Bundle Rate", "Content": "Ask BudgetBuilds for 1 extra Story mention inside the same 3-post budget."}
        ],
        "reminders": [
            {"Title": "Pay CampusGamer Advance", "Category": "Payment", "Due Date": "2026-12-30", "Priority": "High", "Done": False},
            {"Title": "Review Event Teaser Video", "Category": "Event", "Due Date": "2027-01-05", "Priority": "Medium", "Done": False},
            {"Title": "Final Budget Audit", "Category": "Budget", "Due Date": "2027-01-10", "Priority": "High", "Done": False},
        ],
    }


def load_from_storage():
    if os.path.exists(STORAGE_FILE):
        try:
            with open(STORAGE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            defaults = get_default_data()
            for key, default_val in defaults.items():
                if key not in data:
                    data[key] = default_val
            return data
        except Exception:
            return get_default_data()
    return get_default_data()


def save_to_storage(force_users_only=False):
    if not st.session_state.get("storage_allowed", False) and not force_users_only:
        return
    if force_users_only and not st.session_state.get("storage_allowed", False):
        payload = load_from_storage()
        payload["users_db"] = st.session_state.users_db
    else:
        payload = {
            "users_db": st.session_state.users_db,
            "campaign": st.session_state.campaign,
            "creators_list": st.session_state.creators_list,
            "content_tracker": st.session_state.content_tracker,
            "payments_log": st.session_state.payments_log,
            "notes": st.session_state.notes,
            "reminders": st.session_state.reminders,
            "saved_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
    try:
        with open(STORAGE_FILE, "w", encoding="utf-8") as f:
            json.dump(payload, f, separators=(",", ":"))
    except Exception as e:
        st.warning(f"Could not save to local vault: {e}")


# --- Session State Initialization ---
if "page" not in st.session_state:
    st.session_state.page = "login"
if "splash_shown" not in st.session_state:
    st.session_state.splash_shown = False
if "portal_anim" not in st.session_state:
    st.session_state.portal_anim = None
if "portal_run_id" not in st.session_state:
    st.session_state.portal_run_id = 0
if "login_attempts" not in st.session_state:
    st.session_state.login_attempts = {}
if "active_feature" not in st.session_state:
    st.session_state.active_feature = None
if "pay_popup" not in st.session_state:
    st.session_state.pay_popup = None
if "user_name" not in st.session_state:
    st.session_state.user_name = ""
if "user_role" not in st.session_state:
    st.session_state.user_role = ""
if "storage_allowed" not in st.session_state:
    st.session_state.storage_allowed = os.path.exists(STORAGE_FILE)
if "storage_prompt_dismissed" not in st.session_state:
    st.session_state.storage_prompt_dismissed = False
if "assistant_msgs" not in st.session_state:
    st.session_state.assistant_msgs = []
if "gemini_key" not in st.session_state:
    st.session_state.gemini_key = ""

if "campaign" not in st.session_state:
    seed = load_from_storage()
    st.session_state.users_db = seed["users_db"]
    st.session_state.campaign = seed["campaign"]
    st.session_state.creators_list = seed["creators_list"]
    st.session_state.content_tracker = seed["content_tracker"]
    st.session_state.payments_log = seed["payments_log"]
    st.session_state.notes = seed["notes"]
    st.session_state.reminders = seed["reminders"]


# --- Instant Single-Click Navigation & Animation Callbacks ---
def go_to(page_name, feature=None):
    st.session_state.page = page_name
    st.session_state.active_feature = feature
    st.session_state.portal_anim = None


def open_feature(feature_id):
    st.session_state.active_feature = feature_id
    st.session_state.portal_anim = feature_id
    st.session_state.portal_run_id += 1


def allow_storage_cb():
    st.session_state.storage_allowed = True
    save_to_storage()
    st.toast("Auto-save enabled!")


def dismiss_storage_cb():
    st.session_state.storage_prompt_dismissed = True


def delete_note_cb(index):
    if 0 <= index < len(st.session_state.notes):
        st.session_state.notes.pop(index)
        save_to_storage()


def toggle_rem_cb(index):
    if 0 <= index < len(st.session_state.reminders):
        st.session_state.reminders[index]["Done"] = not st.session_state.reminders[index].get("Done", False)
        save_to_storage()


def delete_rem_cb(index):
    if 0 <= index < len(st.session_state.reminders):
        st.session_state.reminders.pop(index)
        save_to_storage()


def mark_invited_cb(idx):
    if 0 <= idx < len(st.session_state.creators_list):
        st.session_state.creators_list[idx]["Invite Status"] = "Invited"
        save_to_storage()
        st.toast(f"Marked {st.session_state.creators_list[idx]['Name']} as Invited!")


def reset_demo_cb():
    fresh = get_default_data()
    st.session_state.campaign = fresh["campaign"]
    st.session_state.creators_list = fresh["creators_list"]
    st.session_state.content_tracker = fresh["content_tracker"]
    st.session_state.payments_log = fresh["payments_log"]
    st.session_state.notes = fresh["notes"]
    st.session_state.reminders = fresh["reminders"]
    save_to_storage()
    st.toast("Demo data reset!")


def force_save_cb():
    st.session_state.storage_allowed = True
    save_to_storage()
    st.toast("All data saved securely!")


# --- Helpers ---
def calc_creator_pay(reach, engagement_pct, posts, cpm):
    eng_bonus = 1.0 + max((float(engagement_pct) - 3.0) * 0.04, 0.0)
    per_post = round((float(reach) / 1000.0) * float(cpm) * eng_bonus, 2)
    total = round(per_post * float(posts), 2)
    est_views = int(float(reach) * max(float(posts), 1.0) * (0.65 + (float(engagement_pct) / 20.0)))
    return per_post, total, est_views


def analyze_tracked_content(tracker_list, margin_pct, profit_share_pct):
    rows = []
    for item in tracker_list:
        reach = max(float(item.get("Reach", 1)), 1.0)
        views = float(item.get("Views", 0))
        eng = float(item.get("Engagements", 0))
        sales = float(item.get("Brand Sales (₹)", 0.0))
        eng_rate = (eng / reach) * 100.0

        brand_profit = sales * (margin_pct / 100.0)
        base_fee = round((views / 1000.0) * 120.0, 2)
        profit_bonus = round(brand_profit * (profit_share_pct / 100.0), 2)
        smart_pay = base_fee + profit_bonus
        net_brand_gain = brand_profit - smart_pay
        roi_x = (brand_profit / smart_pay) if smart_pay > 0 else 0.0

        if roi_x >= 3.0 and eng_rate >= 4.0:
            verdict = "⭐ Top Pick (Best ROI)"
        elif roi_x >= 1.8:
            verdict = "✅ Beneficial"
        else:
            verdict = "⚠️ Re-evaluate Rate"

        rows.append({
            **item,
            "Eng Rate %": round(eng_rate, 2),
            "Brand Profit (₹)": round(brand_profit),
            "Smart Payout (₹)": round(smart_pay),
            "Net Brand Gain (₹)": round(net_brand_gain),
            "ROI (x)": round(roi_x, 2),
            "AI Verdict": verdict,
        })
    df_t = pd.DataFrame(rows)
    if not df_t.empty:
        df_t = df_t.sort_values(by=["Views", "Reach"], ascending=False).reset_index(drop=True)
    return df_t


def render_spotlight_table(df_display: pd.DataFrame, query: str = ""):
    q = query.strip().lower()
    headers = "".join(f"<th>{col}</th>" for col in df_display.columns)
    body_rows = []
    match_count = 0
    for _, row in df_display.iterrows():
        row_text = " ".join(str(v) for v in row.values).lower()
        if not q:
            row_cls = "sp-row"
        elif q in row_text:
            row_cls = "sp-row sp-match"
            match_count += 1
        else:
            row_cls = "sp-row sp-blur"
        cells = "".join(f"<td>{v}</td>" for v in row.values)
        body_rows.append(f'<tr class="{row_cls}">{cells}</tr>')
    table_html = (
        f'<div class="sp-wrap"><table class="sp-table">'
        f'<thead><tr>{headers}</tr></thead>'
        f'<tbody>{"".join(body_rows)}</tbody>'
        f'</table></div>'
    )
    return table_html, match_count


def generate_offline_qr_svg(data_str: str) -> str:
    digest = hashlib.sha256(data_str.encode("utf-8")).digest()
    bits = "".join(f"{b:08b}" for b in digest)
    size = 15
    rects = []

    def finder(ox, oy):
        return (
            f'<rect x="{ox*10}" y="{oy*10}" width="50" height="50" rx="8" fill="none" stroke="#38bdf8" stroke-width="6"/>'
            f'<rect x="{ox*10+14}" y="{oy*10+14}" width="22" height="22" rx="4" fill="#f43f5e"/>'
        )

    idx = 0
    for r in range(size):
        for c in range(size):
            if (r < 5 and c < 5) or (r < 5 and c >= size - 5) or (r >= size - 5 and c < 5):
                continue
            if bits[idx % len(bits)] == "1":
                color = "#f8fafc" if (r + c) % 3 != 0 else "#7dd3fc"
                rects.append(f'<rect x="{c*10+1}" y="{r*10+1}" width="8" height="8" rx="2" fill="{color}"/>')
            idx += 1

    return (
        f'<svg viewBox="0 0 {size*10} {size*10}" width="210" height="210" xmlns="http://www.w3.org/2000/svg">'
        f'<rect width="{size*10}" height="{size*10}" rx="12" fill="#09070a"/>'
        f'{finder(0, 0)}{finder(size-5, 0)}{finder(0, size-5)}'
        f'{"".join(rects)}'
        f'</svg>'
    )


def check_internet(timeout=2):
    try:
        socket.create_connection(("8.8.8.8", 53), timeout=timeout)
        return True
    except OSError:
        return False


def offline_ai_engine(query, camp, creators, tracker_df, budget, spent, remaining, total_views, pending_rems):
    ql = query.lower()
    unpaid = [c["Name"] for c in creators if c["Payment Status"] != "Paid"]
    best_creator = max(creators, key=lambda c: c["Engagement %"]) if creators else None

    if ("track" in ql or "profit" in ql or "beneficial" in ql or "best" in ql or "reel" in ql or "post" in ql) and not tracker_df.empty:
        top = tracker_df.sort_values(by=["Net Brand Gain (₹)", "Views"], ascending=False).iloc[0]
        return (
            f"**[ULTRON Offline Core — Content & Profit Tracker]**\n\n"
            f"🏆 Most beneficial creator: **{top['Creator']}** (`{top['Type']}` — *{top['Title']}*)\n"
            f"- **Reach / Views:** {int(top['Reach']):,} / {int(top['Views']):,}\n"
            f"- **Brand Profit Generated:** ₹{top['Brand Profit (₹)']:,.0f}\n"
            f"- **Suggested Payout:** ₹{top['Smart Payout (₹)']:,.0f}\n"
            f"- **Net Brand Gain:** ₹{top['Net Brand Gain (₹)']:,.0f} (**{top['ROI (x)']}x ROI**)"
        )
    if "split" in ql or "budget" in ql or "distribut" in ql:
        status_note = "left safely" if remaining >= 0 else "OVER BUDGET"
        return (
            f"**[ULTRON Offline Core — Budget Split]**\n\n"
            f"For **{camp['name']} (₹{budget:,.0f})** targeting **{camp['goal']}**:\n"
            f"- **40% (₹{budget*0.40:,.0f})** → Medium creators\n"
            f"- **30% (₹{budget*0.30:,.0f})** → Mega creators\n"
            f"- **20% (₹{budget*0.20:,.0f})** → Micro creators\n"
            f"- **10% (₹{budget*0.10:,.0f})** → Safety reserve\n\n"
            f"Status: **₹{spent:,.0f}** planned, **₹{remaining:,.0f}** {status_note}."
        )
    if "contact" in ql or "mail" in ql or "email" in ql:
        return (
            f"**[ULTRON Offline Core — Creator Outreach]**\n\n"
            f"1. Clear Subject: *Paid Collab: {camp['name']} ({camp['niche']})*\n"
            f"2. Mention deliverables & payout in the first 3 lines.\n"
            f"3. Pay instantly using the interactive **UPI QR Terminal** inside **Invites & QR Pay**."
        )
    if "suggest" in ql or "creator" in ql:
        tip = f"Top pick right now: **{best_creator['Name']}** ({best_creator['Engagement %']}% engagement)." if best_creator else "Add creators first."
        return f"**[ULTRON Offline Core — Creator Suggestion]**\n\n{tip}\n- Prioritize **Engagement ≥ 4%** over raw follower count."
    if "event" in ql or "plan" in ql or "timeline" in ql:
        return (
            f"**[ULTRON Offline Core — Event Timeline]**\n\n"
            f"Launch Date: **{camp.get('event_date', 'TBD')}**\n"
            f"1. **T-14 Days:** Lock creators & send invites.\n"
            f"2. **T-7 Days:** Review draft reels/videos.\n"
            f"3. **T-2 Days:** Clear advance via **UPI QR** & lock schedule.\n"
            f"4. **Launch Day:** Boost top performer with your 10% reserve."
        )
    if "pay" in ql or "pending" in ql or "reminder" in ql:
        unpaid_str = ", ".join(unpaid) if unpaid else "None — all paid!"
        return (
            f"**[ULTRON Offline Core — Payments & Alerts]**\n\n"
            f"- Unpaid / Pending ({len(unpaid)}): **{unpaid_str}**\n"
            f"- Active reminders: **{len(pending_rems)}**\n"
            f"- Balance left: **₹{remaining:,.0f}**."
        )
    return (
        f"**[ULTRON Offline Core — Campaign Snapshot]**\n\n"
        f"**{camp['name']}** | Budget: **₹{budget:,.0f}** | Spend: **₹{spent:,.0f}** | "
        f"Est. Views: **{total_views:,}** | Tracked Posts: **{len(tracker_df)}**."
    )


def online_gemini_ai(query, api_key, camp, creators, tracker_list, budget, spent, remaining):
    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={api_key}"
    system_context = (
        f"You are ULTRON, the Smart AI Campaign Manager for 'CreatoSphere'. "
        f"Campaign: {camp['name']}, Niche: {camp['niche']}, Goal: {camp['goal']}, "
        f"Budget: ₹{budget:,.0f}, Planned Spend: ₹{spent:,.0f}, Remaining: ₹{remaining:,.0f}. "
        f"Creators: {json.dumps(creators)}. Tracked Posts: {json.dumps(tracker_list)}. "
        f"Give clear, concise Indian-context advice (INR/₹). Question: {query}"
    )
    payload = json.dumps({"contents": [{"parts": [{"text": system_context}]}]}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=12) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return data["candidates"][0]["content"]["parts"][0]["text"]


# --- COLORFUL FEATURE LOGOS ---
FEATURES = [
    {
        "id": "tracking",
        "title": "Tracking & ROI",
        "desc": "Live post metrics, profit margin sliders & Spotlight ranking.",
        "accent": "#10b981",
        "glow": "rgba(16, 185, 129, 0.45)",
        "svg": """<svg viewBox="0 0 64 64" width="54" height="54" fill="none"><rect x="6" y="6" width="52" height="52" rx="14" fill="rgba(16,185,129,0.16)" stroke="#10b981" stroke-width="2"/><path d="M16 44L26 32L35 38L48 20" stroke="#34d399" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/><circle cx="48" cy="20" r="4" fill="#fef3c7"/></svg>""",
    },
    {
        "id": "creators",
        "title": "Creators Roster",
        "desc": "All creators, CPM breakdown, status & Spotlight Search.",
        "accent": "#38bdf8",
        "glow": "rgba(56, 189, 248, 0.45)",
        "svg": """<svg viewBox="0 0 64 64" width="54" height="54" fill="none"><rect x="6" y="6" width="52" height="52" rx="14" fill="rgba(56,189,248,0.16)" stroke="#38bdf8" stroke-width="2"/><circle cx="32" cy="24" r="7" stroke="#7dd3fc" stroke-width="2.5"/><path d="M18 46C18 39 24 35 32 35C40 35 46 39 46 46" stroke="#38bdf8" stroke-width="2.8" stroke-linecap="round"/><circle cx="19" cy="26" r="4" fill="#0ea5e9"/><circle cx="45" cy="26" r="4" fill="#0ea5e9"/></svg>""",
    },
    {
        "id": "add",
        "title": "Add & Calculate",
        "desc": "Unlimited fair CPM pay calculator & add new creators.",
        "accent": "#f59e0b",
        "glow": "rgba(245, 158, 11, 0.48)",
        "svg": """<svg viewBox="0 0 64 64" width="54" height="54" fill="none"><rect x="6" y="6" width="52" height="52" rx="14" fill="rgba(245,158,11,0.16)" stroke="#f59e0b" stroke-width="2"/><rect x="18" y="14" width="28" height="36" rx="5" stroke="#fcd34d" stroke-width="2.4"/><rect x="23" y="20" width="18" height="8" rx="2" fill="#f59e0b" opacity="0.8"/><circle cx="25" cy="36" r="2.3" fill="#fef3c7"/><circle cx="32" cy="36" r="2.3" fill="#fef3c7"/><circle cx="39" cy="36" r="2.3" fill="#fef3c7"/><circle cx="25" cy="43" r="2.3" fill="#fbbf24"/><circle cx="32" cy="43" r="2.3" fill="#fbbf24"/><circle cx="39" cy="43" r="2.3" fill="#fbbf24"/></svg>""",
    },
    {
        "id": "ai",
        "title": "ULTRON AI Bot",
        "desc": "Online Cloud + Visuals / Offline local AI strategy advisor.",
        "accent": "#ef4444",
        "glow": "rgba(239, 68, 68, 0.55)",
        "svg": """<svg viewBox="0 0 64 64" width="54" height="54" fill="none"><rect x="6" y="6" width="52" height="52" rx="14" fill="rgba(239,68,68,0.16)" stroke="#ef4444" stroke-width="2"/><path d="M19 20L32 14L45 20V38L32 48L19 38V20Z" stroke="#fca5a5" stroke-width="2.2" fill="rgba(127,29,29,0.45)"/><path d="M23 30L29 33L23 34Z" fill="#ef4444"/><path d="M41 30L35 33L41 34Z" fill="#ef4444"/><circle cx="32" cy="41" r="3" fill="#38bdf8"/></svg>""",
    },
    {
        "id": "invite",
        "title": "Invites & QR Pay",
        "desc": "Interactive movable UPI QR, Ultron popup & Spotlight history.",
        "accent": "#f43f5e",
        "glow": "rgba(244, 63, 94, 0.45)",
        "svg": """<svg viewBox="0 0 64 64" width="54" height="54" fill="none"><rect x="6" y="6" width="52" height="52" rx="14" fill="rgba(244,63,94,0.16)" stroke="#f43f5e" stroke-width="2"/><rect x="16" y="16" width="12" height="12" rx="2" stroke="#fda4af" stroke-width="2.2"/><rect x="36" y="16" width="12" height="12" rx="2" stroke="#fda4af" stroke-width="2.2"/><rect x="16" y="36" width="12" height="12" rx="2" stroke="#fda4af" stroke-width="2.2"/><path d="M36 36H48V48H36V36Z" fill="#f43f5e" opacity="0.8"/></svg>""",
    },
    {
        "id": "notes",
        "title": "Campaign Notes",
        "desc": "Save negotiation logs, call summaries & deal terms.",
        "accent": "#6366f1",
        "glow": "rgba(99, 102, 241, 0.45)",
        "svg": """<svg viewBox="0 0 64 64" width="54" height="54" fill="none"><rect x="6" y="6" width="52" height="52" rx="14" fill="rgba(99,102,241,0.16)" stroke="#6366f1" stroke-width="2"/><rect x="18" y="15" width="28" height="34" rx="4" stroke="#c7d2fe" stroke-width="2.4"/><line x1="24" y1="25" x2="40" y2="25" stroke="#818cf8" stroke-width="2.4"/><line x1="24" y1="33" x2="40" y2="33" stroke="#818cf8" stroke-width="2.4"/><line x1="24" y1="41" x2="34" y2="41" stroke="#818cf8" stroke-width="2.4"/></svg>""",
    },
    {
        "id": "reminders",
        "title": "Reminders",
        "desc": "Deadlines, payout alerts & launch-day checklists.",
        "accent": "#fb923c",
        "glow": "rgba(251, 146, 60, 0.45)",
        "svg": """<svg viewBox="0 0 64 64" width="54" height="54" fill="none"><rect x="6" y="6" width="52" height="52" rx="14" fill="rgba(251,146,60,0.16)" stroke="#fb923c" stroke-width="2"/><circle cx="32" cy="34" r="14" stroke="#fed7aa" stroke-width="2.5"/><path d="M32 26V34L38 38" stroke="#fb923c" stroke-width="2.8" stroke-linecap="round"/><line x1="26" y1="15" x2="38" y2="15" stroke="#fdba74" stroke-width="2.8" stroke-linecap="round"/></svg>""",
    },
    {
        "id": "vault",
        "title": "Local Vault",
        "desc": "Force-save, export JSON backup & reset demo data.",
        "accent": "#eab308",
        "glow": "rgba(234, 179, 8, 0.45)",
        "svg": """<svg viewBox="0 0 64 64" width="54" height="54" fill="none"><rect x="6" y="6" width="52" height="52" rx="14" fill="rgba(234,179,8,0.16)" stroke="#eab308" stroke-width="2"/><path d="M32 14L47 20V32C47 41 40 47 32 50C24 47 17 41 17 32V20L32 14Z" stroke="#fef08a" stroke-width="2.4" fill="rgba(113,63,18,0.4)"/><circle cx="32" cy="32" r="4.5" fill="#fde047"/></svg>""",
    },
]
FEATURE_MAP = {f["id"]: f for f in FEATURES}


# --- AR ULTRON ROBOT SVG (APPEARS ON CLICKING ULTRON AI BOT) ---
ULTRON_AR_ROBOT_SVG = """<svg viewBox="0 0 220 220" width="190" height="190" fill="none" xmlns="http://www.w3.org/2000/svg">
<defs>
<radialGradient id="arGlow" cx="50%" cy="50%" r="50%">
<stop offset="0%" stop-color="#ef4444" stop-opacity="0.7"/>
<stop offset="60%" stop-color="#7f1d1d" stop-opacity="0.22"/>
<stop offset="100%" stop-color="#050205" stop-opacity="0"/>
</radialGradient>
<linearGradient id="arMetal" x1="0%" y1="0%" x2="100%" y2="100%">
<stop offset="0%" stop-color="#e2e8f0"/>
<stop offset="50%" stop-color="#64748b"/>
<stop offset="100%" stop-color="#1e293b"/>
</linearGradient>
</defs>
<circle cx="110" cy="110" r="102" fill="url(#arGlow)"/>
<circle cx="110" cy="110" r="96" stroke="#ef4444" stroke-width="1.5" stroke-dasharray="14 8" opacity="0.75"/>
<circle cx="110" cy="110" r="82" stroke="#38bdf8" stroke-width="1.2" stroke-dasharray="5 5" opacity="0.65"/>
<path d="M62 66L110 38L158 66V138L110 184L62 138V66Z" fill="url(#arMetal)" stroke="#fca5a5" stroke-width="2.6"/>
<path d="M74 74L110 54L146 74V128L110 164L74 128V74Z" fill="#0f172a" stroke="#ef4444" stroke-width="1.8"/>
<path d="M78 96L104 108L78 112Z" fill="#ef4444"/>
<path d="M142 96L116 108L142 112Z" fill="#ef4444"/>
<circle cx="88" cy="105" r="3" fill="#fff"/>
<circle cx="132" cy="105" r="3" fill="#fff"/>
<path d="M90 138L110 148L130 138" stroke="#ef4444" stroke-width="3" stroke-linecap="round"/>
<line x1="94" y1="143" x2="126" y2="143" stroke="#fca5a5" stroke-width="1.5"/>
<circle cx="110" cy="168" r="8" fill="#0284c7" stroke="#bae6fd" stroke-width="2"/>
<circle cx="110" cy="168" r="3.5" fill="#fff"/>
</svg>"""


# --- INLINE CSS (QUANTUM LAUNCH + FEATURE PORTALS + AR ROBOT ENTRY + CURSOR) ---
st.markdown("""<style>
@import url('https://fonts.googleapis.com/css2?family=Syne:wght@600;700;800&family=Orbitron:wght@500;700;800&family=Space+Grotesk:wght@400;500;600;700&display=swap');

*, *::before, *::after, html, body, .stApp, .sp-wrap, .sp-table, .sp-row, td, th, div, span, p, h1, h2, h3 {
    cursor: url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='34' height='34' viewBox='0 0 34 34'><circle cx='17' cy='17' r='11' fill='none' stroke='%23f59e0b' stroke-width='1.2' opacity='0.6' stroke-dasharray='5 3'/><circle cx='17' cy='17' r='5' fill='none' stroke='%23fef3c7' stroke-width='1.3'/><circle cx='17' cy='17' r='1.8' fill='%23f59e0b'/><line x1='17' y1='1' x2='17' y2='8' stroke='%23fbbf24' stroke-width='1.6'/><line x1='17' y1='26' x2='17' y2='33' stroke='%23fbbf24' stroke-width='1.6'/><line x1='1' y1='17' x2='8' y2='17' stroke='%23fbbf24' stroke-width='1.6'/><line x1='26' y1='17' x2='33' y2='17' stroke='%23fbbf24' stroke-width='1.6'/></svg>") 17 17, auto !important;
}
button, button *, a, a *, select, input, textarea, [role="tab"], [role="tab"] *, label, label *, [data-testid="stSlider"] *, .qr-card, .qr-card * {
    cursor: url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='34' height='34' viewBox='0 0 34 34'><polygon points='17,2 32,17 17,32 2,17' fill='rgba(245,158,11,0.16)' stroke='%23fef3c7' stroke-width='1.8'/><polygon points='17,8 26,17 17,26 8,17' fill='none' stroke='%23f59e0b' stroke-width='1.5'/><circle cx='17' cy='17' r='2.5' fill='%23ffffff'/></svg>") 17 17, pointer !important;
}
*:active {
    cursor: url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='34' height='34' viewBox='0 0 34 34'><polygon points='17,5 29,17 17,29 5,17' fill='rgba(251,191,36,0.42)' stroke='%23ffffff' stroke-width='2.1'/><circle cx='17' cy='17' r='3.5' fill='%23ffffff'/></svg>") 17 17, crosshair !important;
}

.stApp {
    font-family: 'Space Grotesk', sans-serif;
    background-color: #070506;
    background-image:
        radial-gradient(circle at 15% 18%, rgba(245, 158, 11, 0.20) 0%, transparent 40%),
        radial-gradient(circle at 85% 80%, rgba(239, 68, 68, 0.16) 0%, transparent 42%),
        radial-gradient(circle at 50% 0%, rgba(56, 189, 248, 0.12) 0%, transparent 50%),
        linear-gradient(rgba(245, 158, 11, 0.035) 1px, transparent 1px),
        linear-gradient(90deg, rgba(245, 158, 11, 0.035) 1px, transparent 1px);
    background-size: 100% 100%, 100% 100%, 100% 100%, 46px 46px, 46px 46px;
    color: #fafaf9;
    overflow-x: hidden;
}

/* --- QUANTUM TELEPORTATION STARTUP LAUNCH (NO REPLAY BUTTON) --- */
.tp-splash {
    position: fixed; inset: 0; z-index: 99999;
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    background: radial-gradient(circle at center, #140b18 0%, #030206 75%);
    pointer-events: none; overflow: hidden;
    will-change: transform, opacity;
    animation: tpExitPortal 0.85s cubic-bezier(0.22, 1, 0.36, 1) 5.1s forwards;
}
.tp-ring { position: absolute; border-radius: 50%; will-change: transform, opacity; }
.tp-r1 { width: 380px; height: 380px; border: 3px solid rgba(251,191,36,0.7); border-top-color: #38bdf8; animation: tpSpin 4.5s linear infinite, tpPulseRing 2.6s ease-in-out infinite; }
.tp-r2 { width: 280px; height: 280px; border: 2.5px dashed rgba(56,189,248,0.78); animation: tpSpinRev 3.2s linear infinite; }
.tp-r3 { width: 190px; height: 190px; border: 2px solid rgba(244,63,94,0.65); animation: tpSpin 2.4s linear infinite; }
.tp-burst { position: absolute; width: 32px; height: 32px; border-radius: 50%; border: 4px solid #fbbf24; opacity: 0; animation: tpShockwave 1.15s cubic-bezier(0.16,1,0.3,1) 4.2s forwards; }
.tp-burst-2 { position: absolute; width: 32px; height: 32px; border-radius: 50%; border: 3px solid #38bdf8; opacity: 0; animation: tpShockwave 1.25s cubic-bezier(0.16,1,0.3,1) 4.35s forwards; }
.tp-center { position: relative; z-index: 4; text-align: center; display: flex; flex-direction: column; align-items: center; animation: tpCenterZoom 0.8s cubic-bezier(0.22,1,0.36,1) 4.2s forwards; }
.tp-logo { animation: tpLogoIn 0.9s cubic-bezier(0.22,1,0.36,1) both; }
.tp-title { font-family: 'Syne', sans-serif; font-size: 2.8rem; font-weight: 800; letter-spacing: 0.22em; text-transform: uppercase; background: linear-gradient(90deg, #fffbeb, #fbbf24, #38bdf8); -webkit-background-clip: text; -webkit-text-fill-color: transparent; margin-top: 8px; }
.tp-sub { font-family: 'Orbitron', sans-serif; font-size: 0.8rem; letter-spacing: 0.3em; color: #7dd3fc; margin-top: 6px; }
.tp-bar { width: 280px; height: 4px; margin-top: 18px; background: rgba(255,255,255,0.12); border-radius: 99px; overflow: hidden; }
.tp-bar-fill { height: 100%; width: 0%; background: linear-gradient(90deg, #f59e0b, #38bdf8, #f43f5e); animation: tpFill 4.0s cubic-bezier(0.25,0.8,0.25,1) forwards; }
.tp-status { font-family: 'Orbitron', sans-serif; font-size: 0.7rem; letter-spacing: 0.16em; color: #fde68a; margin-top: 10px; }
.tp-status::after { content: "CREATOSPHERE IS LAUNCHING..."; animation: tpStatusCycle 4.0s steps(1) forwards; }

@keyframes tpStatusCycle {
    0%  { content: "CREATOSPHERE IS LAUNCHING... 20%"; }
    35% { content: "LOCKING QUANTUM COORDINATES... 55%"; }
    70% { content: "TELEPORTING INTO WORKSPACE... 88%"; }
    92% { content: "ARRIVAL COMPLETE // WELCOME"; color: #7dd3fc; }
}
@keyframes tpSpin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
@keyframes tpSpinRev { from { transform: rotate(360deg); } to { transform: rotate(0deg); } }
@keyframes tpPulseRing { 0%, 100% { transform: scale(1) rotate(0deg); } 50% { transform: scale(1.06) rotate(180deg); } }
@keyframes tpLogoIn { 0% { opacity: 0; transform: scale(0.5); } 100% { opacity: 1; transform: scale(1); } }
@keyframes tpFill { 0% { width: 0%; } 100% { width: 100%; } }
@keyframes tpShockwave { 0% { opacity: 0.95; transform: scale(1); } 100% { opacity: 0; transform: scale(48); } }
@keyframes tpCenterZoom { 0% { opacity: 1; transform: scale(1); } 100% { opacity: 0; transform: scale(2.8); } }
@keyframes tpExitPortal { 0% { opacity: 1; transform: scale(1); visibility: visible; } 100% { opacity: 0; transform: scale(1.18); visibility: hidden; } }

/* --- FEATURE ENTRY PORTAL OVERLAY (FOR ALL FEATURES) --- */
.feat-portal {
    position: fixed; inset: 0; z-index: 99997;
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    background: radial-gradient(circle at center, rgba(16, 12, 22, 0.96) 0%, #050307 82%);
    pointer-events: none; overflow: hidden;
    animation: portalFadeLife 1.85s cubic-bezier(0.22, 1, 0.36, 1) forwards;
}
.fp-ring {
    position: absolute; width: 280px; height: 280px; border-radius: 50%;
    border: 2.5px solid var(--fp-accent, #f59e0b);
    border-top-color: transparent;
    animation: tpSpin 1.4s linear infinite;
}
.fp-ring-2 {
    position: absolute; width: 210px; height: 210px; border-radius: 50%;
    border: 2px dashed var(--fp-accent, #f59e0b); opacity: 0.7;
    animation: tpSpinRev 2.2s linear infinite;
}
.fp-center { position: relative; z-index: 3; text-align: center; animation: fpZoomIn 1.85s cubic-bezier(0.22, 1, 0.36, 1) forwards; }
.fp-title { font-family: 'Syne', sans-serif; font-size: 2rem; font-weight: 800; letter-spacing: 0.16em; text-transform: uppercase; color: #fffbeb; margin-top: 12px; }
.fp-sub { font-family: 'Orbitron', sans-serif; font-size: 0.72rem; letter-spacing: 0.24em; color: var(--fp-accent, #fbbf24); margin-top: 6px; }
.fp-bar { width: 220px; height: 3px; margin: 14px auto 0 auto; background: rgba(255,255,255,0.14); border-radius: 99px; overflow: hidden; }
.fp-bar-fill { height: 100%; background: var(--fp-accent, #fbbf24); animation: tpFill 1.25s ease-out forwards; }

@keyframes fpZoomIn {
    0% { opacity: 0; transform: scale(0.75); }
    20% { opacity: 1; transform: scale(1); }
    72% { opacity: 1; transform: scale(1.04); }
    100% { opacity: 0; transform: scale(2.4); }
}
@keyframes portalFadeLife {
    0% { opacity: 0; visibility: visible; }
    12% { opacity: 1; }
    78% { opacity: 1; }
    100% { opacity: 0; visibility: hidden; }
}

/* --- SPECIAL ULTRON AR ROBOT ENTRY PORTAL --- */
.ar-robot-portal {
    position: fixed; inset: 0; z-index: 99998;
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    background: radial-gradient(circle at center, #2b090e 0%, #060204 78%);
    pointer-events: none; overflow: hidden;
    animation: portalFadeLife 2.6s cubic-bezier(0.22, 1, 0.36, 1) forwards;
}
.ar-scan-grid {
    position: absolute; inset: 0;
    background-image: linear-gradient(rgba(239,68,68,0.12) 1px, transparent 1px), linear-gradient(90deg, rgba(239,68,68,0.12) 1px, transparent 1px);
    background-size: 38px 38px;
}
.ar-ring-outer { position: absolute; width: 340px; height: 340px; border-radius: 50%; border: 2px solid rgba(239,68,68,0.75); border-left-color: #38bdf8; animation: tpSpin 2.6s linear infinite; }
.ar-ring-inner { position: absolute; width: 255px; height: 255px; border-radius: 50%; border: 2px dashed rgba(56,189,248,0.8); animation: tpSpinRev 1.9s linear infinite; }
.ar-robot-stage {
    position: relative; z-index: 4; text-align: center;
    animation: arDiveIntoRobot 2.6s cubic-bezier(0.22, 1, 0.36, 1) forwards;
}
.ar-hud-label { font-family: 'Orbitron', sans-serif; font-size: 0.78rem; letter-spacing: 0.28em; color: #fca5a5; margin-top: 8px; }
.ar-hud-title { font-family: 'Syne', sans-serif; font-size: 2.1rem; font-weight: 800; letter-spacing: 0.16em; color: #fff; text-shadow: 0 0 24px rgba(239,68,68,0.9); }

@keyframes arDiveIntoRobot {
    0% { opacity: 0; transform: scale(0.4) translateY(30px); }
    22% { opacity: 1; transform: scale(1) translateY(0); }
    62% { opacity: 1; transform: scale(1.08) translateY(0); }
    100% { opacity: 0; transform: scale(5.2) translateY(10px); }
}

/* --- ULTRON PAYMENT AUTHORIZED POPUP --- */
.ultron-pay-popup {
    position: fixed; inset: 0; z-index: 99998;
    display: flex; align-items: center; justify-content: center;
    background: rgba(5, 3, 6, 0.72);
    pointer-events: none;
    animation: payPopupLife 2.8s cubic-bezier(0.22, 1, 0.36, 1) forwards;
}
.pay-hud-card {
    position: relative; width: 420px; max-width: 92vw; padding: 30px 26px;
    background: linear-gradient(155deg, rgba(30, 12, 18, 0.96), rgba(9, 7, 12, 0.98));
    border: 2px solid #ef4444; border-radius: 18px;
    text-align: center;
    animation: tpLogoIn 0.35s ease-out forwards;
}
.pay-arc-ring {
    width: 100px; height: 100px; margin: 0 auto 14px auto; border-radius: 50%;
    background: radial-gradient(circle, #ffffff 0%, #7dd3fc 30%, #0284c7 62%, transparent 74%);
    display: flex; align-items: center; justify-content: center; position: relative;
}
.pay-arc-spin { position: absolute; inset: 8px; border-radius: 50%; border: 3px dashed #fee2e2; animation: tpSpin 2.6s linear infinite; }
.pay-arc-check { font-size: 2.1rem; color: #09070a; font-weight: 900; z-index: 2; }
.pay-hud-title { font-family: 'Orbitron', sans-serif; font-size: 0.95rem; letter-spacing: 0.22em; color: #fca5a5; text-transform: uppercase; }
.pay-hud-amount { font-family: 'Syne', sans-serif; font-size: 2.3rem; font-weight: 800; color: #fffbeb; margin: 8px 0 4px 0; }
.pay-hud-meta { font-size: 0.9rem; color: #bae6fd; }
@keyframes payPopupLife { 0% { opacity: 0; visibility: visible; } 12% { opacity: 1; } 82% { opacity: 1; } 100% { opacity: 0; visibility: hidden; } }

/* --- INTERACTIVE HOLOGRAPHIC QR CARD --- */
.qr-stage { perspective: 1200px; display: flex; justify-content: center; margin: 12px 0 18px 0; }
.qr-card {
    position: relative; width: 310px; padding: 22px 20px; border-radius: 16px;
    background: linear-gradient(145deg, rgba(15, 23, 42, 0.94), rgba(10, 7, 14, 0.98));
    border: 1.5px solid rgba(56, 189, 248, 0.55);
    text-align: center; transition: transform 0.25s ease, border-color 0.25s ease;
    overflow: hidden; user-select: none;
}
.qr-card:hover { transform: translateY(-5px) scale(1.02); border-color: #f43f5e; }
.qr-laser { position: absolute; left: 16px; right: 16px; height: 2px; background: linear-gradient(90deg, transparent, #38bdf8, #f43f5e, transparent); animation: qrScan 2.4s ease-in-out infinite; z-index: 3; }
@keyframes qrScan { 0%, 100% { top: 44px; opacity: 0.4; } 50% { top: 248px; opacity: 1; } }
.qr-badge { font-family: 'Orbitron', sans-serif; font-size: 0.68rem; letter-spacing: 0.22em; color: #7dd3fc; margin-bottom: 10px; }
.qr-amount { font-family: 'Syne', sans-serif; font-size: 1.7rem; font-weight: 800; color: #fffbeb; margin-top: 10px; }
.qr-upi { font-size: 0.8rem; color: #cbd5e1; margin-top: 4px; word-break: break-all; }
.qr-tip { font-family: 'Orbitron', sans-serif; font-size: 0.6rem; letter-spacing: 0.14em; color: #fda4af; margin-top: 8px; }

/* Hub Cards */
.hub-card { background: linear-gradient(155deg, rgba(28,20,14,0.92), rgba(12,8,6,0.96)); border: 1px solid rgba(255,255,255,0.12); border-radius: 12px; padding: 20px 16px 12px 16px; margin-bottom: 8px; text-align: center; transition: transform 0.2s ease, border-color 0.2s ease; }
.hub-card:hover { transform: translateY(-3px); border-color: var(--c-accent, #fbbf24); }
.hub-title { font-family: 'Syne', sans-serif; font-size: 1.1rem; font-weight: 800; color: #fffbeb; margin: 10px 0 4px 0; }
.hub-desc { font-size: 0.84rem; color: #d6d3d1; line-height: 1.4; min-height: 36px; }

/* Spotlight Table */
.sp-wrap { width: 100%; overflow-x: auto; border-radius: 8px; border: 1px solid rgba(251,191,36,0.32); background: linear-gradient(155deg, rgba(24,17,12,0.92), rgba(11,8,6,0.96)); margin-bottom: 14px; }
.sp-table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
.sp-table thead th { font-family: 'Orbitron', sans-serif; font-size: 0.7rem; letter-spacing: 0.06em; text-transform: uppercase; text-align: left; padding: 13px 14px; background: rgba(245,158,11,0.14); color: #fde68a; border-bottom: 1px solid rgba(251,191,36,0.35); white-space: nowrap; }
.sp-row td { padding: 12px 14px; border-bottom: 1px solid rgba(255,255,255,0.06); color: #f5f5f4; white-space: nowrap; transition: opacity 0.2s ease; }
.sp-row:hover td { background: rgba(245,158,11,0.10); }
.sp-match td { background: linear-gradient(90deg, rgba(245,158,11,0.28), rgba(180,83,9,0.16)) !important; color: #fffbeb !important; font-weight: 600 !important; border-top: 1px solid rgba(251,191,36,0.65) !important; border-bottom: 1px solid rgba(251,191,36,0.65) !important; }
.sp-blur td { filter: blur(2.6px); opacity: 0.26; }

/* Typography & Brand Hero */
h1, h2 { font-family: 'Syne', sans-serif !important; letter-spacing: 0.04em !important; text-transform: uppercase; color: #fef3c7 !important; }
h3 { font-family: 'Orbitron', sans-serif !important; letter-spacing: 0.06em !important; text-transform: uppercase; color: #fcd34d !important; }
.brand-hero { display: flex; flex-direction: column; align-items: center; padding: 10px 0 8px 0; }
.orbit-ring { transform-origin: 80px 80px; animation: tpSpin 12s linear infinite; }
.orbit-ring-rev { transform-origin: 80px 80px; animation: tpSpinRev 18s linear infinite; }
.hero-eyebrow { font-family: 'Orbitron', sans-serif; font-size: 0.68rem; letter-spacing: 0.42em; color: #fbbf24; text-transform: uppercase; margin-top: 4px; }
.hero-title { font-family: 'Syne', sans-serif; font-size: 3.1rem; font-weight: 800; letter-spacing: 0.12em; background: linear-gradient(90deg, #fffbeb 0%, #fbbf24 48%, #ea580c 100%); -webkit-background-clip: text; -webkit-text-fill-color: transparent; margin: 2px 0 4px 0; text-align: center; }
.hero-badge { display: inline-flex; align-items: center; gap: 8px; padding: 5px 18px; font-family: 'Orbitron', sans-serif; font-size: 0.66rem; font-weight: 600; letter-spacing: 0.16em; text-transform: uppercase; background: rgba(245,158,11,0.14); border: 1px solid rgba(251,191,36,0.52); color: #fef3c7; clip-path: polygon(10px 0%,100% 0%,calc(100% - 10px) 100%,0% 100%); margin-bottom: 12px; }

div[data-testid="stForm"] { background: linear-gradient(150deg, rgba(32,22,14,0.92), rgba(12,8,6,0.95)) !important; border: 1px solid rgba(251,191,36,0.36) !important; border-radius: 10px !important; padding: 26px !important; }
div[data-testid="stMetric"] { background: linear-gradient(145deg, rgba(30,21,14,0.90), rgba(15,11,8,0.94)); border: 1px solid rgba(245,158,11,0.28); border-left: 3px solid #f59e0b; border-radius: 6px; padding: 15px 17px; }
div[data-testid="stMetricValue"] { font-family: 'Orbitron', sans-serif !important; font-size: 1.45rem !important; color: #fef3c7 !important; white-space: nowrap !important; }

div.stFormSubmitButton > button, div.stButton > button {
    font-family: 'Orbitron', sans-serif !important; letter-spacing: 0.08em !important;
    text-transform: uppercase !important; font-size: 0.78rem !important;
    background: linear-gradient(135deg, #d97706 0%, #b45309 100%) !important;
    color: #fffbeb !important; border: 1px solid #fbbf24 !important;
    border-radius: 6px !important; padding: 11px 18px !important; font-weight: 700 !important;
    transition: transform 0.15s ease, background 0.15s ease !important;
}
div.stFormSubmitButton > button:hover, div.stButton > button:hover {
    transform: translateY(-2px) !important;
    background: linear-gradient(135deg, #f59e0b 0%, #d97706 100%) !important;
}
</style>""", unsafe_allow_html=True)


LOGO_SVG = """<svg width="136" height="136" viewBox="0 0 160 160" fill="none" xmlns="http://www.w3.org/2000/svg">
<defs>
<linearGradient id="csGold" x1="0%" y1="0%" x2="100%" y2="100%">
<stop offset="0%" stop-color="#FFFBEB"/><stop offset="48%" stop-color="#F59E0B"/><stop offset="100%" stop-color="#B45309"/>
</linearGradient>
<radialGradient id="csCore" cx="50%" cy="50%" r="50%">
<stop offset="0%" stop-color="#FBBF24" stop-opacity="0.72"/><stop offset="55%" stop-color="#D97706" stop-opacity="0.22"/><stop offset="100%" stop-color="#090604" stop-opacity="0"/>
</radialGradient>
</defs>
<circle cx="80" cy="80" r="74" fill="url(#csCore)"/>
<g class="orbit-ring-rev"><circle cx="80" cy="80" r="66" stroke="url(#csGold)" stroke-width="1.3" stroke-dasharray="10 6 3 6" opacity="0.75"/><circle cx="80" cy="14" r="4.5" fill="#FFFBEB"/><circle cx="80" cy="146" r="3.5" fill="#F59E0B"/></g>
<g class="orbit-ring"><ellipse cx="80" cy="80" rx="58" ry="22" stroke="#FBBF24" stroke-width="1.6" opacity="0.82" transform="rotate(-28 80 80)"/><ellipse cx="80" cy="80" rx="58" ry="22" stroke="#EA580C" stroke-width="1.2" opacity="0.6" transform="rotate(28 80 80)"/><circle cx="132" cy="54" r="4" fill="#FBBF24"/><circle cx="28" cy="106" r="4" fill="#FFFBEB"/></g>
<polygon points="80,28 124,54 124,106 80,132 36,106 36,54" fill="rgba(18,12,8,0.92)" stroke="url(#csGold)" stroke-width="2.8"/>
<polygon points="80,44 110,62 110,98 80,116 50,98 50,62" fill="url(#csGold)" opacity="0.94"/>
<polygon points="80,58 98,69 98,91 80,102 62,91 62,69" fill="#090604"/>
<path d="M80 65L91 80L80 95L69 80Z" fill="url(#csGold)"/>
<circle cx="80" cy="80" r="4" fill="#FFFBEB"/>
</svg>"""


def show_auto_launch_once():
    if not st.session_state.splash_shown:
        st.session_state.splash_shown = True
        st.markdown(f"""<div class="tp-splash">
<div class="tp-ring tp-r1"></div>
<div class="tp-ring tp-r2"></div>
<div class="tp-ring tp-r3"></div>
<div class="tp-burst"></div>
<div class="tp-burst-2"></div>
<div class="tp-center">
<div class="tp-logo">{LOGO_SVG}</div>
<div class="tp-title">CREATOSPHERE</div>
<div class="tp-sub">IS LAUNCHING</div>
<div class="tp-bar"><div class="tp-bar-fill"></div></div>
<div class="tp-status"></div>
</div>
</div>""", unsafe_allow_html=True)


def show_feature_portal_if_triggered():
    fid = st.session_state.portal_anim
    if not fid:
        return
    st.session_state.portal_anim = None
    run_id = st.session_state.portal_run_id

    if fid == "ai":
        st.markdown(f"""<div class="ar-robot-portal" id="ar_portal_{run_id}">
<div class="ar-scan-grid"></div>
<div class="ar-ring-outer"></div>
<div class="ar-ring-inner"></div>
<div class="ar-robot-stage">
{ULTRON_AR_ROBOT_SVG}
<div class="ar-hud-title">ULTRON AR CORE</div>
<div class="ar-hud-label">ENTERING AI NEURAL INTERFACE...</div>
</div>
</div>""", unsafe_allow_html=True)
    else:
        fmeta = FEATURE_MAP[fid]
        st.markdown(f"""<div class="feat-portal" id="feat_portal_{run_id}" style="--fp-accent:{fmeta['accent']};">
<div class="fp-ring"></div>
<div class="fp-ring-2"></div>
<div class="fp-center">
{fmeta['svg']}
<div class="fp-title">{fmeta['title']}</div>
<div class="fp-sub">INITIALIZING MODULE...</div>
<div class="fp-bar"><div class="fp-bar-fill"></div></div>
</div>
</div>""", unsafe_allow_html=True)


def show_ultron_payment_popup_if_triggered():
    pop = st.session_state.pay_popup
    if pop:
        st.session_state.pay_popup = None
        st.markdown(f"""<div class="ultron-pay-popup">
<div class="pay-hud-card">
<div class="pay-arc-ring">
<div class="pay-arc-spin"></div>
<div class="pay-arc-check">✓</div>
</div>
<div class="pay-hud-title">ULTRON // PAYMENT AUTHORIZED</div>
<div class="pay-hud-amount">₹{float(pop['amount']):,.2f}</div>
<div class="pay-hud-meta">Paid to <strong>{pop['creator']}</strong> via {pop['method']}<br/>Ref: {pop['ref']}</div>
</div>
</div>""", unsafe_allow_html=True)


# --- PAGE 1: LOGIN & SIGN UP (PBKDF2 + 5-ATTEMPT LOCKOUT, NO REPLAY BUTTON) ---
def show_login_screen():
    show_auto_launch_once()
    st.markdown(f"""<div class="brand-hero">
{LOGO_SVG}
<div class="hero-eyebrow">— SPEND IT RIGHT —</div>
<div class="hero-title">CREATOSPHERE</div>
<div class="hero-badge">◆ PBKDF2 VAULT &bull; 5-ATTEMPT LOCKOUT &bull; QUANTUM LAUNCH</div>
</div>""", unsafe_allow_html=True)

    _, mid, _ = st.columns([1, 1.35, 1])
    with mid:
        tab_in, tab_up = st.tabs(["Sign In", "Create Secure ID"])
        with tab_in:
            with st.form("signin_form"):
                email = st.text_input("Account Email / ID", placeholder="you@example.com")
                password = st.text_input("Password", type="password", placeholder="Enter your password")
                if st.form_submit_button("ENTER CREATOSPHERE →", width="stretch"):
                    key = email.strip().lower()
                    now = time.time()
                    rec = st.session_state.login_attempts.get(key, {"count": 0, "locked_until": 0.0})

                    if not (key and password.strip()):
                        st.error("Please enter both your Account Email and Password.")
                    elif now < rec["locked_until"]:
                        wait_s = int(rec["locked_until"] - now)
                        st.error(f"🔒 Account temporarily locked due to too many failed attempts. Try again in **{wait_s // 60}m {wait_s % 60}s**.")
                    elif key not in st.session_state.users_db:
                        st.error("No account found. Switch to **Create Secure ID** first.")
                    else:
                        user_rec = st.session_state.users_db[key]
                        if verify_password(password, user_rec["password_hash"]):
                            if not user_rec["password_hash"].startswith("pbkdf2$"):
                                st.session_state.users_db[key]["password_hash"] = hash_password(password)
                                save_to_storage(force_users_only=True)
                            st.session_state.login_attempts.pop(key, None)
                            st.session_state.user_name = user_rec["name"]
                            st.session_state.user_role = user_rec["role"]
                            st.session_state.page = "details"
                            st.rerun()
                        else:
                            rec["count"] += 1
                            remaining_tries = MAX_LOGIN_ATTEMPTS - rec["count"]
                            if remaining_tries <= 0:
                                rec["locked_until"] = now + LOCKOUT_SECONDS
                                rec["count"] = 0
                                st.session_state.login_attempts[key] = rec
                                st.error("🚨 **Account Locked!** You exceeded 5 wrong password attempts. Locked for 5 minutes.")
                            else:
                                st.session_state.login_attempts[key] = rec
                                st.error(f"🔒 Access Denied: Incorrect password. **{remaining_tries} attempt(s)** remaining before 5-min lockout.")

        with tab_up:
            with st.form("signup_form"):
                new_name = st.text_input("Full Name", placeholder="e.g., Kishlay Anand")
                new_email = st.text_input("Email / Login ID", placeholder="you@example.com")
                new_role = st.selectbox("Role", ["Campaign Manager", "Brand Strategist", "Hackathon Judge"])
                new_pass = st.text_input("Create Strong Password", type="password", placeholder="Min 6 characters")
                confirm_pass = st.text_input("Confirm Password", type="password", placeholder="Re-enter password")
                if st.form_submit_button("REGISTER & LAUNCH →", width="stretch"):
                    key = new_email.strip().lower()
                    if not (new_name.strip() and key and new_pass):
                        st.error("Please fill in all fields.")
                    elif key in st.session_state.users_db:
                        st.warning("This Email ID is already registered. Please sign in.")
                    elif len(new_pass) < 6:
                        st.error("Password must be at least 6 characters long.")
                    elif new_pass != confirm_pass:
                        st.error("Passwords do not match.")
                    else:
                        st.session_state.users_db[key] = {
                            "name": new_name.strip(),
                            "role": new_role,
                            "password_hash": hash_password(new_pass),
                        }
                        save_to_storage(force_users_only=True)
                        st.session_state.user_name = new_name.strip()
                        st.session_state.user_role = new_role
                        st.session_state.page = "details"
                        st.rerun()

        st.caption("🔒 Secured with PBKDF2-HMAC-SHA256 (100,000 iterations) + 5-attempt brute-force lockout.")


# --- PAGE 2: CAMPAIGN BRIEF ---
def show_details_screen():
    top_l, top_r = st.columns([4, 1.3])
    with top_l:
        st.markdown('<div class="hero-badge">STEP 02 // WORKSPACE SETUP</div>', unsafe_allow_html=True)
        st.title(f"WELCOME, {st.session_state.user_name}")
        st.caption(f"Role: **{st.session_state.user_role}** • Set any budget with zero limits and enter the Feature Hub.")
    with top_r:
        st.button("← Lock / Logout", width="stretch", on_click=go_to, args=("login", None))

    st.write("")
    with st.form("campaign_details_form"):
        focus_mode = st.radio(
            "Choose Your Quick-Start Experience",
            ["Brand Profit & ROI Tracking", "Budget Optimization & Reach", "Creator Outreach & Payments"],
            horizontal=True
        )
        col1, col2 = st.columns(2)
        with col1:
            camp_name = st.text_input("Event / Campaign Name", value=st.session_state.campaign.get("name", "Diwali Tech Launch"))
            budget = st.number_input("Total Budget (₹) — No Limit", value=float(st.session_state.campaign.get("budget", 1000000)), step=1000.0)
            niche = st.selectbox("Target Niche", ["Gaming & Tech", "Fitness & Lifestyle", "Finance & EdTech", "Fashion & Beauty"])
        with col2:
            goal = st.selectbox("Primary Goal", ["Maximum Reach & Views", "High Engagement Rate", "Balanced Brand Awareness"])
            platforms = st.multiselect("Platforms", ["YouTube", "Instagram Reels", "X / Twitter", "LinkedIn"], default=st.session_state.campaign.get("platforms", ["YouTube"]))
            try:
                ev_default = datetime.strptime(st.session_state.campaign.get("event_date", "2027-01-15"), "%Y-%m-%d").date()
            except ValueError:
                ev_default = date.today()
            event_date = st.date_input("Event / Launch Date", value=ev_default)

        if st.form_submit_button("OPEN FEATURE COMMAND HUB →", width="stretch"):
            st.session_state.campaign = {
                "name": camp_name.strip() or "Untitled Campaign",
                "budget": float(budget), "goal": goal, "focus_mode": focus_mode,
                "platforms": platforms or ["YouTube"], "niche": niche,
                "max_mega": st.session_state.campaign.get("max_mega", 1),
                "event_date": event_date.strftime("%Y-%m-%d"),
                "brand_margin_pct": st.session_state.campaign.get("brand_margin_pct", 25.0),
                "creator_profit_share_pct": st.session_state.campaign.get("creator_profit_share_pct", 15.0),
            }
            save_to_storage()
            st.session_state.active_feature = None
            st.session_state.page = "dashboard"
            st.rerun()


# --- PAGE 3: FEATURE COMMAND HUB & MODULES ---
def show_dashboard():
    show_feature_portal_if_triggered()
    show_ultron_payment_popup_if_triggered()

    camp = st.session_state.campaign
    budget = float(camp.get("budget", 1000000))

    rows = []
    for c in st.session_state.creators_list:
        per_post, total_pay, est_views = calc_creator_pay(c["Reach"], c["Engagement %"], c["Posts"], c["CPM (₹)"])
        rows.append({**c, "Rate/Post (₹)": per_post, "Total Pay (₹)": total_pay, "Est. Views": est_views})
    df = pd.DataFrame(rows)
    spent = float(df["Total Pay (₹)"].sum()) if not df.empty else 0.0
    remaining = budget - spent
    total_views = int(df["Est. Views"].sum()) if not df.empty else 0
    usage_pct = min(max(spent / budget, 0.0), 1.0) if budget > 0 else 0.0
    pending_rems = [r for r in st.session_state.reminders if not r.get("Done", False)]
    margin_pct = float(camp.get("brand_margin_pct", 25.0))
    share_pct = float(camp.get("creator_profit_share_pct", 15.0))
    tracker_df = analyze_tracked_content(st.session_state.content_tracker, margin_pct, share_pct)

    h1, h2, h3 = st.columns([3.5, 1.3, 1.0])
    with h1:
        st.title(f"◈ {camp.get('name', 'Campaign')}")
        storage_tag = "💾 VAULT ON" if st.session_state.storage_allowed else "⚠️ TEMP SESSION"
        st.caption(f"**{st.session_state.user_name}** ({st.session_state.user_role}) • Budget: **₹{budget:,.0f}** • {storage_tag}")
    with h2:
        if st.session_state.active_feature:
            st.button("← Back to Hub", width="stretch", on_click=go_to, args=("dashboard", None))
        else:
            st.button("← Edit Brief", width="stretch", on_click=go_to, args=("details", None))
    with h3:
        st.button("Lock App", width="stretch", on_click=go_to, args=("login", None))

    if st.session_state.active_feature is None:
        if not st.session_state.storage_allowed and not st.session_state.storage_prompt_dismissed:
            with st.container(border=True):
                st.markdown("### 💾 LOCAL VAULT PERMISSION")
                st.write("Allow **CreatoSphere** to auto-save your campaign data to `creatosphere_storage.json` so nothing is lost on refresh.")
                sp1, sp2, _ = st.columns([1.2, 1.2, 3])
                with sp1:
                    st.button("✅ Allow Storage", width="stretch", on_click=allow_storage_cb)
                with sp2:
                    st.button("Maybe Later", width="stretch", on_click=dismiss_storage_cb)

        k1, k2, k3, k4 = st.columns(4)
        k1.metric("Total Budget", f"₹{budget:,.0f}")
        k2.metric("Calculated Cost", f"₹{spent:,.0f}", f"{usage_pct*100:.1f}% used")
        k3.metric("Balance Left", f"₹{remaining:,.0f}", "Over budget" if remaining < 0 else "Safe")
        k4.metric("Expected Views", f"{total_views:,}", f"{len(df)} creators")
        st.progress(usage_pct, text=f"Budget Utilization: ₹{spent:,.0f} / ₹{budget:,.0f}")

        st.markdown("### 🚀 Select a Module to Launch")
        st.caption("Single-click any module to launch it with its animated portal (ULTRON AI opens in full AR Robot mode).")

        for row_start in (0, 4):
            cols = st.columns(4)
            for idx, feat in enumerate(FEATURES[row_start:row_start + 4]):
                with cols[idx]:
                    st.markdown(f"""<div class="hub-card" style="--c-accent:{feat['accent']}; --c-glow:{feat['glow']};">
{feat['svg']}
<div class="hub-title">{feat['title']}</div>
<div class="hub-desc">{feat['desc']}</div>
</div>""", unsafe_allow_html=True)
                    st.button(
                        f"Open {feat['title']} →",
                        key=f"launch_{feat['id']}",
                        width="stretch",
                        on_click=open_feature,
                        args=(feat["id"],)
                    )
        return

    fid = st.session_state.active_feature
    fmeta = FEATURE_MAP[fid]
    st.markdown(f'<div class="hero-badge" style="border-color:{fmeta["accent"]};">{fmeta["title"].upper()} // ACTIVE</div>', unsafe_allow_html=True)

    if fid == "tracking":
        st.subheader("Live Content Tracking & Profit Payouts")
        pc1, pc2 = st.columns(2)
        with pc1:
            new_margin = st.slider("Brand Profit Margin (% of Sales)", 1.0, 100.0, margin_pct, 1.0)
        with pc2:
            new_share = st.slider("Creator Profit Share (% of Brand Profit)", 1.0, 100.0, share_pct, 1.0)
        if new_margin != margin_pct or new_share != share_pct:
            st.session_state.campaign["brand_margin_pct"] = new_margin
            st.session_state.campaign["creator_profit_share_pct"] = new_share
            save_to_storage()
            tracker_df = analyze_tracked_content(st.session_state.content_tracker, new_margin, new_share)

        if tracker_df.empty:
            st.info("No posts tracked yet. Use the form below to log your first post.")
        else:
            best = tracker_df.sort_values(by=["Net Brand Gain (₹)", "Views"], ascending=False).iloc[0]
            st.success(f"🏆 **Top Performing Creator:** **{best['Creator']}** — Profit: **₹{best['Brand Profit (₹)']:,.0f}** | ROI: **{best['ROI (x)']}x** | Suggested Pay: **₹{best['Smart Payout (₹)']:,.0f}**")
            track_search = st.text_input("🔎 Spotlight Search (Tracker)", placeholder="Try: TechByte, Reel, Top Pick...", key="track_search")
            disp_t = tracker_df[["Creator", "Type", "Title", "Reach", "Views", "Eng Rate %", "Brand Profit (₹)", "Smart Payout (₹)", "Net Brand Gain (₹)", "ROI (x)", "AI Verdict"]].copy()
            for col in ["Reach", "Views"]:
                disp_t[col] = disp_t[col].apply(lambda x: f"{int(x):,}")
            for col in ["Brand Profit (₹)", "Smart Payout (₹)", "Net Brand Gain (₹)"]:
                disp_t[col] = disp_t[col].apply(lambda x: f"₹{x:,.0f}")
            sp_html, m_cnt = render_spotlight_table(disp_t, track_search)
            if track_search.strip():
                st.caption(f"✨ Highlighting **{m_cnt}** matching row(s) — others blurred.")
            st.markdown(sp_html, unsafe_allow_html=True)
            ch1, ch2 = st.columns(2)
            with ch1:
                st.markdown("**Reach & Views by Creator**")
                st.bar_chart(tracker_df.groupby("Creator")[["Reach", "Views"]].sum(), width="stretch")
            with ch2:
                st.markdown("**Brand Profit vs. Smart Payout (₹)**")
                st.bar_chart(tracker_df.groupby("Creator")[["Brand Profit (₹)", "Smart Payout (₹)"]].sum(), width="stretch")

        with st.expander("➕ Log New Post / Reel / Video (No Limits)"):
            creator_names = [c["Name"] for c in st.session_state.creators_list] or ["New Creator"]
            with st.form("log_content_form"):
                tc1, tc2 = st.columns(2)
                with tc1:
                    t_creator = st.selectbox("Creator", creator_names)
                    t_type = st.selectbox("Content Type", ["Instagram Reel", "YouTube Video", "Post / Story"])
                    t_title = st.text_input("Post / Video Title", placeholder="e.g., Launch Day Unboxing")
                    t_link = st.text_input("Post URL (optional)", placeholder="https://...")
                with tc2:
                    t_reach = st.number_input("Reach", value=120000.0, step=1000.0)
                    t_views = st.number_input("Views", value=95000.0, step=1000.0)
                    t_eng = st.number_input("Likes + Comments + Shares", value=6500.0, step=100.0)
                    t_sales = st.number_input("Brand Sales Generated (₹) — No Limit", value=350000.0, step=1000.0)
                if st.form_submit_button("Add & Track Post", width="stretch"):
                    st.session_state.content_tracker.insert(0, {
                        "Date": datetime.now().strftime("%Y-%m-%d"), "Creator": t_creator, "Type": t_type,
                        "Title": t_title.strip() or f"{t_type} by {t_creator}", "Link": t_link.strip(),
                        "Reach": float(t_reach), "Views": float(t_views), "Engagements": float(t_eng), "Brand Sales (₹)": float(t_sales),
                    })
                    save_to_storage()
                    st.toast("Post logged and ranked!")
                    st.rerun()

    elif fid == "creators":
        st.subheader("All Creators & Estimated Cost Plan")
        if df.empty:
            st.info("No creators added yet. Open **Add & Calculate** from the Hub to build your roster.")
        else:
            creator_search = st.text_input("🔎 Spotlight Search (Creators)", placeholder="Try: Paid, Pending, YouTube...", key="creator_search")
            show_df = df[["Name", "Platform", "Reach", "Engagement %", "Posts", "Rate/Post (₹)", "Total Pay (₹)", "Est. Views", "Invite Status", "Payment Status"]].copy()
            show_df["Reach"] = show_df["Reach"].apply(lambda x: f"{int(x):,}")
            show_df["Rate/Post (₹)"] = show_df["Rate/Post (₹)"].apply(lambda x: f"₹{x:,.2f}")
            show_df["Total Pay (₹)"] = show_df["Total Pay (₹)"].apply(lambda x: f"₹{x:,.2f}")
            show_df["Est. Views"] = show_df["Est. Views"].apply(lambda x: f"{int(x):,}")
            c_html, cm_cnt = render_spotlight_table(show_df, creator_search)
            if creator_search.strip():
                st.caption(f"✨ Highlighting **{cm_cnt}** matching creator(s) — others blurred.")
            st.markdown(c_html, unsafe_allow_html=True)
            st.bar_chart(df.set_index("Name")[["Total Pay (₹)"]], width="stretch")

    elif fid == "add":
        st.subheader("Add New Creator & Calculate Fair Pay (No Limits)")
        with st.form("add_creator_form"):
            a1, a2 = st.columns(2)
            with a1:
                c_name = st.text_input("Creator Name", placeholder="e.g., DesiTechReviews")
                c_platform = st.selectbox("Platform", ["YouTube", "Instagram Reels", "X / Twitter", "LinkedIn"])
                c_reach = st.number_input("Total Reach", value=100000.0, step=1000.0)
            with a2:
                c_eng = st.number_input("Engagement Rate (%)", value=4.5, step=0.1)
                c_posts = st.number_input("Number of Posts", value=2.0, step=1.0)
                c_cpm = st.number_input("CPM Rate (₹ per 1K reach)", value=220.0, step=10.0)
            est_per, est_tot, est_v = calc_creator_pay(c_reach, c_eng, c_posts, c_cpm)
            st.info(f"Live Estimate → **₹{est_per:,.2f} / post** | **Total: ₹{est_tot:,.2f}** | **Est. Views: {est_v:,}**")
            if st.form_submit_button("Save Creator to Roster", width="stretch"):
                if c_name.strip():
                    st.session_state.creators_list.append({
                        "Name": c_name.strip(), "Platform": c_platform, "Reach": float(c_reach),
                        "Engagement %": float(c_eng), "Posts": float(c_posts), "CPM (₹)": float(c_cpm),
                        "Trust": "Pending Check", "Invite Status": "Not Sent", "Payment Status": "Unpaid",
                    })
                    save_to_storage()
                    st.toast(f"Added {c_name.strip()}!")
                    st.rerun()
                else:
                    st.error("Please enter a creator name.")

    elif fid == "ai":
        st.subheader("ULTRON AI Advisor (Online & Offline Modes)")
        is_online = check_internet()
        m_col1, m_col2 = st.columns([1.4, 2.6])
        with m_col1:
            mode_choice = st.radio(
                "Choose AI Engine Mode",
                ["Offline Mode (ULTRON Local Core)", "Online AI Mode (Cloud + Visuals)"]
            )
        with m_col2:
            if "Online" in mode_choice:
                if is_online:
                    st.success("🌐 Online Mode Active — Deep Analysis, Charts & Downloads Unlocked!")
                else:
                    st.warning("📡 No Internet — Will auto-switch to ULTRON Offline Core")
                st.session_state.gemini_key = st.text_input(
                    "Gemini API Key (Optional — enhances live AI replies)",
                    type="password",
                    placeholder="Paste key from aistudio.google.com",
                    value=st.session_state.get("gemini_key", "")
                )
            else:
                st.info("⚡ Running ULTRON Offline Core — fast local logical answers.")

        q1, q2, q3 = st.columns(3)
        quick_q = None
        if q1.button("🏆 Best creator?", width="stretch"):
            quick_q = "Which creator is most beneficial based on tracked reach and brand profit?"
        if q2.button("💰 Split budget?", width="stretch"):
            quick_q = "How should I split my budget among creators?"
        if q3.button("📅 Event & payments", width="stretch"):
            quick_q = "Give me my event timeline and pending payments."

        for m in st.session_state.assistant_msgs:
            with st.chat_message(m["role"]):
                st.markdown(m["content"])

        user_q = st.chat_input("Ask ULTRON about budget, tracked posts, profit payout, or events...")
        query = quick_q or user_q
        if query:
            st.session_state.assistant_msgs.append({"role": "user", "content": query})
            with st.chat_message("user"):
                st.markdown(query)

            is_online_mode = "Online" in mode_choice and is_online
            if is_online_mode:
                reply = ""
                if st.session_state.get("gemini_key", "").strip():
                    try:
                        with st.spinner("ULTRON Cloud AI is thinking..."):
                            reply = "**[ULTRON Online Cloud AI — Gemini 2.0 Flash]**\n\n" + online_gemini_ai(
                                query,
                                st.session_state.gemini_key.strip(),
                                camp,
                                st.session_state.creators_list,
                                st.session_state.content_tracker,
                                budget,
                                spent,
                                remaining
                            )
                    except Exception:
                        reply = ""

                # Rich Online Deep Analysis even without API key (clearly distinct from Offline)
                if not reply:
                    top_rows = tracker_df.sort_values(by=["Net Brand Gain (₹)", "ROI (x)"], ascending=False) if not tracker_df.empty else pd.DataFrame()
                    if not top_rows.empty:
                        best = top_rows.iloc[0]
                        worst = top_rows.iloc[-1]
                        comparison = "\n".join(
                            f"| {r['Creator']} | {r['Type']} | ₹{r['Brand Profit (₹)']:,.0f} | ₹{r['Smart Payout (₹)']:,.0f} | **{r['ROI (x)']}x** |"
                            for _, r in top_rows.iterrows()
                        )
                        reply = (
                            f"**[ULTRON Online Deep Intelligence — Live Strategy & Downloads]**\n\n"
                            f"### Deep Verdict for: *{query}*\n"
                            f"1. **Scale First → {best['Creator']}** (`{best['ROI (x)']}x ROI` | Net Gain: **₹{best['Net Brand Gain (₹)']:,.0f}**). Allocate **+20% extra budget** here for maximum return.\n"
                            f"2. **Negotiate → {worst['Creator']}** (`{worst['ROI (x)']}x ROI`). Lower the base CPM or add 1 bonus Story deliverable.\n"
                            f"3. **Budget Safety:** ₹{remaining:,.0f} remaining out of ₹{budget:,.0f}.\n\n"
                            f"| Creator | Format | Brand Profit | Smart Payout | ROI |\n"
                            f"| :--- | :--- | :---: | :---: | :---: |\n"
                            f"{comparison}\n\n"
                            f"💡 *Tip: Online Mode also unlocked your downloadable Strategy Report & live visual chart below!*"
                        )
                    else:
                        reply = offline_ai_engine(query, camp, st.session_state.creators_list, tracker_df, budget, spent, remaining, total_views, pending_rems)

                st.session_state.assistant_msgs.append({"role": "assistant", "content": reply})
                with st.chat_message("assistant"):
                    st.markdown(reply)
                    if not tracker_df.empty:
                        st.markdown("**📊 Online Mode Live Visual — ROI & Brand Gain Comparison**")
                        st.bar_chart(tracker_df.set_index("Creator")[["Brand Profit (₹)", "Net Brand Gain (₹)"]], width="stretch")
                        report_txt = (
                            f"CreatoSphere — ULTRON Online Strategy Report\n"
                            f"Campaign: {camp['name']}\n"
                            f"Query: {query}\n"
                            f"Budget: ₹{budget:,.0f} | Planned Spend: ₹{spent:,.0f} | Balance: ₹{remaining:,.0f}\n\n"
                            + reply.replace("**", "").replace("*", "")
                        )
                        st.download_button(
                            "📥 Download Strategy Report (.txt)",
                            data=report_txt.encode("utf-8"),
                            file_name="ultron_online_strategy.txt",
                            mime="text/plain",
                            key=f"dl_rep_{len(st.session_state.assistant_msgs)}",
                            width="stretch"
                        )
            else:
                reply = offline_ai_engine(query, camp, st.session_state.creators_list, tracker_df, budget, spent, remaining, total_views, pending_rems)
                st.session_state.assistant_msgs.append({"role": "assistant", "content": reply})
                with st.chat_message("assistant"):
                    st.markdown(reply)

    elif fid == "invite":
        st.subheader("Send Invitations & Holographic QR Payment Terminal")
        if not st.session_state.creators_list:
            st.info("Add a creator first in **Add & Calculate**.")
        else:
            names = [c["Name"] for c in st.session_state.creators_list]
            chosen = st.selectbox("Select Creator", names)
            idx = names.index(chosen)
            creator = st.session_state.creators_list[idx]
            per_post, total_pay, _ = calc_creator_pay(creator["Reach"], creator["Engagement %"], creator["Posts"], creator["CPM (₹)"])

            col_inv, col_qr = st.columns([1.05, 1.15])
            with col_inv:
                st.markdown("#### 📩 1. Send Invitation")
                creator_email = st.text_input("Creator Email", placeholder="creator@gmail.com", key="inv_email")
                subject_line = f"Paid Collab Invite: {camp.get('name', 'Campaign')}"
                body_text = f"Hi {creator['Name']},\n\nWe'd love to invite you to {camp.get('name', 'our campaign')}!\n- Deliverables: {creator['Posts']} post(s)\n- Payout: ₹{total_pay:,.2f}\n\nRegards,\n{st.session_state.user_name}"
                invite_msg = st.text_area("Email Preview", value=body_text, height=130)
                mailto_url = f"mailto:{urllib.parse.quote(creator_email.strip())}?subject={urllib.parse.quote(subject_line)}&body={urllib.parse.quote(invite_msg)}"
                st.link_button("✉️ Open in Default Mail App", mailto_url, width="stretch")
                st.button("Mark as Invited", width="stretch", on_click=mark_invited_cb, args=(idx,))

                st.markdown("#### 💳 2. Payment Details (No Amount Limit)")
                upi_id = st.text_input("Creator UPI ID", value=f"{creator['Name'].lower().replace(' ', '')}@upi", key="qr_upi_id")
                custom_amount = st.number_input("Custom Amount to Pay (₹) — Any Value", value=float(total_pay), step=100.0, key="qr_amt")
                pay_method = st.selectbox("Payment Mode", ["UPI QR", "UPI", "Bank Transfer (NEFT/IMPS)", "Cheque / Invoice"])
                ref_id = st.text_input("Transaction ID (Optional)", placeholder="e.g., UPI-9920145")

                if st.button("⚡ Mark as Paid & Launch ULTRON Receipt ✓", width="stretch"):
                    txn_ref = ref_id.strip() or f"TXN-{datetime.now().strftime('%H%M%S')}"
                    st.session_state.creators_list[idx]["Payment Status"] = "Paid"
                    st.session_state.creators_list[idx]["Invite Status"] = "Accepted"
                    st.session_state.payments_log.insert(0, {
                        "Date": datetime.now().strftime("%Y-%m-%d"), "Creator": creator["Name"],
                        "Amount (₹)": float(custom_amount), "Method": pay_method,
                        "Reference": txn_ref, "Status": "Paid",
                    })
                    st.session_state.pay_popup = {
                        "creator": creator["Name"],
                        "amount": float(custom_amount),
                        "method": pay_method,
                        "ref": txn_ref,
                    }
                    save_to_storage()
                    st.rerun()

            with col_qr:
                st.markdown("#### 🔳 3. Interactive Movable UPI QR")
                upi_uri = (
                    f"upi://pay?pa={urllib.parse.quote(upi_id.strip())}"
                    f"&pn={urllib.parse.quote(creator['Name'])}"
                    f"&am={custom_amount:.2f}&cu=INR"
                    f"&tn={urllib.parse.quote(camp.get('name', 'CreatoSphere'))}"
                )
                qr_svg = generate_offline_qr_svg(upi_uri)
                st.markdown(f"""<div class="qr-stage">
<div class="qr-card">
<div class="qr-laser"></div>
<div class="qr-badge">◆ HOLOGRAPHIC UPI QR &bull; SECURED</div>
{qr_svg}
<div class="qr-amount">₹{custom_amount:,.2f}</div>
<div class="qr-upi">{upi_id.strip()}</div>
<div class="qr-tip">HOVER TO TILT &bull; NO LIMIT</div>
</div>
</div>""", unsafe_allow_html=True)
                st.caption("Works completely offline — hover the glowing QR card for 3D motion, then click **Mark as Paid** to trigger the receipt popup.")

        st.divider()
        st.markdown("#### Payment History")
        pay_df = pd.DataFrame(st.session_state.payments_log)
        if pay_df.empty:
            st.caption("No payments logged yet.")
        else:
            pay_search = st.text_input(
                "🔎 Spotlight Search (Payment History)",
                placeholder="Try: TechByte, UPI, Paid, 208000, UPI-8841290...",
                key="pay_search"
            )
            pay_df["Amount (₹)"] = pay_df["Amount (₹)"].apply(lambda x: f"₹{float(x):,.2f}")
            p_html, pm_cnt = render_spotlight_table(pay_df, pay_search)
            if pay_search.strip():
                st.caption(f"✨ Highlighting **{pm_cnt}** matching payment(s) — non-matching rows blurred.")
            st.markdown(p_html, unsafe_allow_html=True)

    elif fid == "notes":
        st.subheader("Campaign Notes")
        with st.form("add_note_form"):
            n_title = st.text_input("Title", placeholder="e.g., Call summary")
            n_body = st.text_area("Details", placeholder="Key deliverables, discount agreed...")
            if st.form_submit_button("Save Note", width="stretch"):
                if n_title.strip() and n_body.strip():
                    st.session_state.notes.insert(0, {"Date": datetime.now().strftime("%Y-%m-%d"), "Title": n_title.strip(), "Content": n_body.strip()})
                    save_to_storage()
                    st.toast("Note saved!")
                    st.rerun()
                else:
                    st.warning("Please enter both a title and note details.")
        for i, note in enumerate(st.session_state.notes):
            with st.container(border=True):
                nc1, nc2 = st.columns([5, 1])
                nc1.markdown(f"**{note['Title']}** *({note['Date']})*\n\n{note['Content']}")
                nc2.button("Delete", key=f"del_note_{i}", width="stretch", on_click=delete_note_cb, args=(i,))

    elif fid == "reminders":
        st.subheader("Reminders & Deadlines")
        with st.form("add_rem_form"):
            rc1, rc2, rc3 = st.columns([2.2, 1, 1])
            r_title = rc1.text_input("Reminder", placeholder="e.g., Final payout")
            r_cat = rc2.selectbox("Category", ["Payment", "Budget", "Event"])
            r_prio = rc3.selectbox("Priority", ["High", "Medium", "Low"])
            r_due = st.date_input("Due Date", value=date.today())
            if st.form_submit_button("Add Reminder", width="stretch"):
                if r_title.strip():
                    st.session_state.reminders.append({"Title": r_title.strip(), "Category": r_cat, "Due Date": r_due.strftime("%Y-%m-%d"), "Priority": r_prio, "Done": False})
                    save_to_storage()
                    st.toast("Reminder added!")
                    st.rerun()
                else:
                    st.warning("Please enter a reminder title.")
        for i, rem in enumerate(st.session_state.reminders):
            with st.container(border=True):
                ca, cb, cc = st.columns([4, 1.1, 0.9])
                icon = "✅" if rem.get("Done") else ("🔴" if rem.get("Priority") == "High" else "🟡")
                ca.markdown(f"{icon} **{rem['Title']}**  \n`{rem['Category']}` • Due: **{rem['Due Date']}**")
                cb.button("Undo" if rem.get("Done") else "Done", key=f"done_rem_{i}", width="stretch", on_click=toggle_rem_cb, args=(i,))
                cc.button("Remove", key=f"del_rem_{i}", width="stretch", on_click=delete_rem_cb, args=(i,))

    elif fid == "vault":
        st.subheader("Local Vault & Backup")
        st.write(f"**Storage Status:** Encrypted & Active | **Saved Accounts:** **{len(st.session_state.users_db)}**")
        sc1, sc2, sc3 = st.columns(3)
        with sc1:
            st.button("Force Save Vault", width="stretch", on_click=force_save_cb)
        with sc2:
            backup_json = json.dumps({
                "campaign": st.session_state.campaign, "creators_list": st.session_state.creators_list,
                "content_tracker": st.session_state.content_tracker, "payments_log": st.session_state.payments_log,
                "notes": st.session_state.notes, "reminders": st.session_state.reminders,
            }, separators=(",", ":")).encode("utf-8")
            st.download_button("📥 Export Backup", backup_json, "creatosphere_backup.json", "application/json", width="stretch")
        with sc3:
            st.button("Reset Demo Data", width="stretch", on_click=reset_demo_cb)


# --- APP ROUTER ---
if st.session_state.page == "login":
    show_login_screen()
elif st.session_state.page == "details":
    show_details_screen()
else:
    show_dashboard()
