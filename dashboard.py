"""
dashboard.py - MedVault Streamlit front end (blue theme).
Run:  streamlit run dashboard.py
Demo sign-ins: admin / admin123   Dr. Muntaha / doc123   Roha_recep / rec123
"""
import functools
import time
from datetime import datetime, timezone

import pandas as pd
import streamlit as st

from medvault import access, seed, services, settings, store, validators

st.set_page_config(page_title="MedVault - Hospital Records", layout="wide")

NAVY, BLUE, SKY, MIST = "#0B2A5B", "#2F6FED", "#DCE8FF", "#E4EDFB"
CHART_BLUES = ["#2F6FED", "#0B2A5B", "#6FA3FF", "#A9C8FF", "#1B4DB5", "#4C86F5", "#8DB7FF", "#123A85", "#C9DDFF", "#3B5E9E"]
ROLE_LABEL = {"admin": "Administrator", "doctor": "Doctor", "receptionist": "Receptionist"}
TABS = {
    "admin": ["Overview", "Patients", "Register / Edit", "Anonymization", "Audit Trail", "Analytics", "Backup", "Privacy Center"],
    "doctor": ["Overview", "Anonymized Records", "Export"],
    "receptionist": ["Overview", "Registry", "Register / Edit"],
}
ROLE_SUMMARY = {
    "admin": ("Administrator", "Sees decrypted and anonymized data (with a stated purpose), runs anonymization, reads the audit trail, manages backups and privacy requests."),
    "doctor": ("Doctor", "Reads anonymized records only: pseudonyms, masked phone numbers and diagnosis groups. Can export the anonymized list."),
    "receptionist": ("Receptionist", "Registers and edits patients, but never sees personal data again once it is saved. Works from an identifier-free registry."),
}

st.markdown(
    f"""
    <style>
      .block-container {{padding-top: 4rem; max-width: 1280px;}}
      .hero {{background: linear-gradient(120deg, {NAVY} 0%, {BLUE} 100%); color:#fff; border-radius:16px;
              padding:1.1rem 1.5rem; display:flex; justify-content:space-between; align-items:center; margin-bottom:.9rem;}}
      .hero .brand {{font-size:1.55rem; font-weight:700; letter-spacing:.02em;}}
      .hero .tag {{font-size:.85rem; opacity:.85;}}
      .hero .who {{text-align:right; font-size:.95rem;}}
      .chip {{display:inline-block; background:rgba(255,255,255,.2); border-radius:999px; padding:1px 12px; margin-left:8px; font-size:.78rem;}}
      .stat {{background:#fff; border-radius:14px; border-left:6px solid {BLUE}; padding:.9rem 1.1rem; box-shadow:0 2px 10px rgba(11,42,91,.08);}}
      .stat .label {{font-size:.8rem; color:#5B6F94; text-transform:uppercase; letter-spacing:.05em;}}
      .stat .value {{font-size:2rem; font-weight:700; color:{NAVY}; line-height:1.15;}}
      .stat .hint {{font-size:.78rem; color:#5B6F94;}}
      .rolecard {{background:#fff; border-radius:14px; padding:.9rem 1.1rem; border:1px solid #D3E0F7; height:100%;}}
      .rolecard.you {{border:2px solid {BLUE}; background:{SKY};}}
      .rolecard b {{color:{NAVY};}}
      .footbar {{margin-top:2rem; background:#fff; border-radius:12px; padding:.7rem 1.1rem; font-size:.82rem; color:#5B6F94;
                 display:flex; gap:1.6rem; flex-wrap:wrap; box-shadow:0 2px 10px rgba(11,42,91,.06);}}
      .footbar b {{color:{NAVY};}}
      .up {{color:#1B7F5C; font-weight:600;}} .down {{color:#C0392B; font-weight:600;}}
      div[data-testid="stForm"] {{background:#fff; border:1px solid #D3E0F7; border-radius:14px;}}
      .stButton > button, .stDownloadButton > button {{border-radius:9px;}}
      h2, h3 {{color:{NAVY};}}
    </style>
    """,
    unsafe_allow_html=True,
)


# ------------------------------------------------------------------------------- start-up
@st.cache_resource
def boot() -> float:
    """Once per server process: make sure the database exists, remember when we started."""
    seed.populate()
    return time.time()


try:
    STARTED = boot()
except store.StoreError as exc:
    st.error(f"MedVault could not start: {exc}")
    st.stop()


def attempt(fn, *args, **kwargs):
    """Run a service call; show a readable message on failure. Returns (succeeded, value)."""
    try:
        return True, fn(*args, **kwargs)
    except access.AccessDenied as exc:
        st.error(f"Access denied. {exc} The attempt was logged.")
    except validators.InvalidInput as exc:
        st.warning(str(exc))
    except store.StoreError as exc:
        st.error(str(exc))
    except Exception:
        st.error("Something unexpected went wrong. Nothing was changed.")
    return False, None


def stat(label: str, value, hint: str = "") -> str:
    return f"<div class='stat'><div class='label'>{label}</div><div class='value'>{value}</div><div class='hint'>{hint}</div></div>"


def seen_once(key: str, who, details: str) -> None:
    """Audit a 'view' event once per sign-in rather than on every Streamlit rerun."""
    shown = st.session_state.setdefault("seen", set())
    if key not in shown:
        attempt(services.note, who, "view", details)
        shown.add(key)


def pretty_uptime(seconds: float) -> str:
    s = int(seconds)
    return f"{s // 3600:02d}h {s % 3600 // 60:02d}m {s % 60:02d}s"


def footer() -> None:
    up, ms = services.health()
    if up:
        st.session_state["last_sync"] = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
    badge = f"<span class='up'>Online ({ms:.1f} ms)</span>" if up else "<span class='down'>Unreachable - retrying</span>"
    st.markdown(
        f"<div class='footbar'><span>Uptime <b>{pretty_uptime(time.time() - STARTED)}</b></span>"
        f"<span>Last synchronisation <b>{st.session_state.get('last_sync', 'none yet')}</b></span>"
        f"<span>Database {badge}</span>"
        f"<span>Auto sign-out after <b>{settings.IDLE_TIMEOUT_MIN} min</b> idle</span></div>", unsafe_allow_html=True)


# ------------------------------------------------------------------------------- sign-in
def sign_in_screen(message: str = "") -> None:
    _, centre, _ = st.columns([1, 1.5, 1])
    with centre:
        st.markdown(f"<div class='hero'><div><div class='brand'>MedVault</div>"
                    f"<div class='tag'>Hospital records with privacy built in</div></div></div>", unsafe_allow_html=True)
        if message:
            st.info(message)
        st.markdown(
            f"<div class='rolecard'><b>Privacy notice (notice {settings.NOTICE_VERSION})</b><br>"
            "MedVault holds health data, a special category under GDPR Art. 9. Personal fields are encrypted, each role sees "
            "only what it needs, and every action is written to a tamper-evident audit trail. Records are kept for a limited "
            "period, and you can ask for access or erasure at any time.</div>", unsafe_allow_html=True)
        st.write("")
        with st.form("signin"):
            user = st.text_input("Username")
            pw = st.text_input("Password", type="password")
            agree = st.checkbox("I have read the privacy notice and agree that my activity is recorded for security audit.")
            go = st.form_submit_button("Sign in", type="primary")
        if go:
            if not user or not pw:
                st.warning("Enter your username and password.")
            else:
                try:
                    st.session_state["me"] = services.authenticate(user, pw, agree)
                    st.session_state["last_active"] = time.time()
                    st.rerun()
                except services.AccountLocked as exc:
                    st.error(str(exc))
                except services.AuthFailed as exc:
                    st.error(str(exc))
                except store.StoreError as exc:
                    st.error(f"Sign-in is temporarily unavailable. {exc}")
        with st.expander("Demo accounts"):
            st.dataframe(pd.DataFrame([(u, p, ROLE_LABEL[r]) for u, p, r in seed.DEMO_ACCOUNTS],
                                      columns=["Username", "Password", "Role"]), hide_index=True)
    footer()


# ------------------------------------------------------------------------------- tabs
def tab_overview(me) -> None:
    ok, figs = attempt(services.overview, me)
    if ok:
        cols = st.columns(4)
        for col, (label, key, hint) in zip(cols, [("Patient records", "total", "all registered"),
                                                   ("Anonymized", "masked", "visible to doctors"),
                                                   ("Awaiting anonymization", "pending", "hidden from doctors"),
                                                   ("Past retention", "expired", "due for deletion")]):
            col.markdown(stat(label, figs[key], hint), unsafe_allow_html=True)
    st.subheader("Who can do what")
    cols = st.columns(3)
    for col, role in zip(cols, ("admin", "doctor", "receptionist")):
        title, text = ROLE_SUMMARY[role]
        mark = " (you)" if role == me.role else ""
        col.markdown(f"<div class='rolecard {'you' if role == me.role else ''}'><b>{title}{mark}</b><br>{text}</div>",
                     unsafe_allow_html=True)


def tab_masked(me, title: str = "Anonymized records") -> None:
    st.subheader(title)
    ok, df = attempt(services.masked_records, me)
    if ok:
        seen_once("masked", me, "anonymized records list")
        q = st.text_input("Filter", placeholder="Pseudonym or diagnosis group", key=f"filter_{me.role}")
        if q:
            df = df[df.apply(lambda c: c.astype(str).str.contains(q, case=False, regex=False)).any(axis=1)]
        st.dataframe(df, hide_index=True)
        st.caption(f"{len(df)} record(s). Records awaiting anonymization are not shown.")


def tab_export_masked(me) -> None:
    st.subheader("Export anonymized list")
    ok, data = attempt(services.export_masked, me)
    if ok:
        st.download_button("Download anonymized CSV", data, "anonymized_records.csv", "text/csv",
                           on_click=functools.partial(services.note, me, "export", "anonymized CSV"))


def tab_registry(me) -> None:
    st.subheader("Patient registry")
    st.caption("Identifier-free view: your role cannot read names, phone numbers or diagnoses.")
    ok, df = attempt(services.registry, me)
    if ok:
        seen_once("registry", me, "registry list")
        st.dataframe(df, hide_index=True)


def tab_write(me) -> None:
    left, right = st.columns(2)
    with left:
        with st.form("register", clear_on_submit=True):
            st.subheader("Register a patient")
            name = st.text_input("Full name")
            phone = st.text_input("Contact number", placeholder="0312-5550142")
            dx = st.text_input("Diagnosis or reason for visit")
            if st.form_submit_button("Save and encrypt", type="primary"):
                ok, pid = attempt(services.register_patient, me, name, phone, dx)
                if ok:
                    st.success(f"Patient {pid} saved. The data is encrypted and waits for an administrator to anonymize it.")
    with right:
        ok, reg = attempt(services.registry, me)
        with st.form("amend", clear_on_submit=True):
            st.subheader("Amend a patient")
            st.caption("Leave a field empty to keep its stored value. Stored values are not displayed.")
            pid = st.selectbox("Patient ID", reg["Patient ID"].tolist() if ok else [])
            name = st.text_input("New full name")
            phone = st.text_input("New contact number")
            dx = st.text_input("New diagnosis")
            if st.form_submit_button("Apply changes", type="primary"):
                ok, fields = attempt(services.amend_patient, me, int(pid), name, phone, dx)
                if ok:
                    st.success(f"Patient {pid} updated ({', '.join(fields)}). Anonymization was reset for that record.")


def tab_patients(me) -> None:
    masked, decrypted, stored = st.tabs(["Masked view", "Decrypted view", "Stored form"])
    with masked:
        tab_masked(me, "Masked view")
    with decrypted:
        st.warning("Decrypting is purpose-bound and logged (GDPR Art. 5(1)(b)).")
        with st.form("decrypt"):
            purpose = st.selectbox("Purpose of access", settings.ACCESS_PURPOSES)
            go = st.form_submit_button("Decrypt records")
        if go:
            ok, df = attempt(services.raw_records, me, purpose)
            st.session_state["decrypted"] = df if ok else None
        if st.session_state.get("decrypted") is not None:
            st.dataframe(st.session_state["decrypted"], hide_index=True)
            if st.button("Hide decrypted data"):
                st.session_state["decrypted"] = None
                st.rerun()
    with stored:
        st.caption("This is what the database file contains: ciphertext next to masked values.")
        ok, df = attempt(services.storage_preview, me)
        if ok:
            st.dataframe(df, hide_index=True)


def tab_anonymization(me) -> None:
    ok, figs = attempt(services.overview, me)
    if ok:
        a, b, _ = st.columns([1, 1, 2])
        a.markdown(stat("Awaiting", figs["pending"], "not yet masked"), unsafe_allow_html=True)
        b.markdown(stat("Masked", figs["masked"], "already anonymized"), unsafe_allow_html=True)
    st.write("")
    st.markdown("**Rules:** name becomes a keyed pseudonym such as `ANON_5448`; contact becomes `XXX-XXX-0142`; "
                "diagnosis becomes an ICD-10 chapter group. The originals remain Fernet-encrypted, so an administrator can reverse this.")
    redo = st.checkbox("Also redo records that are already anonymized")
    if st.button("Run anonymization", type="primary"):
        ok, n = attempt(services.run_anonymization, me, redo)
        if ok:
            st.success(f"{n} record(s) anonymized and logged.")
    st.subheader("Stored form after masking")
    ok, df = attempt(services.storage_preview, me)
    if ok:
        st.dataframe(df, hide_index=True)


def tab_audit(me) -> None:
    ok, df = attempt(services.audit_trail, me)
    if not ok:
        return
    c1, c2, c3, c4 = st.columns([1, 1, 1.3, 1.3])
    role = c1.selectbox("Role", ["All"] + sorted(df["Role"].unique()))
    action = c2.selectbox("Action", ["All"] + sorted(df["Action"].unique()))
    c3.write("")
    if c3.button("Verify hash chain"):
        ok, rep = attempt(services.verify_audit, me)
        if ok and rep.intact:
            note = "" if rep.anchor_matches is None else (" The sealed head matches." if rep.anchor_matches else " WARNING: the sealed head does not match.")
            st.success(f"Chain intact: {rep.entries} entries verified.{note}")
        elif ok:
            st.error(f"Tampering detected: the chain breaks at log entry {rep.broken_at}.")
    c4.write("")
    if c4.button("Seal current head"):
        ok, res = attempt(services.seal_audit, me)
        if ok:
            st.success(f"Head hash of entry {res[0]} sealed outside the database.")
    view = df
    if role != "All":
        view = view[view["Role"] == role]
    if action != "All":
        view = view[view["Action"] == action]
    st.dataframe(view, hide_index=True)
    ok, data = attempt(services.export_audit, me)
    if ok:
        st.download_button("Export audit trail (CSV)", data, "audit_trail.csv", "text/csv",
                           on_click=functools.partial(services.note, me, "export", "audit trail CSV"))


def tab_analytics(me) -> None:
    ok, df = attempt(services.activity, me)
    if not ok or df.empty:
        return
    st.subheader("Actions per day")
    table = df.pivot_table(index="day", columns="action", values="uid", aggfunc="count", fill_value=0)
    st.bar_chart(table, color=[CHART_BLUES[i % len(CHART_BLUES)] for i in range(len(table.columns))])
    left, right = st.columns(2)
    with left:
        st.subheader("By role")
        st.bar_chart(df.groupby("role").size(), color=CHART_BLUES[0], horizontal=True)
    with right:
        st.subheader("By action type")
        st.bar_chart(df.groupby("action").size(), color=CHART_BLUES[2], horizontal=True)


def tab_backup(me) -> None:
    left, right = st.columns(2)
    with left:
        st.subheader("Encrypted backup")
        ok, res = attempt(services.export_backup, me)
        if ok:
            data, digest = res
            st.download_button("Download backup CSV", data, "medvault_backup.csv", "text/csv",
                               on_click=functools.partial(services.note, me, "export", "encrypted backup"))
            st.caption("SHA-256 checksum of this file (keep it to verify a later restore):")
            st.code(digest, language=None)
    with right:
        st.subheader("Anonymized export")
        ok, data = attempt(services.export_masked, me)
        if ok:
            st.download_button("Download anonymized CSV", data, "anonymized_records.csv", "text/csv",
                               on_click=functools.partial(services.note, me, "export", "anonymized CSV"))
    st.subheader("Restore")
    up = st.file_uploader("Backup CSV", type="csv")
    check = st.text_input("Checksum (optional)", placeholder="paste the SHA-256 value saved with the backup")
    if up and st.button("Restore missing records"):
        ok, res = attempt(services.import_backup, me, up.getvalue(), check)
        if ok:
            st.success(f"{res[0]} record(s) restored; {res[1]} were already present.")


def tab_privacy(me) -> None:
    st.subheader(f"Retention timer ({settings.RETENTION_DAYS} days)")
    ok, df = attempt(services.retention_report, me)
    if ok:
        st.dataframe(df, hide_index=True)
        due = int((df["Retention status"] == "Expired - delete now").sum()) if len(df) else 0
        if due:
            st.warning(f"{due} record(s) are past their retention date.")
            sure = st.checkbox("Delete expired records permanently")
            if st.button("Purge expired records") and sure:
                ok, n = attempt(services.purge_expired, me)
                if ok:
                    st.success(f"{n} record(s) removed and logged.")
                    st.rerun()
    left, right = st.columns(2)
    with left:
        with st.form("erase"):
            st.subheader("Right to erasure (Art. 17)")
            pid = st.number_input("Patient ID", min_value=1, step=1)
            why = st.text_input("Reason", placeholder="e.g. data subject request")
            if st.form_submit_button("Erase record"):
                ok, _ = attempt(services.erase_patient, me, int(pid), why)
                if ok:
                    st.success(f"Patient {int(pid)} erased and logged.")
    with right:
        st.subheader("Consent records")
        ok, df = attempt(services.consent_log, me)
        if ok:
            st.dataframe(df.head(8), hide_index=True)
    with st.expander("How MedVault maps to GDPR"):
        st.markdown(
            "- **Transparency (Art. 5(1)(a))**: privacy notice and stored consent at every sign-in.\n"
            "- **Purpose limitation (Art. 5(1)(b))**: raw access needs a stated purpose that is logged.\n"
            "- **Data minimisation (Art. 5(1)(c))**: role-specific views, diagnosis groups, no personal data in logs.\n"
            "- **Storage limitation (Art. 5(1)(e))**: retention date on every record and a purge tool.\n"
            "- **Security (Art. 32)**: Fernet encryption, scrypt passwords, access control, hash-chained audit trail.\n"
            "- **Erasure and access (Art. 17, 15)**: erase tool and exports.")


# ------------------------------------------------------------------------------- main
def main() -> None:
    me = st.session_state.get("me")
    if me is not None and time.time() - st.session_state.get("last_active", 0) > settings.IDLE_TIMEOUT_MIN * 60:
        attempt(services.note, me, "session_timeout", f"idle over {settings.IDLE_TIMEOUT_MIN} minutes")
        st.session_state.clear()
        sign_in_screen("You were signed out after a period of inactivity.")
        return
    if me is None:
        sign_in_screen()
        return
    st.session_state["last_active"] = time.time()

    left, right = st.columns([6, 1])
    left.markdown(f"<div class='hero'><div><div class='brand'>MedVault</div>"
                  f"<div class='tag'>Hospital records with privacy built in</div></div>"
                  f"<div class='who'>{me.username}<span class='chip'>{ROLE_LABEL[me.role]}</span></div></div>",
                  unsafe_allow_html=True)
    right.write("")
    right.write("")
    if right.button("Sign out"):
        attempt(services.note, me, "logout", f"user={me.username}")
        st.session_state.clear()
        st.rerun()

    handlers = {
        "Overview": tab_overview, "Anonymized Records": tab_masked, "Export": tab_export_masked,
        "Registry": tab_registry, "Register / Edit": tab_write, "Patients": tab_patients,
        "Anonymization": tab_anonymization, "Audit Trail": tab_audit, "Analytics": tab_analytics,
        "Backup": tab_backup, "Privacy Center": tab_privacy,
    }
    for tab, name in zip(st.tabs(TABS[me.role]), TABS[me.role]):
        with tab:
            handlers[name](me)
    footer()


main()
