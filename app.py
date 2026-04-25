from __future__ import annotations

import json
import os
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Tuple

from flask import Flask, jsonify, request
from flask import render_template_string

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "evidence.sqlite3")

app = Flask(__name__)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS evidence (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              message TEXT NOT NULL,
              label TEXT NOT NULL,
              score REAL NOT NULL,
              rationale TEXT NOT NULL,
              created_at TEXT NOT NULL
            )
            """
        )


@dataclass
class Classification:
    label: str  # Safe | Suspicious | Dangerous
    score: float  # 0..1
    rationale: str


_RE_DANGEROUS = re.compile(
    r"(?i)\b("
    r"kill|murder|rape|assault|hurt you|beat you|stab|shoot|strangle|bomb|"
    r"i know where you live|i know your address|i'm outside|watching you|"
    r"i will find you|track you|follow you|"
    r"leak your nudes|share your nudes|dox|doxx|leak your address|"
    r"acid|kidnap|abduct|"
    r"i will ruin you|destroy your life|"
    r"i will upload|i will post|i will make it viral|"
    r"i will come to your house|i will come to your home|i will come to your college|"
    r"don't go to police|dont go to police|police won't help"
    r")\b"
)

_RE_SUSPICIOUS = re.compile(
    r"(?i)\b("
    r"follow(?:ing)?\s+me|someone\s+is\s+following\s+me|"
    r"stalk(?:ing|er)?|cyberstalk(?:ing)?|"
    r"harass(?:ment|ing)?|abuse(?:d|ive)?|"
    r"blackmail(?:ing)?|"
    r"threat(?:en|ening)?|"
    r"your\s+pics|your\s+photos|"
    r"leak|viral|expose|"
    r"number|phone\s+number|whatsapp\s+number|"
    r"dm\s+me|reply\s+me|answer\s+me|"
    r"meet\s+me|come\s+outside|"
    r"send\s+location|share\s+location|location\s+do|"
    r"address|ghar|home|college|hostel|"
    r"i\s+am\s+watching|watching\s+you|"
    r"i\s+saw\s+you|i\s+see\s+you|"
    r"i\s+know\s+your\s+friends|i\s+know\s+your\s+family|"
    r"badnaam|"
    r"where are you|where do you live|send location|your address|"
    r"meet me alone|don't tell anyone|"
    r"you're mine|"
    r"bitch|slut|whore|cunt|"
    r"nudes|send pics|send photo|explicit|"
    r"i keep seeing you|i saw you today|"
    r"you can't ignore me|answer me|"
    r"i made a new account|blocked me|"
    r"i won't stop|"
    r"your family|your mom|your sister"
    r")\b"
)


def classify_message(text: str) -> Classification:
    """
    Demo classifier (rule-based NLP-ish):
    - prioritizes explicit violence / stalking / doxxing threats (Dangerous)
    - flags harassment, coercion, location probing (Suspicious)
    - otherwise Safe
    """
    cleaned = " ".join(text.strip().split())
    if not cleaned:
        return Classification(label="Safe", score=0.0, rationale="Empty message.")

    dangerous_hits = _RE_DANGEROUS.findall(cleaned)
    suspicious_hits = _RE_SUSPICIOUS.findall(cleaned)

    # Simple escalation: multiple suspicious patterns can become dangerous.
    escalation = 0
    escalation += 1 if re.search(r"(?i)\bnow\b", cleaned) else 0
    escalation += 1 if re.search(r"(?i)\btonight\b", cleaned) else 0
    escalation += 1 if re.search(r"(?i)\b(police|cops)\b", cleaned) and re.search(
        r"(?i)\b(don't|dont)\b", cleaned
    ) else 0
    escalation += 1 if re.search(r"(?i)\bif you\b", cleaned) and re.search(
        r"(?i)\b(or else|otherwise)\b", cleaned
    ) else 0

    if dangerous_hits:
        rationale = "Matched high-risk threat patterns: " + ", ".join(
            sorted(set([h.lower() for h in dangerous_hits]))
        )
        return Classification(label="Dangerous", score=0.92, rationale=rationale)

    if len(suspicious_hits) >= 2 and escalation >= 1:
        rationale = (
            "Multiple harassment/location/coercion indicators + urgency/escalation."
        )
        return Classification(label="Dangerous", score=0.78, rationale=rationale)

    if suspicious_hits:
        rationale = "Matched suspicious indicators: " + ", ".join(
            sorted(set([h.lower() for h in suspicious_hits]))
        )
        return Classification(label="Suspicious", score=0.58, rationale=rationale)

    return Classification(
        label="Safe",
        score=0.12,
        rationale="No threat indicators matched in demo rules.",
    )


def guidance_for(label: str) -> list[str]:
    if label == "Dangerous":
        return [
            "Do not respond. Stop engaging.",
            "Screenshot and save evidence immediately.",
            "Tell a trusted contact right now.",
            "Consider reporting to the platform and (if in immediate danger) local emergency services.",
            "If the person knows your address/location, prioritize physical safety first.",
        ]
    if label == "Suspicious":
        return [
            "Set boundaries and avoid sharing personal details.",
            "Consider blocking/restricting the account.",
            "Save evidence if the messages continue or escalate.",
            "Tell a trusted contact if you feel uneasy.",
        ]
    return [
        "No immediate risk detected by this demo.",
        "If anything feels wrong, trust your instincts and save evidence anyway.",
    ]


def store_evidence(message: str, c: Classification) -> int:
    with db() as conn:
        cur = conn.execute(
            """
            INSERT INTO evidence (message, label, score, rationale, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (message, c.label, float(c.score), c.rationale, utc_now_iso()),
        )
        return int(cur.lastrowid)


@app.get("/api/health")
def health() -> Any:
    return jsonify({"ok": True})


@app.post("/api/analyze")
def analyze() -> Any:
    payload = request.get_json(force=True, silent=True) or {}
    message = str(payload.get("message", "")).strip()
    c = classify_message(message)

    evidence_id = None
    if c.label in ("Suspicious", "Dangerous"):
        evidence_id = store_evidence(message, c)

    return jsonify(
        {
            "label": c.label,
            "score": c.score,
            "rationale": c.rationale,
            "guidance": guidance_for(c.label),
            "evidenceSaved": evidence_id is not None,
            "evidenceId": evidence_id,
        }
    )


@app.get("/api/evidence")
def evidence() -> Any:
    with db() as conn:
        rows = conn.execute(
            "SELECT id, message, label, score, rationale, created_at FROM evidence ORDER BY id DESC LIMIT 100"
        ).fetchall()
    return jsonify({"items": [dict(r) for r in rows]})


@app.post("/api/contacts/alert")
def contacts_alert() -> Any:
    """
    Demo endpoint: in a real system this would send SMS/WhatsApp/email.
    Here we just log + return a success payload.
    """
    payload = request.get_json(force=True, silent=True) or {}
    contacts = payload.get("contacts", [])
    message = str(payload.get("message", "")).strip()
    label = str(payload.get("label", "")).strip()

    # For demo: log on server
    app.logger.warning("CONTACT ALERT | label=%s | contacts=%s | message=%s", label, contacts, message)
    return jsonify({"sent": True, "count": len(contacts)})


@app.post("/api/police/report")
def police_report() -> Any:
    """
    Demo endpoint: simulates a police report API integration.
    """
    payload = request.get_json(force=True, silent=True) or {}
    report = {
        "reportId": f"DEMO-{int(datetime.now().timestamp())}",
        "receivedAt": utc_now_iso(),
        "threatLevel": payload.get("label", "Unknown"),
        "message": payload.get("message", ""),
        "simulatedLocation": payload.get("location", {"lat": 0.0, "lng": 0.0}),
        "status": "RECEIVED (SIMULATED)",
    }
    app.logger.error("POLICE REPORT (SIMULATED): %s", json.dumps(report))
    return jsonify(report)


INDEX_HTML = """
<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>THREATGUARD AI — Safety Companion</title>
    <style>
      :root{
        --bg:#0b1220;
        --panel:#111b2e;
        --text:#e8eefc;
        --muted:#a9b4d0;
        --safe:#27c46b;
        --sus:#f2b705;
        --dang:#ff3b3b;
        --btn:#2b61ff;
      }
      *{box-sizing:border-box}
      body{
        margin:0;
        font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, "Apple Color Emoji","Segoe UI Emoji";
        background: radial-gradient(1200px 700px at 20% 0%, #172a4a 0%, var(--bg) 55%);
        color:var(--text);
      }
      .wrap{max-width:980px; margin:0 auto; padding:28px 16px 60px;}
      .header h1{margin:0 0 8px 0; font-size:28px}
      .header p{margin:0; color:var(--muted); line-height:1.45}
      .grid{display:grid; grid-template-columns: 1.35fr 0.65fr; gap:16px; margin-top:18px;}
      @media (max-width: 900px){ .grid{grid-template-columns:1fr;} }
      .card{
        background: color-mix(in oklab, var(--panel) 92%, black);
        border: 1px solid rgba(255,255,255,0.08);
        border-radius:16px;
        padding:16px;
        box-shadow: 0 16px 40px rgba(0,0,0,0.35);
      }
      textarea{
        width:100%;
        min-height:120px;
        resize:vertical;
        border-radius:12px;
        border:1px solid rgba(255,255,255,0.14);
        padding:12px;
        background:rgba(0,0,0,0.15);
        color:var(--text);
        outline:none;
      }
      .row{display:flex; gap:10px; flex-wrap:wrap; margin-top:10px;}
      button{
        border:0;
        border-radius:12px;
        padding:10px 12px;
        cursor:pointer;
        color:white;
        background:var(--btn);
        font-weight:650;
      }
      button.secondary{background:rgba(255,255,255,0.12)}
      button.danger{background:var(--dang)}
      button:disabled{opacity:.55; cursor:not-allowed}
      a.btn{ text-decoration:none; display:inline-block; }
      .pill{
        display:inline-flex;
        align-items:center;
        gap:8px;
        border-radius:999px;
        padding:6px 10px;
        font-weight:700;
        letter-spacing:.2px;
      }
      .pill.safe{background: color-mix(in oklab, var(--safe) 24%, transparent); color: #c9ffe0; border:1px solid rgba(39,196,107,.35)}
      .pill.sus{background: color-mix(in oklab, var(--sus) 22%, transparent); color: #fff4cc; border:1px solid rgba(242,183,5,.35)}
      .pill.dang{background: color-mix(in oklab, var(--dang) 20%, transparent); color: #ffd1d1; border:1px solid rgba(255,59,59,.38)}
      .muted{color:var(--muted)}
      .list{margin:10px 0 0 0; padding-left:18px;}
      .list li{margin:6px 0; color:var(--text)}
      .evidence-item{
        border:1px solid rgba(255,255,255,0.10);
        border-radius:12px;
        padding:10px;
        margin-top:10px;
        background: rgba(0,0,0,0.12);
      }
      .small{font-size:12px; color:var(--muted)}
      .split{display:flex; justify-content:space-between; gap:12px; align-items:flex-start}
      a{color:#bcd0ff}
      code{background: rgba(255,255,255,0.08); padding:2px 6px; border-radius:8px}
    </style>
  </head>
  <body>
    <div class="wrap">
      <div class="header">
        <h1>THREATGUARD AI <span class="muted">— Safety Companion</span></h1>
        <p>
          Paste or speak a message. This prototype labels it as <b>Safe</b>, <b>Suspicious</b>, or <b>Dangerous</b>.
          For flagged messages it auto-saves evidence, shows safety guidance, and enables simulated contact + police reporting.
        </p>
      </div>

      <div class="grid">
        <div class="card">
          <label class="muted"><b>Message</b></label>
          <textarea id="message" placeholder="Paste a message here…"></textarea>

          <div class="row">
            <button id="analyzeBtn">Analyze</button>
            <button id="voiceBtn" class="secondary">Start voice input</button>
            <button id="clearBtn" class="secondary">Clear</button>
          </div>

          <div style="margin-top:14px;">
            <div class="split">
              <div>
                <div id="labelPill" class="pill safe" style="display:none;"></div>
                <div id="rationale" class="muted" style="margin-top:8px;"></div>
              </div>
              <div style="text-align:right">
                <div class="small">Evidence</div>
                <div id="evidenceStatus" class="muted">—</div>
              </div>
            </div>

            <div id="actions" style="display:none; margin-top:12px;">
              <div class="row">
                <a class="btn danger" href="tel:112">Call 112 (Emergency)</a>
                <a class="btn secondary" href="tel:1091">Call 1091 (Women Helpline)</a>
                <a class="btn secondary" href="tel:181">Call 181 (Women Helpline)</a>
                <a class="btn secondary" href="tel:1930">Call 1930 (Cybercrime)</a>
                <a class="btn secondary" href="tel:108">Call 108 (Ambulance)</a>
                <a class="btn secondary" target="_blank" rel="noopener" href="https://cybercrime.gov.in/">Report on cybercrime.gov.in</a>
              </div>
              <div class="row" style="margin-top:8px;">
                <button id="alertContactsBtn" class="secondary">Alert emergency contacts (demo)</button>
              </div>
              <div class="small" style="margin-top:8px;">
                Demo only. In real life, if you are in immediate danger call local emergency services.
              </div>
            </div>

            <div style="margin-top:12px;">
              <div class="muted"><b>Safety guidance</b></div>
              <ul id="guidance" class="list"></ul>
            </div>

            <div style="margin-top:14px;">
              <div class="muted"><b>Emergency actions (India)</b></div>
              <div class="small">These open your phone dialer on mobile.</div>
              <div class="row" style="margin-top:8px;">
                <a class="btn danger" href="tel:112">Call 112 (Emergency)</a>
                <a class="btn secondary" href="tel:1091">Call 1091 (Women Helpline)</a>
                <a class="btn secondary" href="tel:181">Call 181 (Women Helpline)</a>
                <a class="btn secondary" href="tel:1930">Call 1930 (Cybercrime)</a>
                <a class="btn secondary" href="tel:108">Call 108 (Ambulance)</a>
                <a class="btn secondary" target="_blank" rel="noopener" href="https://cybercrime.gov.in/">Open cybercrime.gov.in</a>
              </div>
              <div style="margin-top:10px;">
                <div class="small">Optional: add your local <b>SHE Team</b> / women cell number (saved on this device).</div>
                <div class="row" style="margin-top:6px;">
                  <input id="sheNumber" placeholder="SHE Team number (e.g., 100/112/1091 or local)" style="flex:1; min-width:220px; border-radius:12px; border:1px solid rgba(255,255,255,0.14); padding:10px 12px; background:rgba(0,0,0,0.15); color:var(--text); outline:none;" />
                  <button id="saveSheBtn" class="secondary">Save</button>
                  <a id="callSheBtn" class="btn secondary" href="#" style="display:none;">Call SHE Team</a>
                </div>
              </div>
              <div class="row" style="margin-top:8px;">
                <button id="copyReportBtn" class="secondary">Copy report text</button>
                <a id="whatsAppShare" class="btn secondary" href="#" style="display:none;">Share on WhatsApp</a>
                <a id="smsShare" class="btn secondary" href="#" style="display:none;">Share via SMS</a>
                <a id="emailShare" class="btn secondary" href="#" style="display:none;">Share via Email</a>
              </div>
              <div class="small" style="margin-top:8px;">
                Tip: If this is a real emergency, call <b>112</b>. This app is a demo/prototype.
              </div>
            </div>
          </div>
        </div>

        <div class="card">
          <div class="split">
            <div>
              <div><b>Saved evidence</b></div>
              <div class="small">Auto-saves when Suspicious/Dangerous.</div>
            </div>
            <button id="refreshEvidenceBtn" class="secondary">Refresh</button>
          </div>
          <div id="evidenceList" style="margin-top:10px;"></div>
          <hr style="border:0;border-top:1px solid rgba(255,255,255,0.10); margin:14px 0;">
          <div class="small">
            Stack: <code>Flask</code> + <code>SQLite</code> + browser voice input (Web Speech API).<br/>
            Next steps: swap in an ML model/API, auth, encryption, real SMS/email, and real emergency integration.
          </div>
        </div>
      </div>
    </div>

    <script>
      const $ = (id) => document.getElementById(id);

      const messageEl = $("message");
      const analyzeBtn = $("analyzeBtn");
      const voiceBtn = $("voiceBtn");
      const clearBtn = $("clearBtn");
      const labelPill = $("labelPill");
      const rationaleEl = $("rationale");
      const guidanceEl = $("guidance");
      const evidenceStatus = $("evidenceStatus");
      const actions = $("actions");
      const alertContactsBtn = $("alertContactsBtn");
      const copyReportBtn = $("copyReportBtn");
      const whatsAppShare = $("whatsAppShare");
      const smsShare = $("smsShare");
      const emailShare = $("emailShare");
      const sheNumber = $("sheNumber");
      const saveSheBtn = $("saveSheBtn");
      const callSheBtn = $("callSheBtn");
      const refreshEvidenceBtn = $("refreshEvidenceBtn");
      const evidenceList = $("evidenceList");

      let lastAnalysis = null;
      let lastLocation = null;

      function pillClass(label){
        if(label === "Dangerous") return "pill dang";
        if(label === "Suspicious") return "pill sus";
        return "pill safe";
      }

      function setPill(label, score){
        labelPill.style.display = "inline-flex";
        labelPill.className = pillClass(label);
        labelPill.textContent = `${label} • ${(score*100).toFixed(0)}%`;
      }

      function setGuidance(items){
        guidanceEl.innerHTML = "";
        for(const t of items){
          const li = document.createElement("li");
          li.textContent = t;
          guidanceEl.appendChild(li);
        }
      }

      function setEvidenceStatus(saved, id){
        if(!saved){ evidenceStatus.textContent = "Not saved"; return; }
        evidenceStatus.textContent = `Saved (#${id})`;
      }

      async function analyze(){
        const message = messageEl.value.trim();
        if(!message){ alert("Paste or speak a message first."); return; }

        analyzeBtn.disabled = true;
        try{
          // Try to capture location (only if the user allows)
          if (navigator.geolocation && !lastLocation) {
            navigator.geolocation.getCurrentPosition(
              (pos) => {
                lastLocation = { lat: pos.coords.latitude, lng: pos.coords.longitude };
              },
              () => {},
              { enableHighAccuracy: false, timeout: 3000 }
            );
          }

          const res = await fetch("/api/analyze", {
            method:"POST",
            headers: {"Content-Type":"application/json"},
            body: JSON.stringify({message})
          });
          const data = await res.json();
          lastAnalysis = { message, ...data, time: new Date().toISOString() };
          setPill(data.label, data.score);
          rationaleEl.textContent = data.rationale;
          setGuidance(data.guidance || []);
          setEvidenceStatus(data.evidenceSaved, data.evidenceId);

          // Show action buttons when Suspicious or Dangerous
          actions.style.display = (data.label === "Dangerous" || data.label === "Suspicious") ? "block" : "none";

          // Prep WhatsApp share (works on many phones)
          const reportText = buildReportText();
          if(reportText){
            whatsAppShare.style.display = "inline-block";
            whatsAppShare.href = "https://wa.me/?text=" + encodeURIComponent(reportText);

            smsShare.style.display = "inline-block";
            // Android: sms:?body= ; iOS: sms:&body= (we keep common form)
            smsShare.href = "sms:?&body=" + encodeURIComponent(reportText);

            emailShare.style.display = "inline-block";
            emailShare.href = "mailto:?subject=" + encodeURIComponent("ThreatGuard AI Report") + "&body=" + encodeURIComponent(reportText);
          } else {
            whatsAppShare.style.display = "none";
            smsShare.style.display = "none";
            emailShare.style.display = "none";
          }

          await refreshEvidence();
        } finally {
          analyzeBtn.disabled = false;
        }
      }

      async function refreshEvidence(){
        const res = await fetch("/api/evidence");
        const data = await res.json();
        const items = data.items || [];
        evidenceList.innerHTML = "";
        if(items.length === 0){
          evidenceList.innerHTML = `<div class="muted">No saved evidence yet.</div>`;
          return;
        }
        for(const it of items){
          const div = document.createElement("div");
          div.className = "evidence-item";
          div.innerHTML = `
            <div class="small">${it.created_at} • <b>${it.label}</b> • ${(it.score*100).toFixed(0)}%</div>
            <div style="margin-top:6px; white-space:pre-wrap;">${escapeHtml(it.message)}</div>
            <div class="small" style="margin-top:6px;">${escapeHtml(it.rationale)}</div>
          `;
          evidenceList.appendChild(div);
        }
      }

      function escapeHtml(str){
        return String(str)
          .replaceAll("&","&amp;")
          .replaceAll("<","&lt;")
          .replaceAll(">","&gt;")
          .replaceAll('"',"&quot;")
          .replaceAll("'","&#039;");
      }

      async function alertContacts(){
        const message = messageEl.value.trim();
        const label = (labelPill.textContent || "").split("•")[0].trim() || "Dangerous";
        const contacts = ["Mom", "Sister", "Best friend"]; // demo list
        const res = await fetch("/api/contacts/alert", {
          method:"POST",
          headers: {"Content-Type":"application/json"},
          body: JSON.stringify({contacts, message, label})
        });
        const data = await res.json();
        alert(`Demo: alerted ${data.count} contacts.`);
      }

      function buildReportText(){
        const msg = messageEl.value.trim();
        if(!msg) return "";
        const label = (lastAnalysis && lastAnalysis.label) ? lastAnalysis.label : "Unclassified";
        const score = (lastAnalysis && typeof lastAnalysis.score === "number") ? `${Math.round(lastAnalysis.score*100)}%` : "—";
        const rationale = (lastAnalysis && lastAnalysis.rationale) ? lastAnalysis.rationale : "";
        const when = (lastAnalysis && lastAnalysis.time) ? lastAnalysis.time : new Date().toISOString();
        const loc = lastLocation ? `Location: ${lastLocation.lat.toFixed(5)}, ${lastLocation.lng.toFixed(5)}` : "Location: not shared";

        return [
          "THREATGUARD AI — Report (Demo)",
          `Time: ${when}`,
          `Threat: ${label} (${score})`,
          loc,
          "Emergency (India): 112 | Women Helpline: 1091 / 181 | Cybercrime: 1930",
          "Portal: https://cybercrime.gov.in",
          "Message:",
          msg,
          rationale ? ("Notes: " + rationale) : ""
        ].filter(Boolean).join("\\n");
      }

      async function copyReport(){
        const text = buildReportText();
        if(!text){ alert("Analyze a message first (or paste a message)."); return; }
        try{
          await navigator.clipboard.writeText(text);
          alert("Report text copied. You can paste it into WhatsApp/email/portal.");
        } catch(e){
          // fallback
          window.prompt("Copy this report text:", text);
        }
      }

      // Voice input (browser support varies)
      let recognition = null;
      let listening = false;
      function setupVoice(){
        const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;
        if(!SpeechRecognition){
          voiceBtn.disabled = true;
          voiceBtn.textContent = "Voice not supported";
          return;
        }
        recognition = new SpeechRecognition();
        recognition.lang = "en-US";
        recognition.interimResults = true;
        recognition.continuous = true;

        recognition.onresult = (event) => {
          let finalText = "";
          for (let i = event.resultIndex; i < event.results.length; i++) {
            const transcript = event.results[i][0].transcript;
            if(event.results[i].isFinal) finalText += transcript + " ";
          }
          if(finalText) messageEl.value = (messageEl.value + " " + finalText).trim();
        };
        recognition.onend = () => {
          listening = false;
          voiceBtn.textContent = "Start voice input";
        };
      }

      async function toggleVoice(){
        if(!recognition) return;
        if(!listening){
          listening = true;
          voiceBtn.textContent = "Stop voice input";
          recognition.start();
        } else {
          recognition.stop();
        }
      }

      analyzeBtn.addEventListener("click", analyze);
      clearBtn.addEventListener("click", () => {
        messageEl.value = "";
        labelPill.style.display = "none";
        rationaleEl.textContent = "";
        guidanceEl.innerHTML = "";
        evidenceStatus.textContent = "—";
        actions.style.display = "none";
      });
      refreshEvidenceBtn.addEventListener("click", refreshEvidence);
      alertContactsBtn.addEventListener("click", alertContacts);
      copyReportBtn.addEventListener("click", copyReport);
      voiceBtn.addEventListener("click", toggleVoice);

      // SHE Team custom number (saved in localStorage)
      function loadSheNumber(){
        const saved = window.localStorage.getItem("sheNumber") || "";
        if(saved){
          sheNumber.value = saved;
          callSheBtn.style.display = "inline-block";
          callSheBtn.href = "tel:" + saved.replaceAll(" ", "");
        }
      }
      function saveSheNumber(){
        const val = (sheNumber.value || "").trim();
        if(!val){ alert("Enter a number first."); return; }
        window.localStorage.setItem("sheNumber", val);
        callSheBtn.style.display = "inline-block";
        callSheBtn.href = "tel:" + val.replaceAll(" ", "");
        alert("Saved. You can now tap 'Call SHE Team'.");
      }
      saveSheBtn.addEventListener("click", saveSheNumber);
      loadSheNumber();

      setupVoice();
      refreshEvidence();
    </script>
  </body>
</html>
"""


@app.get("/")
def index() -> Any:
    return render_template_string(INDEX_HTML)


# Ensure the SQLite DB exists even when running under Gunicorn (imported module)
try:
    init_db()
except Exception as e:
    # Don't crash the whole app on startup in a demo; log instead.
    app.logger.exception("Failed to initialize database: %s", e)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)

