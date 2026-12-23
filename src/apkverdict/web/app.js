"use strict";

const I18N = {
  en: {
    localBadge: "Local only · no upload",
    heroTitle: "Should you install this APK?",
    heroSub: "Get the verdict — and the danger story behind it — in English and Persian. The file is analyzed on this computer and never uploaded, installed, or run.",
    pointFake: "Fake-bank-app detection",
    pointStory: "Danger-story diagram",
    pointCard: "Shareable family card",
    pointCompare: "Compare two versions",
    tabAnalyze: "Analyze one APK",
    tabCompare: "Compare two versions",
    dropTitle: "Drop an APK here",
    dropSub: "or click to choose a file · analyzed in memory, never saved",
    dropOld: "Old version",
    dropNew: "New version",
    dropSubShort: "Drop or click",
    compareBtn: "Compare versions",
    footer: "Static analysis only. A low score is not a guarantee of safety, and a high score is not proof of malware.",
    analyzing: "Analyzing locally…",
    comparing: "Comparing locally…",
    riskScore: "risk score",
    stories: "Danger stories",
    why: "Why this verdict",
    permissions: "Permissions",
    permission: "Permission",
    risk: "Risk",
    meaning: "What it means",
    identity: "App identity",
    signing: "Signing",
    network: "Network endpoints in code",
    trackers: "Tracker / ad SDKs",
    components: "Components",
    none: "None found",
    package: "Package", version: "Version", androidApi: "Android API",
    file: "File", schemes: "Schemes", signer: "Signer",
    fingerprint: "SHA-256 fingerprint", validUntil: "Valid until",
    downloadReport: "Download full report",
    downloadCard: "Download family card (HTML)",
    downloadPng: "Download card image (PNG)",
    aiExplain: "AI explanation",
    aiWorking: "Asking the AI…",
    exported: "exported",
    services: "services", receivers: "receivers",
    activities: "activities", providers: "providers",
    scoreDelta: "Risk score change",
    permsAdded: "Permissions added",
    permsRemoved: "Permissions removed",
    findingsAdded: "New danger findings",
    findingsResolved: "Findings resolved",
    domainsAdded: "New domains",
    trackersAdded: "New tracker SDKs",
    sameSigner: "Same signer",
    yes: "yes", no: "no", unknown: "unknown",
    checkedWith: "Checked with ApkVerdict — never installed",
    simple: "Simple", expert: "Expert",
    simpleSub: "For everyone", expertSub: "Full technical detail",
    topReasons: "The three things that matter most",
    reason: "Reason",
    whatNext: "What to do next",
    nextHigh: ["Do not install this file.", "Delete it, and warn whoever sent it to you.", "Get the real app only from its official store page."],
    nextSuspicious: ["Pause before installing.", "Check who sent this file and whether the app is official.", "If it asks for SMS, accessibility, or overlay access, refuse."],
    nextLow: ["No strong danger signs were found.", "Still install only from a source you trust.", "Watch the permissions it asks for on first run."],
    fakeWarning: "Fake-app warning",
    familyCard: "Send this verdict to your family",
    familyCardSub: "One clear card that says install or do not install — and why.",
    statFindings: "danger findings", statPerms: "risky permissions",
    statDomains: "domains in code", statTrackers: "tracker SDKs",
    indicators: "Code indicators", nativeLibs: "Native libraries",
    flags: "Manifest flags", rawJson: "Raw analysis JSON",
    downloadJson: "Download JSON", allFindings: "All findings",
    componentList: "Component list", urls: "URLs in code",
    noStories: "No danger story pattern was found in this file.",
    verdictFor: "Verdict for",
    errorPrefix: "Could not analyze this file",
  },
  fa: {
    localBadge: "فقط محلی · بدون آپلود",
    heroTitle: "این APK را نصب کنم یا نه؟",
    heroSub: "حکم را بگیرید و داستان خطر پشت آن را ببینید؛ به انگلیسی و فارسی. فایل روی همین کامپیوتر تحلیل می‌شود و هرگز آپلود، نصب یا اجرا نمی‌شود.",
    pointFake: "تشخیص برنامه بانکی جعلی",
    pointStory: "نمودار داستان خطر",
    pointCard: "کارت قابل اشتراک برای خانواده",
    pointCompare: "مقایسه دو نسخه",
    tabAnalyze: "تحلیل یک APK",
    tabCompare: "مقایسه دو نسخه",
    dropTitle: "APK را اینجا رها کنید",
    dropSub: "یا کلیک کنید و فایل را انتخاب کنید · در حافظه تحلیل می‌شود و ذخیره نمی‌شود",
    dropOld: "نسخه قدیمی",
    dropNew: "نسخه جدید",
    dropSubShort: "رها کنید یا کلیک کنید",
    compareBtn: "مقایسه نسخه‌ها",
    footer: "فقط تحلیل ایستا. امتیاز پایین تضمین امنیت نیست و امتیاز بالا اثبات بدافزار بودن نیست.",
    analyzing: "در حال تحلیل محلی…",
    comparing: "در حال مقایسه محلی…",
    riskScore: "امتیاز خطر",
    stories: "داستان‌های خطر",
    why: "چرا این حکم",
    permissions: "مجوزها",
    permission: "مجوز",
    risk: "خطر",
    meaning: "یعنی چه",
    identity: "هویت برنامه",
    signing: "امضا",
    network: "نقطه‌های شبکه در کد",
    trackers: "SDKهای ردیاب و تبلیغاتی",
    components: "اجزا",
    none: "چیزی پیدا نشد",
    package: "پکیج", version: "نسخه", androidApi: "API اندروید",
    file: "فایل", schemes: "طرح‌ها", signer: "امضاکننده",
    fingerprint: "اثر انگشت SHA-256", validUntil: "اعتبار تا",
    downloadReport: "دانلود گزارش کامل",
    downloadCard: "دانلود کارت خانواده (HTML)",
    downloadPng: "دانلود تصویر کارت (PNG)",
    aiExplain: "توضیح هوش مصنوعی",
    aiWorking: "در حال پرسیدن از هوش مصنوعی…",
    exported: "صادرشده",
    services: "سرویس", receivers: "گیرنده",
    activities: "اکتیویتی", providers: "ارائه‌دهنده",
    scoreDelta: "تغییر امتیاز خطر",
    permsAdded: "مجوزهای اضافه‌شده",
    permsRemoved: "مجوزهای حذف‌شده",
    findingsAdded: "یافته‌های خطر تازه",
    findingsResolved: "یافته‌های برطرف‌شده",
    domainsAdded: "دامنه‌های تازه",
    trackersAdded: "SDK ردیاب تازه",
    sameSigner: "امضاکننده یکسان",
    yes: "بله", no: "نه", unknown: "نامشخص",
    checkedWith: "بررسی‌شده با ApkVerdict — بدون نصب",
    simple: "ساده", expert: "تخصصی",
    simpleSub: "برای همه", expertSub: "جزئیات فنی کامل",
    topReasons: "سه نکته‌ای که از همه مهم‌ترند",
    reason: "دلیل",
    whatNext: "حالا چه کار کنید",
    nextHigh: ["این فایل را نصب نکنید.", "حذفش کنید و به کسی که فرستاده هشدار بدهید.", "برنامه واقعی را فقط از صفحه رسمی فروشگاه بگیرید."],
    nextSuspicious: ["قبل از نصب صبر کنید.", "بررسی کنید فایل را چه کسی فرستاده و برنامه رسمی است یا نه.", "اگر پیامک، دسترسی‌پذیری یا نمایش روی برنامه‌ها خواست، رد کنید."],
    nextLow: ["نشانه خطر جدی پیدا نشد.", "با این حال فقط از منبع مطمئن نصب کنید.", "هنگام اولین اجرا به مجوزهایی که می‌خواهد دقت کنید."],
    fakeWarning: "هشدار برنامه جعلی",
    familyCard: "این حکم را برای خانواده بفرستید",
    familyCardSub: "یک کارت روشن که می‌گوید نصب کنید یا نکنید — و چرا.",
    statFindings: "یافته خطر", statPerms: "مجوز پرخطر",
    statDomains: "دامنه در کد", statTrackers: "SDK ردیاب",
    indicators: "نشانه‌های کد", nativeLibs: "کتابخانه‌های بومی",
    flags: "پرچم‌های مانیفست", rawJson: "JSON خام تحلیل",
    downloadJson: "دانلود JSON", allFindings: "همه یافته‌ها",
    componentList: "فهرست اجزا", urls: "نشانی‌های داخل کد",
    noStories: "الگوی داستان خطری در این فایل پیدا نشد.",
    verdictFor: "حکم برای",
    errorPrefix: "این فایل تحلیل نشد",
  },
};

let lang = "en";
let lastFile = null;
let lastResult = null;
let aiConfigured = false;
let resultMode = "simple";
const compareFiles = { old: null, new: null };

const $ = (id) => document.getElementById(id);
const t = (key) => I18N[lang][key] || key;
const esc = (value) =>
  String(value ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
const faDigits = (value) =>
  lang === "fa"
    ? String(value).replace(/\d/g, (d) => "۰۱۲۳۴۵۶۷۸۹"[d])
    : String(value);

function applyLanguage() {
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    el.textContent = t(el.dataset.i18n);
  });
  $("langToggle").textContent = lang === "en" ? "فارسی" : "English";
  if (lastResult) renderResult(lastResult, false);
}

$("langToggle").addEventListener("click", () => {
  lang = lang === "en" ? "fa" : "en";
  applyLanguage();
});

function setStatus(html, isError = false) {
  const status = $("status");
  status.hidden = !html;
  status.className = "status" + (isError ? " error" : "");
  status.innerHTML = html;
}

function busy(message) {
  setStatus(`<span class="spinner"></span><span>${esc(message)}</span>`);
}

async function postForm(path, form) {
  const response = await fetch(path, { method: "POST", body: form });
  const contentType = response.headers.get("Content-Type") || "";
  if (!response.ok) {
    let message = t("errorPrefix");
    try {
      const payload = await response.json();
      if (payload.error) message = payload.error[lang] || payload.error.en;
    } catch (_) { /* keep default */ }
    throw new Error(message);
  }
  return contentType.includes("application/json")
    ? response.json()
    : response.text();
}

async function analyze(file) {
  lastFile = file;
  busy(t("analyzing"));
  $("result").hidden = true;
  const form = new FormData();
  form.append("apk", file);
  try {
    lastResult = await postForm("/api/analyze", form);
    setStatus("");
    renderResult(lastResult);
  } catch (error) {
    setStatus(esc(error.message), true);
  }
}

function wireDrop(zoneId, inputId, onFile) {
  const zone = $(zoneId);
  const input = $(inputId);
  zone.addEventListener("click", () => input.click());
  zone.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") input.click();
  });
  input.addEventListener("change", () => {
    if (input.files[0]) onFile(input.files[0], zone);
  });
  ["dragenter", "dragover"].forEach((name) =>
    zone.addEventListener(name, (event) => {
      event.preventDefault();
      zone.classList.add("dragging");
    })
  );
  ["dragleave", "drop"].forEach((name) =>
    zone.addEventListener(name, (event) => {
      event.preventDefault();
      zone.classList.remove("dragging");
    })
  );
  zone.addEventListener("drop", (event) => {
    const file = event.dataTransfer.files[0];
    if (file) onFile(file, zone);
  });
}

wireDrop("dropZone", "fileInput", (file) => analyze(file));
for (const side of ["old", "new"]) {
  wireDrop(
    side === "old" ? "dropOld" : "dropNew",
    side === "old" ? "fileOld" : "fileNew",
    (file, zone) => {
      compareFiles[side] = file;
      zone.querySelector(".file-name").textContent = file.name;
      $("compareBtn").disabled = !(compareFiles.old && compareFiles.new);
    }
  );
}

$("tabAnalyze").addEventListener("click", () => switchTab(true));
$("tabCompare").addEventListener("click", () => switchTab(false));
function switchTab(analyzeTab) {
  $("tabAnalyze").classList.toggle("active", analyzeTab);
  $("tabCompare").classList.toggle("active", !analyzeTab);
  $("panelAnalyze").hidden = !analyzeTab;
  $("panelCompare").hidden = analyzeTab;
}

$("compareBtn").addEventListener("click", async () => {
  busy(t("comparing"));
  const form = new FormData();
  form.append("old", compareFiles.old);
  form.append("new", compareFiles.new);
  try {
    const result = await postForm("/api/compare", form);
    setStatus("");
    renderCompare(result);
  } catch (error) {
    setStatus(esc(error.message), true);
  }
});

function pills(items, cls = "") {
  if (!items.length) return `<span class="muted">${t("none")}</span>`;
  return items.map((item) => `<span class="pill ${cls}">${esc(item)}</span>`).join("");
}

function renderCompare(result) {
  const delta = result.score_delta;
  const deltaText = (delta > 0 ? "+" : "") + faDigits(delta);
  const signer = result.same_signer === null
    ? t("unknown")
    : result.same_signer ? t("yes") : t("no");
  const warnings = result.warnings
    .map((w) => `<div class="warning">${esc(w[lang])}</div>`)
    .join("");
  $("compareResult").innerHTML = `
    ${warnings}
    <div class="panel" style="margin-top:20px">
      <div class="kv">
        <dt>${t("version")}</dt>
        <dd>${esc(result.old.version_name)} (${faDigits(result.old.score)}/100)
            → ${esc(result.new.version_name)} (${faDigits(result.new.score)}/100)</dd>
        <dt>${t("scoreDelta")}</dt><dd><strong>${deltaText}</strong></dd>
        <dt>${t("sameSigner")}</dt><dd>${signer}</dd>
      </div>
      <h3 style="margin-top:20px">${t("permsAdded")}</h3>
      <p>${pills(result.permissions_added.map((p) => p.split(".").pop()), "added")}</p>
      <h3>${t("permsRemoved")}</h3>
      <p>${pills(result.permissions_removed.map((p) => p.split(".").pop()), "removed")}</p>
      <h3>${t("findingsAdded")}</h3><p>${pills(result.findings_added, "added")}</p>
      <h3>${t("findingsResolved")}</h3><p>${pills(result.findings_resolved, "removed")}</p>
      <h3>${t("domainsAdded")}</h3><p>${pills(result.domains_added)}</p>
      <h3>${t("trackersAdded")}</h3><p>${pills(result.trackers_added)}</p>
    </div>`;
}

const ICONS = {
  shield: '<path d="M12 3l7 3v5c0 4.6-3 7.6-7 9-4-1.4-7-4.4-7-9V6z"/><path d="m9 11.5 2.2 2.2L15.5 9.5"/>',
  alert: '<path d="M12 4 2.8 20h18.4z"/><path d="M12 10v4.5"/><circle cx="12" cy="17.2" r=".4" fill="currentColor"/>',
  check: '<circle cx="12" cy="12" r="9"/><path d="m8.5 12.2 2.4 2.4 4.6-5"/>',
  eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
  wrench: '<path d="M14.5 6.5a4 4 0 0 1 5.3-3.8l-3 3 1.2 2.8 3-1.2a4 4 0 0 1-5 4.2L8 20a2.1 2.1 0 0 1-3-3l8.2-8.2a4 4 0 0 1 1.3-2.3z"/>',
  share: '<circle cx="6" cy="12" r="2.5"/><circle cx="17.5" cy="5.5" r="2.5"/><circle cx="17.5" cy="18.5" r="2.5"/><path d="m8.2 10.8 7-4M8.2 13.2l7 4"/>',
  download: '<path d="M12 4v11m0 0 4-4m-4 4-4-4"/><path d="M4 19h16"/>',
  lock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
  key: '<circle cx="8" cy="15" r="4.5"/><path d="m11.2 11.8 8-8M16 6l3 3M13.5 8.5l2.5 2.5"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.7 2.6 4 5.7 4 9s-1.3 6.4-4 9c-2.7-2.6-4-5.7-4-9s1.3-6.4 4-9z"/>',
  list: '<path d="M8 6h13M8 12h13M8 18h13"/><circle cx="4" cy="6" r=".5" fill="currentColor"/><circle cx="4" cy="12" r=".5" fill="currentColor"/><circle cx="4" cy="18" r=".5" fill="currentColor"/>',
  code: '<path d="m8 7-5 5 5 5M16 7l5 5-5 5"/>',
  box: '<path d="M12 3 21 7.5v9L12 21l-9-4.5v-9z"/><path d="M3 7.5 12 12l9-4.5M12 12v9"/>',
  flag: '<path d="M5 21V4"/><path d="M5 4h13l-2.5 4L18 12H5"/>',
};

function icon(name, cls = "") {
  return `<svg class="ic ${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ""}</svg>`;
}

function gaugeSvg(score, band) {
  const radius = 84;
  const arc = Math.PI * radius;
  const filled = (Math.max(0, Math.min(100, score)) / 100) * arc;
  return `
  <svg class="rv-gauge" viewBox="0 0 200 118" role="img" aria-label="${t("riskScore")} ${score}/100">
    <path class="rv-gauge-track" d="M16 104 A84 84 0 0 1 184 104"/>
    <path class="rv-gauge-fill ${band}" d="M16 104 A84 84 0 0 1 184 104"
      stroke-dasharray="${filled.toFixed(1)} ${arc.toFixed(1)}"/>
    <text class="rv-gauge-score" x="100" y="88" text-anchor="middle">${faDigits(score)}</text>
    <text class="rv-gauge-max" x="100" y="110" text-anchor="middle">/ 100 · ${t("riskScore")}</text>
  </svg>`;
}

function fakeFinding(data) {
  return data.findings.find((f) => f.id === "fake-app") || null;
}

function simpleView(data) {
  const band = data.verdict.band;
  const fake = fakeFinding(data);
  const reasons = data.findings.filter((f) => f.severity !== "info").slice(0, 3);
  const reasonRows = reasons.length
    ? reasons.map((finding, i) => `
      <li class="rv-reason">
        <span class="rv-reason-num">${faDigits(String(i + 1).padStart(2, "0"))}</span>
        <div>
          <h3>${esc(finding.title[lang])}</h3>
          <p>${esc(finding.detail[lang])}</p>
        </div>
        <span class="sev ${finding.severity}">${finding.severity.toUpperCase()}</span>
      </li>`).join("")
    : `<li class="rv-reason"><span class="rv-reason-num">${icon("check")}</span>
        <div><h3>${esc(data.verdict.subtitle[lang])}</h3></div></li>`;

  const stories = data.stories.length
    ? data.stories.map((story) => `
      <article class="rv-story">
        <ol class="rv-rail">
          ${story.steps[lang].map((step, i, arr) => `
            <li class="rv-node${i === arr.length - 1 ? " final" : ""}">
              <span class="rv-node-dot">${faDigits(i + 1)}</span>
              <span class="rv-node-text">${esc(step)}</span>
            </li>`).join("")}
        </ol>
        <p class="rv-story-caption">${icon("alert")} ${esc(story.caption[lang])}</p>
      </article>`).join("")
    : `<p class="rv-empty">${icon("shield")} ${t("noStories")}</p>`;

  const nextItems = t(band === "high" ? "nextHigh" : band === "suspicious" ? "nextSuspicious" : "nextLow");
  const label = data.app.label || data.app.package;

  return `
  <div class="rv-simple">
    ${fake ? `
    <div class="rv-fake" role="alert">
      ${icon("alert", "rv-fake-ic")}
      <div>
        <strong>${t("fakeWarning")}</strong>
        <p>${esc(fake.detail[lang])}</p>
      </div>
    </div>` : ""}

    <section class="rv-block">
      <h2 class="rv-h2">${t("topReasons")}</h2>
      <ol class="rv-reasons">${reasonRows}</ol>
    </section>

    <section class="rv-block rv-story-block">
      <h2 class="rv-h2">${t("stories")}</h2>
      ${stories}
    </section>

    <div class="rv-simple-grid">
      <section class="rv-next">
        <h2 class="rv-h2">${t("whatNext")}</h2>
        <ol>
          ${nextItems.map((item) => `<li>${icon("check")}<span>${esc(item)}</span></li>`).join("")}
        </ol>
      </section>
      <section class="rv-family ${band}">
        <div class="rv-family-head">${icon("share")}<h2>${t("familyCard")}</h2></div>
        <p>${t("familyCardSub")}</p>
        <div class="rv-family-preview">
          <span class="rv-family-brand">APKVERDICT</span>
          <strong>${esc(data.verdict.title[lang])}</strong>
          <span class="muted">${esc(label)} · ${faDigits(data.verdict.score)}/100</span>
        </div>
        <div class="rv-family-actions">
          <button class="btn primary" id="btnPng" type="button">${icon("download")} ${t("downloadPng")}</button>
          <button class="btn" id="btnCard" type="button">${t("downloadCard")}</button>
        </div>
      </section>
    </div>
  </div>`;
}

function expertView(data) {
  const app = data.app;
  const certs = (data.signing.certificates || []).map((cert) => `
    <dt>${t("signer")}</dt><dd>${esc(cert.subject)}</dd>
    <dt>${t("fingerprint")}</dt><dd class="mono">${esc(cert.sha256)}</dd>
    <dt>${t("validUntil")}</dt><dd>${esc(cert.not_after)}</dd>`).join("");
  const counts = {};
  for (const component of data.components) {
    counts[component.kind] = (counts[component.kind] || 0) + 1;
  }
  const exportedCount = data.components.filter((c) => c.exported).length;
  const componentSummary = [
    `${faDigits(counts.activity || 0)} ${t("activities")}`,
    `${faDigits(counts.service || 0)} ${t("services")}`,
    `${faDigits(counts.receiver || 0)} ${t("receivers")}`,
    `${faDigits(counts.provider || 0)} ${t("providers")}`,
    `${faDigits(exportedCount)} ${t("exported")}`,
  ].join(" · ");

  const findings = data.findings.map((finding) => `
    <div class="finding">
      <div class="finding-head">
        <span class="sev ${finding.severity}">${finding.severity.toUpperCase()}</span>
        <strong>${esc(finding.title[lang])}</strong>
        <span class="mono muted">${esc(finding.id)}</span>
      </div>
      <p>${esc(finding.detail[lang])}</p>
      ${finding.evidence.length
        ? `<div class="evidence mono muted">${finding.evidence.map(esc).join(" · ")}</div>`
        : ""}
    </div>`).join("");

  const permRows = data.permissions.map((perm) => `
    <tr>
      <td class="mono">${esc(perm.short)}</td>
      <td class="risk ${perm.risk}">${esc(perm.risk)}</td>
      <td>${esc(perm.plain[lang])}</td>
    </tr>`).join("");

  const componentRows = data.components.map((c) => `
    <tr><td>${esc(c.kind)}</td><td class="mono">${esc(c.name)}</td>
    <td>${c.exported ? t("exported") : "—"}</td>
    <td class="mono">${esc(c.permission || "")}</td></tr>`).join("");

  const indicatorRows = (data.indicators || []).map((ind) => `
    <tr><td>${esc(ind.title ? ind.title[lang] : ind.id || "")}</td>
    <td class="mono">${esc(ind.id || "")} · ${faDigits(ind.hits ?? "")}</td></tr>`).join("");

  const nativeRows = (data.native_libraries || []).map((lib) => `
    <tr><td class="mono">${esc(lib.name || lib.path || "")}</td>
    <td>${esc(lib.abi || "")}</td></tr>`).join("");

  const flagRows = Object.entries(data.flags || {}).map(([key, value]) => `
    <tr><td class="mono">${esc(key)}</td><td>${esc(String(value))}</td></tr>`).join("");

  const section = (iconName, title, body) => `
    <section class="rv-xsection">
      <h2 class="rv-xh2">${icon(iconName)} ${title}</h2>
      ${body}
    </section>`;

  return `
  <div class="rv-expert">
    <div class="grid">
      ${section("box", t("identity"), `
        <dl class="kv">
          <dt>${t("file")}</dt><dd class="mono">${esc(data.file.name)}</dd>
          <dt>SHA-256</dt><dd class="mono">${esc(data.file.sha256)}</dd>
          <dt>${t("package")}</dt><dd class="mono">${esc(app.package)}</dd>
          <dt>${t("version")}</dt><dd>${esc(app.version_name)} (${faDigits(app.version_code ?? "?")})</dd>
          <dt>${t("androidApi")}</dt><dd>min ${faDigits(app.min_sdk ?? "?")} · target ${faDigits(app.target_sdk ?? "?")}</dd>
          <dt>${t("components")}</dt><dd>${componentSummary}</dd>
        </dl>`)}
      ${section("key", t("signing"), `
        <dl class="kv">
          <dt>${t("schemes")}</dt><dd>${esc((data.signing.schemes || []).join(", ") || t("none"))}</dd>
          ${certs}
        </dl>`)}
    </div>

    ${section("alert", t("allFindings"), findings || `<p class="muted">${t("none")}</p>`)}

    ${section("lock", t("permissions"), `
      <div class="rv-tablewrap"><table>
        <thead><tr><th>${t("permission")}</th><th>${t("risk")}</th><th>${t("meaning")}</th></tr></thead>
        <tbody>${permRows || `<tr><td colspan="3" class="muted">${t("none")}</td></tr>`}</tbody>
      </table></div>`)}

    ${section("list", t("componentList"), `
      <div class="rv-tablewrap"><table>
        <thead><tr><th>kind</th><th>name</th><th>${t("exported")}</th><th>${t("permission")}</th></tr></thead>
        <tbody>${componentRows || `<tr><td colspan="4" class="muted">${t("none")}</td></tr>`}</tbody>
      </table></div>`)}

    ${section("globe", t("network"), `
      <p>${pills(data.network.domains)}</p>
      ${data.network.ips.length ? `<p>${pills(data.network.ips, "added")}</p>` : ""}
      ${(data.network.urls || []).length
        ? `<h3 class="rv-xh3">${t("urls")}</h3><p>${pills(data.network.urls)}</p>` : ""}
      <h3 class="rv-xh3">${t("trackers")}</h3>
      <p>${pills(data.trackers.map((tracker) => tracker.name))}</p>`)}

    ${indicatorRows ? section("code", t("indicators"), `
      <div class="rv-tablewrap"><table><tbody>${indicatorRows}</tbody></table></div>`) : ""}
    ${nativeRows ? section("box", t("nativeLibs"), `
      <div class="rv-tablewrap"><table><tbody>${nativeRows}</tbody></table></div>`) : ""}
    ${flagRows ? section("flag", t("flags"), `
      <div class="rv-tablewrap"><table><tbody>${flagRows}</tbody></table></div>`) : ""}

    ${section("code", t("rawJson"), `
      <div class="actions">
        <button class="btn" id="btnJson" type="button">${icon("download")} ${t("downloadJson")}</button>
        <button class="btn" id="btnReport" type="button">${icon("download")} ${t("downloadReport")}</button>
        ${aiConfigured ? `<button class="btn" id="btnAi" type="button">${t("aiExplain")}</button>` : ""}
      </div>
      <div id="aiText"></div>
      <details class="rv-raw"><summary>${t("rawJson")}</summary>
        <pre class="mono">${esc(JSON.stringify(data, null, 2))}</pre>
      </details>`)}
  </div>`;
}

function renderResult(data, scroll = true) {
  const verdict = data.verdict;
  const app = data.app;
  const label = app.label || app.package;
  const riskyPerms = data.permissions.filter(
    (p) => ["critical", "high"].includes(p.risk)
  ).length;
  const dangerFindings = data.findings.filter((f) => f.severity !== "info").length;
  const stats = [
    [dangerFindings, t("statFindings")],
    [riskyPerms, t("statPerms")],
    [data.network.domains.length, t("statDomains")],
    [data.trackers.length, t("statTrackers")],
  ];

  $("result").innerHTML = `
    <div class="rv-stage ${verdict.band}">
      <div class="rv-stage-main">
        <p class="rv-eyebrow">${t("verdictFor")} · ${esc(label)}
          <span class="mono">${esc(app.package)}</span>
          ${app.version_name ? `<span>v${esc(app.version_name)}</span>` : ""}</p>
        <h2 class="rv-verdict">${esc(verdict.title[lang])}</h2>
        <p class="rv-subtitle">${esc(verdict.subtitle[lang])}</p>
        <dl class="rv-stats">
          ${stats.map(([num, name]) => `
            <div><dt>${faDigits(num)}</dt><dd>${name}</dd></div>`).join("")}
        </dl>
      </div>
      <div class="rv-stage-gauge">${gaugeSvg(verdict.score, verdict.band)}</div>
    </div>

    <div class="rv-mode" role="tablist" aria-label="result mode">
      <button type="button" role="tab" data-mode="simple"
        class="${resultMode === "simple" ? "active" : ""}" aria-selected="${resultMode === "simple"}">
        ${icon("eye")}<span><strong>${t("simple")}</strong><small>${t("simpleSub")}</small></span>
      </button>
      <button type="button" role="tab" data-mode="expert"
        class="${resultMode === "expert" ? "active" : ""}" aria-selected="${resultMode === "expert"}">
        ${icon("wrench")}<span><strong>${t("expert")}</strong><small>${t("expertSub")}</small></span>
      </button>
    </div>

    <div class="rv-body">
      ${resultMode === "simple" ? simpleView(data) : expertView(data)}
    </div>`;
  $("result").hidden = false;

  document.querySelectorAll(".rv-mode button").forEach((button) => {
    button.addEventListener("click", () => {
      resultMode = button.dataset.mode;
      renderResult(data, false);
    });
  });
  const bind = (id, handler) => {
    const el = $(id);
    if (el) el.addEventListener("click", handler);
  };
  bind("btnReport", () => download("/api/report", "apkverdict-report.html"));
  bind("btnCard", () => download("/api/card", "apkverdict-card.html"));
  bind("btnPng", downloadPng);
  bind("btnAi", explainWithAi);
  bind("btnJson", () => {
    const url = URL.createObjectURL(new Blob(
      [JSON.stringify(data, null, 2)], { type: "application/json" }
    ));
    const link = document.createElement("a");
    link.href = url;
    link.download = "apkverdict-analysis.json";
    link.click();
    URL.revokeObjectURL(url);
  });
  if (scroll) $("result").scrollIntoView({ behavior: "smooth", block: "start" });
}

async function download(path, filename) {
  if (!lastFile) return;
  const form = new FormData();
  form.append("apk", lastFile);
  form.append("lang", lang);
  try {
    const html = await postForm(path, form);
    const url = URL.createObjectURL(new Blob([html], { type: "text/html" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    link.click();
    URL.revokeObjectURL(url);
  } catch (error) {
    setStatus(esc(error.message), true);
  }
}

function downloadPng() {
  if (!lastResult) return;
  const data = lastResult;
  const canvas = document.createElement("canvas");
  canvas.width = 1080;
  canvas.height = 1080;
  const ctx = canvas.getContext("2d");
  const rtl = lang === "fa";
  const color = { high: "#FF5A4E", suspicious: "#FFB224", low: "#3ECF8E" }[data.verdict.band];
  ctx.fillStyle = "#0B0E11";
  ctx.fillRect(0, 0, 1080, 1080);
  ctx.fillStyle = color;
  ctx.fillRect(0, 0, 1080, 18);
  ctx.textAlign = rtl ? "right" : "left";
  const x = rtl ? 1000 : 80;
  ctx.fillStyle = "#FFB224";
  ctx.font = "800 40px Vazirmatn, system-ui, sans-serif";
  ctx.fillText("APKVERDICT", x, 130);
  ctx.fillStyle = color;
  ctx.font = "800 92px Vazirmatn, system-ui, sans-serif";
  wrapText(ctx, data.verdict.title[lang], x, 270, 920, 110, 2);
  ctx.fillStyle = "#E8EDF1";
  ctx.font = "600 44px Vazirmatn, system-ui, sans-serif";
  wrapText(ctx, data.app.label || data.app.package, x, 520, 920, 56, 2);
  ctx.fillStyle = "#9AA7B4";
  ctx.font = "400 36px ui-monospace, monospace";
  ctx.fillText(data.app.package, x, 600);
  ctx.fillStyle = "#E8EDF1";
  ctx.font = "400 40px Vazirmatn, system-ui, sans-serif";
  let y = 700;
  for (const finding of data.findings.filter((f) => f.severity !== "info").slice(0, 3)) {
    y = wrapText(ctx, "• " + finding.title[lang], x, y, 920, 54, 2) + 18;
  }
  ctx.fillStyle = "#9AA7B4";
  ctx.font = "400 34px Vazirmatn, system-ui, sans-serif";
  ctx.fillText(`${t("riskScore")}: ${faDigits(data.verdict.score)}/100`, x, 990);
  ctx.fillText(t("checkedWith"), x, 1040);
  const link = document.createElement("a");
  link.href = canvas.toDataURL("image/png");
  link.download = "apkverdict-card.png";
  link.click();
}

function wrapText(ctx, text, x, y, maxWidth, lineHeight, maxLines) {
  const words = String(text).split(/\s+/);
  let line = "";
  let lines = 0;
  for (const word of words) {
    const test = line ? line + " " + word : word;
    if (ctx.measureText(test).width > maxWidth && line) {
      ctx.fillText(line, x, y);
      y += lineHeight;
      lines += 1;
      if (lines >= maxLines) return y;
      line = word;
    } else {
      line = test;
    }
  }
  if (line) {
    ctx.fillText(line, x, y);
    y += lineHeight;
  }
  return y;
}

async function explainWithAi() {
  if (!lastFile) return;
  const box = $("aiText");
  box.innerHTML = `<p class="muted">${t("aiWorking")}</p>`;
  const form = new FormData();
  form.append("apk", lastFile);
  form.append("lang", lang);
  try {
    const result = await postForm("/api/explain", form);
    box.innerHTML = `<div class="panel" style="margin-top:16px">${esc(result.text)}</div>`;
  } catch (error) {
    box.innerHTML = `<p class="muted">${esc(error.message)}</p>`;
  }
}

fetch("/api/health")
  .then((response) => response.json())
  .then((health) => { aiConfigured = Boolean(health.ai_configured); })
  .catch(() => { aiConfigured = false; });

applyLanguage();
