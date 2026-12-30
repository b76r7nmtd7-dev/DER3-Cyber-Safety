const API = "https://der3-cyber-safety.bilalali3262.workers.dev";
const $ = id => document.getElementById(id);
const TIMEOUT = 25000;
const RISK = { low: "خطر منخفض", medium: "خطر متوسط", high: "خطر مرتفع", unknown: "غير محدد" };
const CATS = {
  phishing: "تصيّد", otp_theft: "سرقة رمز التحقق", fake_prize: "جائزة وهمية",
  payment_fraud: "احتيال مالي", blackmail: "ابتزاز", impersonation: "انتحال جهة",
  suspicious_link: "رابط مشبوه", none: "لا يوجد نمط واضح"
};
const CONF = { low: "ثقة منخفضة", medium: "ثقة متوسطة", high: "ثقة عالية" };
const ENGINES = {
  "gemini+rules": "تحليل بالذكاء الاصطناعي والقواعد", "rules": "تحليل بالقواعد",
  "rules-fallback": "تحليل بالقواعد (تعذّر الذكاء الاصطناعي)", "rules+reputation": "فحص شكلي مع سمعة النطاق"
};
const EXAMPLES = [
  "عزيزي العميل، تم إيقاف حسابك البنكي. اضغط على الرابط http://alrajhi-verify.xyz/login وأدخل رمز التحقق خلال 10 دقائق لتفادي الإغلاق.",
  "مبروك! فزت بجائزة 50,000 ريال. حوّل رسوم استلام 300 ريال الآن عبر الرابط https://bit.ly/prize-sa",
  "تنبيه من البنك: لا تشارك كلمة المرور أو رمز التحقق مع أي شخص، ولن نطلبها منك عبر الهاتف أو الرسائل."
];

async function checkStatus() {
  const dot = $("dot"), box = $("status");
  try {
    const r = await fetch(API + "/status", { signal: AbortSignal.timeout(8000) });
    const d = await r.json();
    if (d.status !== "online") throw 0;
    dot.className = "dot " + (d.ai ? "on" : "part");
    box.textContent = (d.ai ? "متصل · الذكاء الاصطناعي مفعّل" : "متصل · تحليل بالقواعد") + (d.reputation ? " · فحص السمعة مفعّل" : "");
  } catch {
    dot.className = "dot off";
    box.textContent = "تعذّر الاتصال بالمحرك";
  }
}

$("message").addEventListener("input", e => { $("counter").textContent = e.target.value.length + " / 6000"; });
$("message").addEventListener("keydown", e => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") run("message"); });
$("url").addEventListener("keydown", e => { if (e.key === "Enter") run("url"); });
$("site-url").addEventListener("keydown", e => { if (e.key === "Enter") run("site"); });
document.querySelectorAll("[data-ex]").forEach(b => b.addEventListener("click", () => {
  $("message").value = EXAMPLES[+b.dataset.ex];
  $("message").dispatchEvent(new Event("input")); $("message").focus();
}));
$("clear-message").addEventListener("click", () => { $("message").value = ""; $("message").dispatchEvent(new Event("input")); $("result").hidden = true; $("site-result").hidden = true; $("err").hidden = true; });
$("clear-url").addEventListener("click", () => { $("url").value = ""; $("result").hidden = true; $("site-result").hidden = true; $("err").hidden = true; });
$("go-message").addEventListener("click", () => run("message"));
$("go-url").addEventListener("click", () => run("url"));
$("go-site").addEventListener("click", () => run("site"));
$("site-url").addEventListener("input", () => { $("site-result").hidden = true; });

function showError(msg) {
  const e = $("err");
  e.textContent = msg;
  e.hidden = false;
  $("result").hidden = true;
  $("site-result").hidden = true;
}

async function run(kind) {
  const btn = $(kind === "message" ? "go-message" : kind === "url" ? "go-url" : "go-site");
  const idle = btn.textContent;
  let path, payload;

  if (kind === "message") {
    const text = $("message").value.trim();
    if (!text) return showError("أدخل نص الرسالة أولًا.");
    path = "/api/analyze"; payload = { text };
  } else if (kind === "url") {
    const url = $("url").value.trim();
    if (!url) return showError("أدخل الرابط أولًا.");
    path = "/api/analyze-url"; payload = { url };
  } else {
    const url = $("site-url").value.trim();
    if (!url) return showError("أدخل رابط موقعك أولًا.");
    path = "/api/check-site"; payload = { url };
  }

  btn.disabled = true; btn.textContent = "جارٍ الفحص…";
  $("err").hidden = true; $("result").hidden = true; $("site-result").hidden = true;

  try {
    const res = await fetch(API + path, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload), signal: AbortSignal.timeout(TIMEOUT)
    });
    const data = await res.json().catch(() => null);
    if (!res.ok || !data || !data.success) {
      throw new Error(typeof data?.error === "string" ? data.error : "تعذّر إتمام الفحص. حاول مرة أخرى.");
    }
    if (kind === "site") renderSite(data.check); else render(data.analysis);
  } catch (e) {
    showError(e.name === "TimeoutError" ? "استغرق الفحص وقتًا أطول من المعتاد. حاول مرة أخرى." :
              e instanceof TypeError ? "تعذّر الوصول إلى الخدمة. تحقق من اتصالك بالإنترنت." : e.message);
  } finally {
    btn.disabled = false; btn.textContent = idle;
  }
}

function renderSite(check) {
  $("result").hidden = true;
  $("site-title").textContent = "مؤشرات إعداد " + check.host;
  $("site-summary").textContent = check.summary;
  const list = $("site-checks");
  list.replaceChildren();
  const labels = { ok: "موجود", missing: "غير موجود", info: "معلومة" };
  (check.checks || []).forEach(item => {
    const li = document.createElement("li");
    li.className = item.status;
    const title = document.createElement("b");
    title.textContent = (labels[item.status] || "معلومة") + " · " + item.label;
    const detail = document.createElement("span");
    detail.textContent = item.detail;
    li.append(title, detail);
    list.appendChild(li);
  });
  if (Number.isFinite(check.score)) $("site-title").textContent += ": " + check.score + " من 100";
  (check.checks || []).forEach((item, i) => {
    if (!item.fix || !list.children[i]) return;
    const d = document.createElement("details"), s = document.createElement("summary"), p = document.createElement("span");
    s.textContent = "طريقة الإصلاح"; p.textContent = item.fix; p.dir = "auto";
    d.append(s, p); list.children[i].appendChild(d);
  });
  $("site-result").hidden = false;
  $("site-result").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion:reduce)").matches ? "auto" : "smooth", block: "nearest" });
}

function render(a) {
  const risk = RISK[a.risk] ? a.risk : "unknown";
  const known = risk !== "unknown";
  const score = Math.max(0, Math.min(100, Math.round(Number(a.score) || 0)));
  const box = $("result");
  box.className = "result res " + risk;
  $("risk").textContent = RISK[risk];
  $("score").textContent = known ? score : "—";
  $("fill").style.strokeDashoffset = known ? 263.9 * (1 - score / 100) : 263.9;
  const parts = [];
  if (a.category && CATS[a.category]) parts.push(CATS[a.category]);
  if (a.confidence && CONF[a.confidence]) parts.push(CONF[a.confidence]);
  $("meta").textContent = parts.join(" · ");
  $("summary").textContent = a.summary || "";
  $("advice").textContent = a.advice || "توخَّ الحذر وتحقق من المصدر عبر قناة رسمية.";

  const ul = $("reasons"); ul.replaceChildren();
  (a.reasons || []).forEach(r => {
    const li = document.createElement("li");
    li.textContent = r;
    ul.appendChild(li);
  });

  const links = Array.isArray(a.links) ? a.links : [];
  $("linksBox").hidden = !links.length;
  const lu = $("links"); lu.replaceChildren();
  links.forEach(l => {
    const li = document.createElement("li");
    li.textContent = l.host;
    const t = document.createElement("span"); t.className = "tag"; t.textContent = RISK[l.risk] || "";
    li.appendChild(t); lu.appendChild(li);
  });

  const repNote = a.reputation && a.reputation !== "checked" ? " · فحص السمعة الخارجية لم يكتمل" : "";
  $("engine").textContent = (ENGINES[a.engine] || "") + repNote + (a.cached ? " · نتيجة محفوظة مؤقتًا" : "");
  $("site-result").hidden = true;
  // لا نضع في المشاركة نص الرسالة ولا الأسباب، فقد تحتوي بيانات خاصة
  const share = $("share");
  share.hidden = risk !== "high" && risk !== "medium";
  const text = ["تحذير من دِرع: فحصتُ محتوى مشبوهًا، والنتيجة " + RISK[risk] + ".",
    a.category && a.category !== "none" && CATS[a.category] ? "النوع: " + CATS[a.category] : "",
    "لا تشارك رموز التحقق، وتحقق من الجهة عبر قناتها الرسمية.",
    "افحص رسائلك: " + location.origin].filter(Boolean).join("\n");
  share.href = "https://wa.me/?text=" + encodeURIComponent(text);
  box.hidden = false;
  box.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion:reduce)").matches ? "auto" : "smooth", block: "nearest" });
}

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("sw.js");
}

checkStatus();
const QUIZ = [
  ["مبروك! ربحت هاتفًا. ادفع رسوم التوصيل خلال ساعة.", 1, "جائزة لم تشارك فيها، ورسوم، ومهلة قصيرة."],
  ["موعدنا غدًا الساعة 5، هل يناسبك؟", 0, "لا تطلب مالًا ولا بيانات ولا تضغط عليك."],
  ["أنا موظف البنك، أرسل لي الرمز الذي وصلك الآن.", 1, "لا يطلب البنك رمز التحقق منك."],
  ["رمز التحقق الخاص بك 4821. لا تشاركه مع أحد.", 0, "صيغتها معتادة ولا تطلب منك شيئًا. وإن لم تطلب الرمز، فراجع حسابك."]
];
let qi = 0, qs = 0;
const answers = document.querySelectorAll(".quiz [data-a]");
function quiz() {
  $("qn").textContent = `السؤال ${qi + 1} من ${QUIZ.length}`;
  $("qq").textContent = QUIZ[qi][0]; $("qfb").textContent = ""; $("qnext").hidden = true;
  answers.forEach(b => b.disabled = false);
}
answers.forEach(b => b.addEventListener("click", () => {
  const ok = +b.dataset.a === QUIZ[qi][1]; if (ok) qs++;
  answers.forEach(x => x.disabled = true);
  $("qfb").textContent = (ok ? "✅ صحيح. " : "❌ ليست كذلك. ") + QUIZ[qi][2] +
    (qi === QUIZ.length - 1 ? ` نتيجتك ${qs} من ${QUIZ.length}.` : "");
  $("qnext").textContent = qi === QUIZ.length - 1 ? "أعد الاختبار" : "التالي";
  $("qnext").hidden = false;
}));
$("qnext").addEventListener("click", () => { qi = (qi + 1) % QUIZ.length; if (!qi) qs = 0; quiz(); });
quiz();

const checks = document.querySelectorAll(".check input");
checks.forEach(c => c.addEventListener("change", () => {
  $("prog").value = [...checks].filter(x => x.checked).length;
}));
document.querySelectorAll(".flag").forEach(b => b.addEventListener("click", () => {
  document.querySelectorAll(".flag").forEach(x => x.setAttribute("aria-pressed", x === b));
  $("ft").textContent = b.dataset.t; $("fd").textContent = b.dataset.d;
}));

$("pick-shot").addEventListener("click", () => $("shot").click());
$("shot").addEventListener("change", async () => {
  const file = $("shot").files[0], btn = $("pick-shot"), idle = btn.textContent;
  $("shot").value = "";
  if (!file) return;
  btn.disabled = true; btn.textContent = "جارٍ قراءة الصورة…";
  $("err").hidden = true; $("result").hidden = true;
  try {
    const bmp = await createImageBitmap(file).catch(() => { throw new Error("تعذّر فتح الصورة. استخدم صورة PNG أو JPG."); });
    const scale = Math.min(1, 2000 / Math.max(bmp.width, bmp.height));
    const c = document.createElement("canvas");
    c.width = Math.round(bmp.width * scale); c.height = Math.round(bmp.height * scale);
    const g = c.getContext("2d");
    g.fillStyle = "#fff"; g.fillRect(0, 0, c.width, c.height);
    g.drawImage(bmp, 0, 0, c.width, c.height);
    const res = await fetch(API + "/api/read-image", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ image: c.toDataURL("image/jpeg", 0.85) }), signal: AbortSignal.timeout(40000)
    });
    const data = await res.json().catch(() => null);
    if (!res.ok || !data?.success) throw new Error(typeof data?.error === "string" ? data.error : "تعذّرت قراءة الصورة.");
    $("message").value = data.text;
    $("message").dispatchEvent(new Event("input"));
    await run("message");
  } catch (e) {
    showError(e.name === "TimeoutError" ? "استغرقت قراءة الصورة وقتًا طويلًا. حاول مرة أخرى." :
              e instanceof TypeError ? "تعذّر الوصول إلى الخدمة. تحقق من اتصالك." : e.message);
  } finally {
    btn.disabled = false; btn.textContent = idle;
  }
});
