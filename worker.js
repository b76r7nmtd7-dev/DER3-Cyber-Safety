
const VERSION = "3.0";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS, GET",
  "Access-Control-Allow-Headers": "Content-Type"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json; charset=utf-8"
    }
  });
}

function analyzeMessage(input) {
  const text = String(input || "").trim();
  const normalized = text.toLowerCase();

  const rules = [
    {
      points: 35,
      reason: "طلب كلمة المرور أو بيانات تسجيل الدخول",
      patterns: [
        /كلمة\s*المرور/,
        /password/,
        /login\s*details/,
        /بيانات\s*الدخول/
      ]
    },
    {
      points: 40,
      reason: "طلب رمز التحقق أو رمز OTP",
      patterns: [
        /رمز\s*التحقق/,
        /رمز\s*التأكيد/,
        /\botp\b/,
        /verification\s*code/,
        /one.time\s*password/
      ]
    },
    {
      points: 25,
      reason: "وجود وعد بجائزة أو مكسب غير متوقع",
      patterns: [
        /ربحت/,
        /فزت/,
        /جائزة/,
        /هدية/,
        /مكافأة/,
        /winner/,
        /you have won/,
        /prize/,
        /reward/
      ]
    },
    {
      points: 30,
      reason: "طلب تحويل أموال أو دفع مبلغ",
      patterns: [
        /حوّل\s*(?:الأموال|مبلغ|المال)/,
        /تحويل\s*(?:الأموال|مبلغ|بنكي)/,
        /أرسل\s*(?:الأموال|مبلغ|المال)/,
        /ادفع\s*(?:الآن|مبلغ|رسوم)/,
        /رسوم\s*استلام/,
        /transfer\s+money/,
        /send\s+money/,
        /wire\s+transfer/,
        /pay\s+now/
      ]
    },
    {
      points: 25,
      reason: "وجود استعجال أو تهديد بإغلاق الحساب",
      patterns: [
        /بشكل\s*عاجل/,
        /فورا/,
        /خلال\s*دقائق/,
        /سيتم\s*إغلاق/,
        /حسابك\s*معلق/,
        /عاجل\s*جدا/,
        /immediately/,
        /account suspended/,
        /act now/,
        /urgent/
      ]
    },
    {
      points: 20,
      reason: "طلب معلومات شخصية أو مصرفية حساسة",
      patterns: [
        /رقم\s*البطاقة/,
        /cvv/,
        /رقم\s*الحساب\s*البنكي/,
        /بيانات\s*البطاقة/,
        /الرقم\s*السري/,
        /bank details/,
        /credit card/,
        /social security/
      ]
    },
    {
      points: 20,
      reason: "طلب الضغط على رابط مشبوه أو غير موثوق",
      patterns: [
        /اضغط\s*على\s*الرابط/,
        /افتح\s*الرابط/,
        /click\s+the\s+link/,
        /verify\s+your\s+account/
      ]
    }
  ];

  const reasons = [];
  let score = 0;

  for (const rule of rules) {
    if (rule.patterns.some(pattern => pattern.test(normalized))) {
      score += rule.points;
      reasons.push(rule.reason);
    }
  }

  score = Math.min(score, 100);

  let risk = "low";
  if (score >= 60) risk = "high";
  else if (score >= 30) risk = "medium";

  if (!text) {
    return {
      risk: "unknown",
      score: 0,
      reasons: [],
      advice: "أدخل نص الرسالة أولاً لإجراء التحليل."
    };
  }

  if (reasons.length === 0) {
    reasons.push("لم يتم العثور على مؤشرات الاحتيال المحددة في النص.");
  }

  let advice =
    "لا ترسل بياناتك الشخصية أو المصرفية. تحقق من الجهة عبر قنواتها الرسمية.";

  if (risk === "high") {
    advice =
      "توقف عن التفاعل مع الرسالة. لا تضغط على الروابط ولا ترسل كلمات المرور أو رموز التحقق أو الأموال.";
  } else if (risk === "medium") {
    advice =
      "توخّ الحذر. لا تشارك معلومات حساسة، وتحقق من هوية المرسل عبر وسيلة رسمية مستقلة.";
  }

  return { risk, score, reasons, advice };
}

function analyzeUrl(input) {
  const value = String(input || "").trim();

  try {
    const url = new URL(
      value.includes("://") ? value : "https://" + value
    );

    const host = url.hostname.toLowerCase();
    const reasons = [];

    if (url.protocol !== "https:") {
      reasons.push("الرابط لا يستخدم اتصال HTTPS.");
    }

    if (url.username || url.password) {
      reasons.push("الرابط يحتوي على بيانات دخول مضمنة.");
    }

    if (host.startsWith("xn--") || host.includes(".xn--")) {
      reasons.push("اسم النطاق يستخدم ترميزاً قد يخفي أحرفاً متشابهة.");
    }

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      reasons.push("الرابط يستخدم عنوان IP بدلاً من اسم نطاق معتاد.");
    }

    if (host.split(".").length >= 5) {
      reasons.push("اسم النطاق يحتوي على مستويات فرعية كثيرة.");
    }

    if (/@/.test(value)) {
      reasons.push("الرابط يحتوي على علامة @ قد تُستخدم للتضليل.");
    }

    if (reasons.length === 0) {
      reasons.push("لم تظهر مؤشرات شكلية واضحة في الرابط.");
    }

    return {
      host,
      risk: reasons.length >= 3 ? "high" :
            reasons.length >= 2 ? "medium" : "low",
      reasons,
      advice: "هذا فحص شكلي للرابط فقط، ولا يؤكد سلامة الموقع أو سمعته."
    };
  } catch {
    return {
      host: "",
      risk: "unknown",
      reasons: ["تعذر قراءة الرابط. تحقق من كتابته."],
      advice: "لا تفتح روابط غير معروفة."
    };
  }
}

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: corsHeaders
      });
    }

    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/") {
      return json({
        success: true,
        project: "DER3 Cyber Safety",
        message: "مرحباً بك في درع للحماية الإلكترونية",
        status: "online",
        version: VERSION
      });
    }

    if (request.method === "POST" &&
        url.pathname === "/api/analyze") {
      try {
        const body = await request.json();
        const result = analyzeMessage(body.text);

        return json({
          success: true,
          analysis: result,
          version: VERSION
        });
      } catch {
        return json({
          success: false,
          error: "Invalid JSON request"
        }, 400);
      }
    }

    if (request.method === "POST" &&
        url.pathname === "/api/analyze-url") {
      try {
        const body = await request.json();

        return json({
          success: true,
          analysis: analyzeUrl(body.url),
          version: VERSION
        });
      } catch {
        return json({
          success: false,
          error: "Invalid JSON request"
        }, 400);
      }
    }

    return json({
      success: false,
      error: "Not found"
    }, 404);
  }
};
