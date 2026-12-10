export default {
  async fetch(request) {
    const cors = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type"
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: cors });
    }

    const json = (data, status = 200) =>
      new Response(JSON.stringify(data), {
        status,
        headers: { ...cors, "Content-Type": "application/json; charset=utf-8" }
      });

    if (new URL(request.url).pathname === "/") {
      return json({
        success: true,
        project: "DER3 Cyber Safety",
        message: "مرحباً بك في درع للحماية الإلكترونية",
        status: "online",
        version: "2.1"
      });
    }

    if (request.method !== "POST" ||
        new URL(request.url).pathname !== "/api/analyze") {
      return json({ success: false, message: "المسار غير موجود" }, 404);
    }

    try {
      const body = await request.json();
      const message = String(body.text || "").slice(0, 10000);

      if (!message.trim()) {
        return json({ success: false, message: "أدخل نصاً للفحص" }, 400);
      }

      let score = 0;
      const reasons = [];

      const rules = [
        {
          pattern: /(كلمة المرور|كلمه المرور|الرقم السري|رمز التحقق|رمز التأكيد|بيانات الدخول|بيانات حسابك|معلوماتك البنكية|رقم البطاقة|تأكيد الحساب|تحديث الحساب)/i,
          points: 25,
          reason: "طلب معلومات سرية أو بيانات حساب."
        },
        {
          pattern: /(اربح|فزت|مبروك|جائزة|هدية مجانية|جائزة مجانية|سحب|استلم جائزتك|ربحت|مبروك عليك)/i,
          points: 20,
          reason: "وجود وعود بجوائز أو مكاسب مغرية."
        },
        {
          pattern: /(بشكل عاجل|فورا|فوراً|خلال دقائق|آخر فرصة|سيتم إغلاق|سيتم ايقاف|سيتم إيقاف|حسابك مهدد|حسابك معلق|اضغط الآن|تحرك بسرعة)/i,
          points: 20,
          reason: "وجود عبارات استعجال أو تهديد."
        },
        {
          pattern: /(password|login|account|bank|wallet|verify|verification|winner|prize|free|claim|urgent|suspended|click now)/i,
          points: 20,
          reason: "وجود كلمات مرتبطة بالتصيد أو الحسابات والجوائز."
        },
        {
          pattern: /(https?:\/\/|www\.)/i,
          points: 10,
          reason: "تحتوي الرسالة على رابط يحتاج إلى التحقق."
        },
        {
          pattern: /(أرسل|ارسل|حوّل|حول|ادفع|تحويل|رسوم|دفع مبلغ|بطاقة هدايا)/i,
          points: 15,
          reason: "طلب إرسال أموال أو إجراء تحويل."
        }
      ];

      for (const rule of rules) {
        if (rule.pattern.test(message)) {
          score += rule.points;
          reasons.push(rule.reason);
        }
      }

      score = Math.min(score, 100);

      const level =
        score >= 60 ? "خطر مرتفع" :
        score >= 30 ? "يحتاج إلى الحذر" :
        "مؤشر خطورة منخفض";

      const advice =
        score >= 60
          ? "لا تضغط على الروابط ولا ترسل أموالاً أو بيانات شخصية. تحقق من الجهة عبر قنواتها الرسمية."
          : score >= 30
          ? "تحقق من هوية المرسل والرابط قبل التفاعل معه."
          : "لا تظهر مؤشرات قوية في الفحص الأولي، لكن تحقق دائماً من هوية المرسل.";

      return json({
        success: true,
        analysis: {
          score,
          level,
          reasons,
          advice,
          disclaimer: "هذا فحص آلي أولي، ولا يضمن اكتشاف جميع التهديدات."
        }
      });
    } catch {
      return json({ success: false, message: "تعذر تحليل النص." }, 400);
    }
  }
};
