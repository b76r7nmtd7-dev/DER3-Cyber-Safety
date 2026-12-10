
const http = require("http");

const server = http.createServer((req, res) => {
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") {
    res.writeHead(204);
    return res.end();
  }

  if (req.method === "GET" && req.url === "/") {
    return res.end(JSON.stringify({
      project: "DER3",
      message: "خادم درع يعمل بنجاح",
      status: "online"
    }));
  }

  if (req.method === "POST" && req.url === "/api/analyze") {
    let body = "";

    req.on("data", chunk => {
      body += chunk;
    });

    req.on("end", () => {
      try {
        const data = JSON.parse(body);
        const message = String(data.message || "").trim();

        if (!message || message.length > 5000) {
          res.writeHead(400);
          return res.end(JSON.stringify({
            error: "يرجى إدخال رسالة صحيحة"
          }));
        }

        const rules = [
          ["ربحت", "ادعاء الفوز بجائزة"],
          ["جائزة", "وعد بمكافأة"],
          ["اضغط", "حث على اتخاذ إجراء"],
          ["عاجل", "استخدام الاستعجال"],
          ["تحويل", "طلب تحويل أموال"],
          ["كلمة المرور", "بيانات الدخول"],
          ["رمز التحقق", "رمز تحقق حساس"],
          ["تحديث بيانات", "طلب بيانات شخصية"],
          ["حسابك", "الإشارة إلى الحساب"],
          ["رابط", "الإشارة إلى رابط"]
        ];

        const indicators = rules
          .filter(rule => message.includes(rule[0]))
          .map(rule => rule[1]);

        const risk = indicators.length >= 3
          ? "مرتفع"
          : indicators.length >= 1
          ? "متوسط"
          : "منخفض";

        res.end(JSON.stringify({
          project: "DER3",
          risk,
          indicators,
          advice: "لا تشارك كلمات المرور أو رموز التحقق. تحقق من المرسل عبر قناة رسمية.",
          disclaimer: "هذا فحص أولي وليس حكماً مؤكداً."
        }));

      } catch (error) {
        res.writeHead(400);
        res.end(JSON.stringify({ error: "تعذر قراءة البيانات" }));
      }
    });

    return;
  }

  res.writeHead(404);
  res.end(JSON.stringify({ error: "المسار غير موجود" }));
});

const PORT = process.env.PORT || 3000;

server.listen(PORT, "0.0.0.0", () => {
  console.log("DER3 server running on port " + PORT);
});
