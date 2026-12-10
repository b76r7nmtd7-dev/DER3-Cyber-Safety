npm init -y
const express = require("express");
const app = express();

app.use(express.json({ limit: "10kb" }));

app.get("/", (req, res) => {
  res.json({
    project: "DER3",
    message: "خادم درع يعمل بنجاح",
    status: "online"
  });
});

app.post("/api/analyze", (req, res) => {
  const message = String(req.body.message || "").trim();

  if (!message) {
    return res.status(400).json({
      error: "يرجى إدخال رسالة للفحص"
    });
  }

  if (message.length > 5000) {
    return res.status(400).json({
      error: "الرسالة طويلة جداً"
    });
  }

  const rules = [
    ["ربحت", "ادعاء الفوز بجائزة"],
    ["جائزة", "وعد بجائزة أو مكافأة"],
    ["اضغط", "حث على اتخاذ إجراء"],
    ["عاجل", "استخدام الاستعجال والضغط"],
    ["تحويل", "طلب تحويل أموال"],
    ["كلمة المرور", "الإشارة إلى بيانات الدخول"],
    ["رمز التحقق", "الإشارة إلى رمز تحقق حساس"],
    ["تحديث بيانات", "طلب تحديث بيانات شخصية"],
    ["حسابك", "الإشارة إلى الحساب الشخصي"],
    ["رابط", "الإشارة إلى رابط إلكتروني"]
  ];

  const indicators = rules
    .filter(rule => message.includes(rule[0]))
    .map(rule => rule[1]);

  let risk = "منخفض";
  if (indicators.length >= 3) risk = "مرتفع";
  else if (indicators.length >= 1) risk = "متوسط";

  res.json({
    project: "DER3",
    risk,
    indicators,
    explanation: indicators.length
      ? "تم رصد مؤشرات تستحق التحقق."
      : "لم يتم رصد مؤشرات محددة، وهذا لا يثبت سلامة الرسالة.",
    advice: "لا تشارك كلمات المرور أو رموز التحقق، وتحقق من المرسل عبر قناة رسمية.",
    disclaimer: "هذه نتيجة أولية وليست حكماً مؤكداً."
  });
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
  console.log("DER3 server running on port " + PORT);
});
