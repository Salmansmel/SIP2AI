# استخدام نسخة لينكس مصغرة ومحسنة للغة بايثون
FROM python:3.11-slim

# منع بايثون من كتابة ملفات الكاش وتوجيه السجلات مباشرة للشاشة
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# تحديد مسار العمل داخل الحاوية
WORKDIR /app

# نسخ ملف المتطلبات وتثبيت المكتبات أولاً (للاستفادة من كاش البناء)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# نسخ باقي ملفات المشروع
COPY . .

# فتح منفذ الـ SIP الافتراضي (إذا لم يتم تغييره في الإعدادات)
EXPOSE 5060/udp 6060/udp

# أمر التشغيل الرئيسي
CMD ["python", "-m", "app.main"]