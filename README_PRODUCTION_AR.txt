HSP V11 - نسخة التجهيز للنشر

1) انسخ .env.example إلى ملف اسمه .env.
2) غيّر SECRET_KEY وكلمة مرور الأدمن. لا تنشر القيم الافتراضية.
3) لإشعارات Gmail استخدم App Password وليس كلمة مرور Gmail العادية.
4) تشغيل Windows إنتاجي: run_production_windows.bat ثم افتح http://127.0.0.1:8000
5) تشغيل Linux إنتاجي: chmod +x run_production_linux.sh ثم ./run_production_linux.sh
6) Docker: docker compose up -d --build
7) ضع Nginx أو Cloudflare أمام التطبيق وفعل HTTPS، ثم اجعل COOKIE_SECURE=1.
8) احتفظ بنسخة احتياطية دورية من hsp.db ومجلدي uploads وstatic/media.
9) افحص /health بعد النشر.
10) الصفحات القانونية: /privacy و /terms.

تحسينات V11:
- CSRF على جميع نماذج POST.
- تقييد الطلبات المتكررة.
- حماية المرفقات بروابط التذكرة أو جلسة الأدمن.
- فحص تواقيع الملفات بدل الاعتماد على الامتداد فقط.
- رؤوس حماية للمتصفح وHTTPS HSTS في وضع الإنتاج.
- إشعارات بريد اختيارية للتذاكر والردود.
- صفحات أخطاء وخصوصية وشروط استخدام.
- Gunicorn/Waitress وDocker وHealth Check.
