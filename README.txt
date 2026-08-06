HSP V5 — Hisham Security Platform

التشغيل على Windows:
1) فك الضغط.
2) شغّل run_windows.bat.
3) الموقع: http://127.0.0.1:5000
4) الأدمن: http://127.0.0.1:5000/admin

الدخول التجريبي:
Username: hisham
Password: ChangeMe123!

الجديد:
- رقم تذكرة HSP-YYYY-000001.
- صفحة متابعة خاصة للعميل.
- محادثة بين العميل والإدارة.
- أولويات: عادي، عالي، عاجل.
- حالات: جديدة، قيد المعالجة، بانتظار العميل، بانتظار الإدارة، مغلقة.
- مرفق اختياري حتى 5MB.
- تصدير CSV ونسخة احتياطية.
- حماية مبدئية من تكرار محاولات دخول الأدمن.

قبل النشر غيّر كلمة مرور الأدمن وSECRET_KEY، ولا تستخدم debug=True على استضافة عامة.

V6 NEW:
- Persistent admin account stored securely in SQLite.
- Change admin password from /admin/security.
- Edit site/contact settings from /admin/settings.
- Activity log page at /admin/activity.


V8: أضيفت إدارة المشاريع من لوحة الأدمن وعرض المشاريع المنشورة في الموقع العام.


V9: Dynamic site settings, brand color, hero content, and an admin media library.


V10 OPERATIONS SUITE:
- متابعة التذكرة عبر الرقم والبريد من /track
- ردود سريعة قابلة للإدارة من /admin/quick-replies
- مؤشرات رسائل غير مقروءة بين العميل والإدارة
- دعم تثبيت الموقع كتطبيق PWA
- Service Worker وManifest للتشغيل كتطبيق مستقل
