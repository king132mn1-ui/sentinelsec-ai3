# SentinelSec AI 3

مساحة عمل آمنة لاكتشاف برامج مكافآت الثغرات العامة وإجراء مراجعة محلية لمصدر برمجي **بعد التحقق من التفويض والنطاق**. تدعم اكتشاف عقود Solidity ومستودعات Rust وسياق Anchor، وتحفظ الحالة وتقارير JSON/Markdown لمراجعتها بشريًا. لا تنفّذ استغلالًا، ولا ترسل تقارير تلقائيًا، ولا تنفّذ معاملات إنتاج.

## حدود السلامة

نتيجة الاكتشاف مؤشر أولي وليست إثباتًا للأهلية أو التفويض. تحقّق بنفسك من صفحة البرنامج الرسمية والعنوان الدقيق للمستودع والالتزام (commit) والشبكة والاستبعادات قبل التدقيق. البيانات المفقودة عن KYC تبقى مجهولة ولا تُعامل على أنها «غير مطلوب». مخرجات المحللات الآلية ليست ثغرات مؤكدة حتى تُراجع وتُعاد محليًا بواسطة إنسان. لا تشغّل بناء مشروع غير موثوق على جهاز يحتوي مفاتيح أو بيانات إنتاجية.

## الإعداد والتشغيل (Windows وLinux)

يتطلب Python 3.11 أو أحدث. ينشئ أمر الإعداد بيئة افتراضية محلية ويثبت المشروع واعتماد الاختبار:

```text
python scripts/project.py setup
python scripts/project.py test
python scripts/project.py dashboard
```

في Windows يمكن استخدام `py -3 scripts\project.py setup` بدل `python` إن كان ذلك اسم مشغّل Python. تفتح اللوحة على `http://127.0.0.1:8787`. لا تسمح اللوحة إلا بعناوين loopback؛ لا تعرضها على الشبكة أو عبر نفق أو reverse proxy. استخدم `--port 8787` أو `--host ::1` عند الحاجة، مع بقاء الربط محليًا فقط.

للتشغيل اليدوي بدل السكربت:

```text
python -m venv .venv
# Linux: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
python -m sentinelsec discover
sentinelsec-dashboard
```

## اكتشاف البرامج

يقرأ CLI الإعدادات من `config/settings.json`، ويكتب المرشحين إلى `reports/candidates.json` ويحفظ نسخة محلية من الحالة في `data/state.json`. عند إعداد `SUPABASE_URL` و`SUPABASE_SERVICE_ROLE_KEY` الخادميين، تكون Supabase مصدر الاستئناف الأساسي؛ تُحفظ البرامج والمهام وسجل التنفيذ والحالة والأحداث فيها قبل تحديث النسخة المحلية. لا يعاد إدراج المهام عند استئناف التشغيل. لا يُقبل المفتاح القابل للنشر بدل المفتاح الخادمي. تُخزّن نسخة feed المؤقتة محليًا في `data/immunefi-cache.json` ولا تُرفع إلى Git. مصدر Immunefi العام لا يتطلب مفتاح API. افحص رابط البرنامج ونطاقه الرسمي بنفسك؛ سجل الاكتشاف لا يمنح إذنًا للاختبار.

## مراجعة مصدر مصرح به

تحقق أولًا من سماح البرنامج الرسمي بمراجعة ذلك المصدر وتأكد من النطاق والعنوان والالتزام. جميع عمليات build والاختبار التي قد تنفذ شيفرة الهدف اختيارية وتحتاج `--run-build-checks` صراحةً. استخدم نسخة محلية معزولة، دون أسرار أو بيانات اعتماد:

```text
python -m sentinelsec audit --source ./authorized-source --repository-url https://github.com/example/project --scope-url https://example.org/program/scope --confirm-authorization --report-dir reports/audit
```

شغّل build checks فقط داخل بيئة محلية مؤقتة ومصرح بها:

```text
python -m sentinelsec audit --source ./authorized-source --repository-url https://github.com/example/project --scope-url https://example.org/program/scope --confirm-authorization --run-build-checks --report-dir reports/audit
```

يُسجّل التقرير توفر الأدوات ونتائجها ومهلاتها وأخطاءها بدل تحويل غياب الأداة أو فشلها إلى ادعاء «لا توجد ثغرات». لا يعني وجود `Anchor.toml` أن المشروع مرّ باختبار مدقق Solana أو validator. تحقق من الإصدارات والتوافق مع نظامك ومع المشروع الهدف قبل تثبيت الأدوات؛ بعض أدوات Web3 لا توفر بناءً رسميًا لكل معمارية.

لبيئة Linux ARM64، يثبت `python scripts/install-tools.py` الأدوات التي تم التحقق من تشغيلها على هذه المعمارية: Slither 0.11.6 وsolc 0.8.31 ببصمة SHA-256 مثبتة وEchidna 2.4.0 ببصمة أصل الإصدار وcargo-audit 0.23.0. استخدم `python scripts/install-tools.py --check-only` للفحص بلا تنزيل أو تغيير. لا يثبت السكربت Foundry أو Solana CLI أو Anchor أو Mythril لعدم التحقق من دعم Ubuntu ARM64/Python الحالي؛ سيعرض محرك التدقيق غيابها بوضوح بدل اعتبارها فحوصًا ناجحة.

## النتائج ودورة الحياة والتقارير

في التشغيل المحلي تُحفظ النتائج في `data/findings.json` مع معرّف وشدة وثقة وحالة وسجل تغييرات؛ عند تهيئة Supabase تُقرأ النتائج وتُحفظ فيها. الحالات تتضمن: `detected`، `candidate`، `under_review`، `locally_reproduced`، `validated`، `rejected`، و`report_ready`. الانتقال إلى `report_ready` لا يرسل بلاغًا؛ الإرسال أو الإفصاح خارج نطاق التطبيق ويظل قرارًا بشريًا. تقارير التدقيق محفوظة بصيغ JSON وMarkdown في مسار التقارير الذي تحدده.

## Dashboard

تقرأ لوحة Vercel البرامج والحالة والمهام والنتائج والأحداث من Supabase عند توفر المفتاح الخادمي، وتعرض صحة التخزين عبر `/api/health` دون كشف الأسرار. التشغيل المحلي دون مفتاح خادمي يعتمد ملفات JSON. لا تجلب اللوحة حالة GitHub Actions عن بُعد. تظل واجهة CLI المحلية loopback فقط، وتتحقق من Host وOrigin وCSRF، وتستخدم Content-Security-Policy ورؤوس حماية. لا تُدخل أسرارًا في المتصفح.

## API Keys وWebhooks

لا يحتاج مصدر Immunefi العام مفتاح API. للتخزين الدائم، اضبط `SUPABASE_URL` و`SUPABASE_SERVICE_ROLE_KEY` في إعدادات البيئة الخادمية وGitHub Actions Secrets فقط؛ لا تستخدم المفتاح القابل للنشر للوصول إلى الجداول المحمية بـRLS. لا تُضف الأسرار إلى Git أو `settings.json` أو المتصفح أو سطر الأوامر. التكامل الاختياري الآخر هو webhook صادر: يرسل أعدادًا إجمالية موقعة بـHMAC-SHA256 إلى وجهة HTTPS عامة على المنفذ 443. القالب `.env.example` يشرح أسماء إعدادات webhook فقط؛ لا يحمّل البرنامج ملفات `.env` تلقائيًا. لا توجد webhooks واردة ولا إرسال تلقائي لتقارير مكافآت.

## CI وGitHub Actions

Workflow الاختبارات يشغّل pytest والتحقق من صياغة Python على Ubuntu وWindows مع Python 3.11 و3.14. Workflow اكتشاف البرامج مضبوط على `23 */6 * * *` (كل ست ساعات UTC) ويدعم التشغيل اليدوي؛ يحتاج `SUPABASE_URL` و`SUPABASE_SERVICE_ROLE_KEY` في أسرار GitHub، ويفشل قبل الاكتشاف إن لم يتوفر المفتاح عند اشتراط التخزين الدائم. وجود cron وحده لا يثبت نشاط الجدولة؛ يلزم تشغيل مجدول ناجح للتحقق التشغيلي. Workflow المراجعة المصرح بها يعالج مصدرًا خارجيًا؛ لا توفر له أسرار المشروع ولا تشغّل اختبارات/بناء الهدف افتراضيًا. لا تدمج PR ولا تغيّر خصوصية المستودع تلقائيًا.

## استكشاف الأخطاء

- إذا فشل الاكتشاف، تحقق من الشبكة وfeed؛ راجع حالة cache والطابع الزمني ولا تعتبر البيانات القديمة دليلًا على نجاح حديث.
- إذا لم تظهر أداة، فهذا يعني أنها غير مثبتة أو غير قابلة للتشغيل في البيئة الحالية، وليس أن التدقيق نظيف.
- قد يحتاج Slither إلى إصدار solc يطابق إصدار المصدر.
- أخطاء GitHub أو غياب مصادقة GitHub لا تمنع الاستخدام المحلي؛ يلزم موصل GitHub لإجراء عمليات بعيدة.

## الفحوص المحلية

```text
python scripts/project.py test
python scripts/project.py compile
node --check dashboard/app.js
```

راجع `SECURITY.md` قبل استخدام المشروع أو الإفصاح عن النتائج.
