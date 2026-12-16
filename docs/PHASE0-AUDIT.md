# AML Guardian — Phase 0: تقرير الحالة الحالية (Full Audit)

التاريخ: 14 ديسمبر 2026 · النطاق: المشروع كامل (backend، frontend، قاعدة البيانات، الوثائق، التقرير الأمني السابق)
**ما تبدّل حتى ملف في هذه المرحلة.** أُخذت نسخة احتياطية قبل الفحص: `aml-guardian-phase0-20261214-1818.tgz`.

---

## 1. ماذا فحصت وكيف

| ما فُحص | الطريقة | النتيجة |
|---|---|---|
| كل ملفات Python (≈ 30 ملف) | قراءة يدوية + `ruff 0.16.9` بقواعد الأمان (`S` = نسخة flake8-bandit) والأخطاء (`B`, `F`, `PL`) | 56 تنبيه، كلها مراجعة يدوياً (القسم 4) |
| كل routes الـ API (86 route) | جرد آلي من `app.url_map` + فحص الصلاحية على كل واحد | كلها محمية. test آلي يتأكد أن كل route يرفض المجهول |
| الجداول (17 جدول، 15 trigger، 4 migrations) | قراءة الـ SQL + فحص الـ constraints | القسم 2 |
| الواجهات (لوحة الإدارة 9 صفحات، البوابة 7 صفحات) | قراءة الكود | ≈ 1 000 نص إنجليزي مكتوب مباشرة في JS، ماكانش i18n ولا dark mode |
| التقرير الأمني السابق (F1–F13، N1–N4) | مراجعة كل نتيجة على الكود الحالي | F5 وF12 مازالو ⏳، والباقي مصلّح فعلاً |
| الاختبارات | `python -m pytest -q` | **106 passed, 0 failed** (68 ثانية) |
| سيناريوهات هجوم حقيقية | سكربت على قاعدة اختبار وهمية (ماشي إنتاج) | **4 ثغرات مؤكّدة** (القسم 3، من C1 حتى H3) |

**أدوات ماقدرتش نشغّلها، ولا نقول أنها نجحت:** `pip-audit`، `bandit`، `semgrep`، `safety`. الشبكة مقفولة في بيئة العمل وما يمكنش تثبيتها. عوّضت جزئياً بـ `ruff --select S` (نفس قواعد bandit تقريباً). فحص ثغرات المكتبات المعروفة (CVE) **مازال ما تدارش**.

---

## 2. الموجود فعلاً مقابل الناقص

### موجود ويخدم (مختبَر)
- **قاعدة البيانات:** نموذج الـ MCD كامل (USER/P/ORG بتخصيص XT، TRANSACTION، PRODUCT_SERVICE، QR_CODE). `legal_form` و`transaction_type` classes، و`usual_locations` كـ `List<String>`. قاعدة نوع المعاملة تتأكد في الـ API وفي trigger.
- **محرك الكشف:** 14 قاعدة قابلة للتفسير، point-in-time، العتبات قابلة للضبط، واجهة جاهزة لنموذج مدرَّب، وكل قرار يتسجّل بأسبابه.
- **حالات المعاملة:** `APPROVED / REVIEW / BLOCKED` مع سجلّ قرارات immutable (triggers) وبوابة معالجة `/authorize`.
- **حسابات الموظفين:** scrypt، جلسات hash في السيرفر، cookies `HttpOnly/Secure/SameSite=Strict`، session جديدة عند الدخول، انتهاء بعد خمول، CSRF، ثلاثة أدوار، قفل per (حساب + IP)، TOTP + recovery codes + منع إعادة الرمز.
- **بوابة الزبائن:** تسجيل، تفعيل برمز، كتالوج، دفع بثلاث خطوات، QR، idempotency، عزل الزبائن عن بعض، ورسائل بلا تفاصيل الكشف.
- **الاستيراد:** CSV بـ UTF-8، حدّ حجم، نفس تحقّق الـ forms، all-or-nothing، dry-run، أخطاء per سطر. والتصدير محمي من CSV injection.
- **الحماية العامة:** SQL parameterised، بلا `innerHTML`، CSP صارمة، `X-Frame-Options: DENY`، ماكانش CORS، أخطاء عامة، audit log append-only، API clients بـ scope واحد.

### موجود جزئياً
| الميزة | الموجود | الناقص |
|---|---|---|
| 2FA | اختياري للموظفين، وإجباري للـ admin فقط إذا `AMLG_REQUIRE_ADMIN_2FA=1` | إجباري لكل البشر، **الزبائن ماعندهمش 2FA أصلاً**، وسرّ TOTP غير مشفّر |
| Security Center | تبديل كلمة السر وتفعيل 2FA في Settings → Profile | قائمة الجلسات والأجهزة، سجل الدخول، خروج من كل الأجهزة، صفحة للزبون |
| إلغاء الجلسات | عند تبديل كلمة السر وتعطيل الحساب | "Logout from all devices"، وإلغاء الجلسات القديمة عند تفعيل 2FA |
| Audit log | append-only بـ triggers | **tamper-evidence**: اللي يملك ملف القاعدة يقدر يحيّد الـ triggers ويبدّل. ماكانش hash chain ولا نسخة خارجية |
| Idempotency | البوابة ✓ | الإنشاء من الموظفين بلا `transaction_id` يقبل التكرار، وماكانش واجهة بنكية |
| محاكاة الدفع | البوابة تقول "Demonstration" | ماكانش `Simulation Mode / Real Banking Mode` صريح على مستوى النظام |
| Import logs | سطر في audit عند النجاح | سجل استيراد مستقل (الفاشل غير مسجّل)، والمعاملات المستوردة ما تتحلّلش وحدها |
| النسخ الاحتياطي | — | أمر backup/restore واختبار استرجاع |

### ❌ غير موجود
- **اللغات** (العربية/الفرنسية/الإنجليزية)، **RTL**، **Dark mode**.
- **Trusted devices** (7 أيام).
- **Step-up re-authentication** قبل العمليات الحساسة.
- **دورة حياة التنفيذ:** Pending، Analyzing، Processing، Executed، Failed، Reversed، Rejected. حالياً Approved هي آخر حالة.
- **Dual approval** وفصل المهام (separation of duties).
- **Transaction integrity:** ربط الموافقة بتفاصيل المعاملة (hash/signature).
- **مفهوم البنك:** جدول BANK، تعدّد البنوك (multi-tenant)، بوابة بنك، دور "Bank Staff".
- **تكامل بنكي:** OAuth2 client credentials، توقيع الطلبات (HMAC)، replay protection، webhooks، تدوير المفاتيح.
- **حدود يومية** للزبون، و**تحقّق ملكية الحساب** (KYC) عند التسجيل.
- **العملة:** ماكانش حقل عملة. الـ MCD ما فيهش، وكل المبالغ DZD ضمنياً.
- خطة الانتقال لـ **PostgreSQL/Supabase**.

---

## 3. الثغرات والمخاطر (مرتّبة)

> "مؤكَّد" = جرّبتها فعلاً بسكربت على قاعدة وهمية ورجعت النتيجة المذكورة.

### Critical
| # | المشكلة | الدليل | السيناريو |
|---|---|---|---|
| **C1** | **تعديل معاملة بعد الموافقة يحافظ على الموافقة** — مؤكَّد | `services/transactions.py` `update_transaction` + `transaction_status.apply_auto_status` يتجاهل الحالة اليدوية | analyst يوافق على معاملة بـ 500 دج، ثم يعدّل المبلغ لـ 9 000 000 دج: الحالة تبقى `APPROVED (manual)` رغم أن الخطر `high`، و`/authorize` يرجع **200** |

### High
| # | المشكلة | الدليل | السيناريو |
|---|---|---|---|
| **H1** | **صاحب المعاملة يوافق عليها بنفسه** — مؤكَّد | `create_transaction` يقبل `transaction_status=APPROVED` من نفس الشخص | analyst يخلق معاملة "APPROVED" مباشرة، فمحرك الكشف ما يقدرش يبدّلها (manual) |
| **H2** | **شخص واحد يكسر قرار BLOCKED** — مؤكَّد | `set_manual_status` بلا dual approval | معاملة 5 مليون مصنّفة `high/BLOCKED`، analyst واحد يحطّها `APPROVED` بسبب "trust me" ← 200 |
| **H3** | **حذف المعاملة يمسح الأدلة** — مؤكَّد | `ON DELETE CASCADE` من transaction على `alert` و`risk_assessment` و`portal_payment` | admin يحذف معاملة مشبوهة: التنبيه وتقييم الخطر يختفو (سجل الـ status يبقى فقط) |
| **H4** | الزبائن بلا 2FA | `services/customers.py` (كلمة سر فقط) | كلمة سر زبون مسروقة = دفعات باسمو |
| **H5** | 2FA غير إجباري للـ analyst والـ viewer | `security.TWO_FACTOR_GATED` يخص صلاحيات الـ admin فقط | analyst بكلمة سر مسروقة يقدر يوافق على معاملات ويصدّر البيانات |
| **H6** | ماكانش تحقّق ملكية الحساب البنكي عند التسجيل | `customers.register` يقبل أي رقم حساب غير موجود | في Real Banking: أي شخص يسجّل برقم حساب ماشي تاعو ويدفع منه. **يمنع استعمال أموال حقيقية** |

### Medium
| # | المشكلة | الدليل |
|---|---|---|
| M1 | سرّ TOTP مخزّن نصّاً | `staff_account.totp_secret` (N1 سابقاً) |
| M2 | Audit log غير tamper-evident ضد من يملك ملف القاعدة | triggers فقط، بلا hash chain ولا نسخة خارجية |
| M3 | ماكانش step-up قبل العمليات الحساسة | تبديل الـ status، إنشاء API client، reset 2FA، تغيير كلمة سر موظف آخر، الدفع الكبير |
| M4 | العتبات غير مؤرشفة، فالقرار غير قابل لإعادة الإنتاج | `risk_assessment.detector_version` ثابت `rules-1.0.0` حتى لو تبدّلت العتبات، وسطر الـ audit ما يحفظش القيم القديمة |
| M5 | تجزئة المبالغ (structuring/smurfing) غير مكشوفة | دفعات عديدة تحت عتبة `large_amount` بقليل تدوز |
| M6 | API token ثابت: بلا انتهاء، تدوير، توقيع، ولا replay protection | `api_client` |
| M7 | ماكانش حدّ يومي/أسبوعي للزبون | `portal_max_amount` per دفعة فقط |
| M8 | الاستيراد يقدر يدخّل معاملات "APPROVED" مسبقاً | عمود `transaction_status` في import (admin فقط، لكن فصل المهام غائب) |
| M9 | ماكانش backup/restore آلي | — |
| M10 | المكتبات غير مفحوصة ضد CVE | `pip-audit` غير متاح هنا |

### Low
| # | المشكلة |
|---|---|
| L1 | `portal_payment.simulated_result` يبقى `held` بعد موافقة الـ analyst (عدم تناسق في عرض الزبون) — bug |
| L2 | تفعيل 2FA ما يقفلش الجلسات المفتوحة قبلو |
| L3 | البحث عن المستفيد يكشف وجود رقم الحساب (محدود بـ 30/10 دقائق، والاسم مقنّع) |
| L4 | الـ rate limiting في الذاكرة (worker واحد) |
| L5 | `set_manual_status` يقرا الحالة خارج الـ transaction (TOCTOU صغير) |
| L6 | نموذج الـ AI يُحمّل بلا تحقّق SHA-256 من الملف |
| L7 | cookies بلا البادئة `__Host-` |

### ⚪ Informational
- **SQL Injection:** `ruff` أعطى 52 تنبيه `S608`. فحصت كل `f-string` فيه SQL: كل القيم المُدرجة ثوابت من الكود (أسماء أعمدة/جداول ثابتة، whitelist للترتيب، `int()`)، وقيم المستعمل كلها parameters. **ماكانش ثغرة**، لكن نقترح تعليقات `# noqa: S608` موثّقة.
- **ما وُجد غير قابل للتطبيق:** SSRF (ماكانش طلبات خارجية)، Open Redirect (ماكانش redirects)، Path Traversal (`send_from_directory` + prefixes)، CORS (مقفول)، Clickjacking (محمي)، Insecure deserialization (فقط `joblib` من مسار env).
- **4 تنبيهات `B904`** (`raise ... from`): جودة كود، ماشي أمان.
- **Docker:** غير موجود. `.gitignore` يستثني `.env` والقاعدة ✓. ماكانش أسرار في الكود ✓. Debug mode مطفي ✓.

---

## 4. جاهزية PostgreSQL / Supabase

الكود يستعمل `sqlite3` مباشرة (بلا ORM). نقاط خاصة بـ SQLite لازم تتبدّل (≈ 24 موضع):

| SQLite | PostgreSQL |
|---|---|
| `RAISE(ABORT, …)` في triggers | `PL/pgSQL` functions + `RAISE EXCEPTION` |
| `json_each`, `json_extract` | `jsonb_array_elements`, `->>` |
| `SUM(x = 'A')` | `COUNT(*) FILTER (WHERE x = 'A')` |
| `GLOB` في CHECK | `~` regex |
| `rowid` (ترتيب نفس الثانية) | عمود `BIGSERIAL` |
| `strftime`, `date(x, '-n days')` | `to_char`, `x - interval` |
| `AUTOINCREMENT`, `COLLATE NOCASE`, `?` placeholders | `IDENTITY`, `citext`, `%s` |

**التقدير:** متوسط إلى كبير. الخطة المقترحة: طبقة DB صغيرة (dialect) ← migrations PostgreSQL موازية ← تشغيل كل الاختبارات على الاثنين ← سكربت نقل البيانات مع backup وrollback. **ما يكفيش رابط Supabase وحده**: لازم RLS أو عزل في الـ backend، ومراجعة الـ service key.

---

## 5. قرارات تحتاج رأيك قبل المراحل 3 و4

1. **تعدّد البنوك (Multi-tenant):** الـ MCD ماعندوش كيان BANK. الإضافة تبدّل المعمارية (لمن ينتمي USER؟ ومعاملة بين بنكين لمن تُعرض؟). هل نضيف `BANK` مع `bank_id` على USER (والمعاملة تُرى من بنك المرسل وبنك المستلم)، ولا نأجّل؟
2. **دورة الحياة:** الاقتراح باش نحافظو على التوافق: نخلّيو `transaction_status` للقرار، ونزيدو `REJECTED` (رفض بشري بعد المراجعة) ← يتطلّب إعادة بناء الجدول في SQLite. ونزيدو عمود منفصل `processing_status` (`pending → analyzing → processing → executed / failed / reversed`). موافق؟
3. **ربط المستويات بالقرارات:** الملف يطلب High = تعليق وتصعيد (ماشي Block)، وCritical = Block. حالياً High = BLOCKED. نبدّلو الافتراضي؟
4. **"العمليات الحساسة" التي تتطلّب موافقتين:** الاقتراح: كسر قرار BLOCKED، الموافقة على معاملة High/Critical، الموافقة فوق مبلغ معيّن، حذف/عكس معاملة، وإنشاء API client. واش تزيد ولا تنقص؟

---

## 6. خطة التنفيذ المقترحة (بالترتيب)

| المرحلة | المحتوى | يحلّ |
|---|---|---|
| **1 — إصلاحات حرجة** | إبطال الموافقة عند أي تعديل + hash لتفاصيل المعاملة، منع الموافقة الذاتية، dual approval للعمليات الحساسة، منع الحذف (soft-delete/reversal) والحفاظ على الأدلة، إصلاح L1 وL5 | C1، H1–H3، M8، L1، L5 |
| **2 — حماية الحسابات** | 2FA إجباري لكل البشر (زبائن وموظفين) مع تسجيل أول دخول، تشفير أسرار TOTP، trusted devices 7 أيام، step-up، Security Center (جلسات، أجهزة، سجل دخول، خروج من الكل) | H4، H5، M1، M3، L2، L7 |
| **3 — حماية المعاملات** | دورة حياة كاملة (Approved ≠ Executed)، Simulation/Real mode، حدود يومية، كشف structuring، أرشفة العتبات، hash chain للـ audit | M2، M4، M5، M7 |
| **4 — البنوك** | حسب قرارك: BANK + عزل، OAuth2 client credentials، HMAC + replay protection، webhooks موقّعة، تدوير المفاتيح | M6، H6 (KYC عبر البنك) |
| **5 — الواجهة** | i18n مركزي (ar/fr/en) + RTL، dark/light بـ CSS variables، تنبيهات جديدة | — |
| **6 — الإنتاج** | backup/restore + test استرجاع، خطة PostgreSQL، إعدادات الإنتاج، Docker اختياري | M9، M10 (على جهاز فيه إنترنت) |
| **7 — تحقّق نهائي** | إعادة كل الاختبارات + الهجمات المؤكّدة أعلاه كـ regression tests | — |

---

## 7. الحكم الحالي

- **جاهز للنشر؟** **للعرض/الهاكاثون بـ Simulation فقط، نعم** (مع ضبط متغيّرات الإنتاج). **للإنتاج الحقيقي، لا**: بسبب C1 وH1–H6.
- **جاهز لبيانات مالية حقيقية؟** **لا.** يحتاج على الأقل المراحل 1 و2 و3، وتكامل بنكي مصادَق عليه، وKYC، ومراجعة قانونية (القانون 18-07، ANPDP)، وفحص CVE للمكتبات.
- **الاختبارات الحالية:** 106 ناجحة، 0 فاشلة. لكنها ما كانتش تغطّي C1 وH1–H3، لأنها مكتشفة في هذه المرحلة. كل وحدة منهم تولّي regression test في المرحلة 1.
