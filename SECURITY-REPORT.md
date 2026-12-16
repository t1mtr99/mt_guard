# Security report: AML Guardian
> **تحديث 14 ديسمبر 2026 (مساءً):** تمّ تصليح كل النتائج، وتمّت مراجعة بوابة الزبائن الجديدة. الجدول «Before / after» في آخر التقرير.

التاريخ: 14 ديسمبر 2026 · Stack: Python 3 / Flask 3, SQLite, frontend بـ JavaScript بلا build · Hosting: غير محدّد بعد · Scope: audit كامل للكود والإعدادات (بعد إضافة transaction_status)

> الافتراضات (quick mode، ما وصلتنيش إجاباتك على الأسئلة):
> 1. منصّة داخلية للبنك/المؤسسة: المستعملون موظفون فقط (admin، analyst، viewer)، ماكانش تسجيل عمومي.
> 2. البيانات حساسة: أرقام الحسابات البنكية، أرقام بطاقات التعريف، NIF، الهواتف، المعاملات المالية.
> 3. ماهيش live بعد. التشغيل المتوقع: خلف reverse proxy (nginx) مع HTTPS، كيما يقول الـ README.

## Summary
- **Overall risk: High.** ماكانش ثغرة Critical. لكن كاين مشكل High واحد لازم يتصلّح قبل الوضع خلف proxy.
- **Findings:** 0 · 1 · 5 · 7 · ⚪ 4
- **الثلاثة الأكثر استعجالاً، بكلام بسيط:**
  1. **F1:** كي تحطّو المنصّة خلف nginx، يولّي السيرفر يشوف كل الموظفين كأنهم IP واحد. شخص واحد يبعث 10 محاولات دخول غالطة في الدقيقة يقدر يمنع **كل** الموظفين من الدخول. والحدّ العام (300 طلب في الدقيقة) يولّي مقسوم على الفريق كامل، فالمنصّة تتعطّل في الاستعمال العادي.
  2. **F2:** واحد يعرف username تاع الـ admin يقدر يقفل حسابه 15 دقيقة بخمس محاولات غالطة، ويعاود كل ربع ساعة.
  3. **F3:** سجلّ التدقيق (`audit_log`) يقدر يتبدّل أو يتمسح مباشرة من قاعدة البيانات. لو صار اختراق، الآثار تقدر تتمحى. بالمقابل، سجلّ الـ statuses الجديد immutable.

## Attack surface
| Entry point | Who can call it | Data it touches |
|---|---|---|
| `POST /api/auth/login` | public | staff_account، staff_session |
| `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/password` | أي موظف مسجّل | session، password_hash تاعو |
| `GET /api/users`, `/users/<id>` | viewer+ (masked للـ viewer) | user، p_user، org_user، الأماكن |
| `POST/PUT /api/users…` | analyst، admin · `DELETE`: admin | نفس الشي |
| `GET /api/transactions…`, `/transactions/<id>` | viewer+ | transaction، risk، status history (التفاصيل مخفية للـ viewer) |
| `POST/PUT /api/transactions…`, `/rescore`, `/status`, `/authorize` | analyst، admin · `DELETE`: admin | transaction، risk_assessment، alert، status history |
| `GET /api/transactions/export.csv`, `/alerts/export.csv`, `/analytics/export.csv` | analyst، admin | كل المعاملات والتنبيهات |
| `/api/products…`, `/api/qr-codes…` | قراءة: viewer+ · كتابة: analyst+ · حذف: admin | product_service، qr_code |
| `GET /api/alerts…`, `PATCH /api/alerts/<id>`, `GET /api/assignees` | قراءة: viewer+ · عمل: analyst+ | alert، alert_event |
| `GET /api/dashboard`, `/analytics`, `/devices…`, `/ips…`, `/detection/overview`, `/detection/user/<id>` | viewer+ | aggregates، device_id، IP |
| `POST /api/detection/scan` | admin | كل المعاملات (إعادة تقييم) |
| `/api/admin/staff…`, `/admin/audit`, `/admin/import/<entity>` (file upload CSV), `PUT /admin/detection-settings`, `/admin/legal-forms` (كتابة) | admin | staff_account، audit_log، كل جداول الـ MCD |
| `GET /api/admin/detection-settings`, `/admin/legal-forms` | viewer+ | العتبات والأوزان |
| `/`, `/css/*`, `/js/*`, `/assets/*` | public | ملفات ثابتة |
| CLI `manage.py` | من يملك السيرفر | كل شي |

**Data stores:** ملف SQLite واحد (`AMLG_DATABASE`)، وlogs الـ WSGI والـ proxy.
**Secrets & third parties:** ماكانش API keys ولا خدمات خارجية. الـ session token عشوائي ومحفوظ كـ hash فقط. الـ `AMLG_MODEL_PATH` اختياري.

## Findings
| # | Severity | Area | Where | Problem | Fix | Effort |
|---|---|---|---|---|---|---|
| F1 | | Abuse / rate limits | `backend/app/security.py:171-173`, `:204-212` | خلف proxy، كل الطلبات تجي من نفس IP: حدّ الدخول وحدّ الـ API يوليو global | `AMLG_TRUSTED_PROXIES` + `ProxyFix`، وحدّ دخول per-username | 30 دقيقة |
| F2 | | Authentication | `backend/app/services/staff.py:23-35` | Lockout تاع 15 دقيقة بعد 5 محاولات = قفل حساب الـ admin عن قصد | Backoff تصاعدي، ومحاولات من IP مجهول ما تقفلش الحساب كامل | 30 دقيقة |
| F3 | | Errors, admin & ops | `backend/app/migrations/002_platform.sql:89-99` | `audit_log` يقبل UPDATE/DELETE | Triggers تمنع التعديل والحذف (كيما status history) | 10 دقائق |
| F4 | | Authentication | — (غير موجود) | ماكانش 2FA لحسابات الـ admin والـ analyst | TOTP اختياري ثم إجباري للـ admin | 3–4 ساعات |
| F5 | | Personal data | `backend/app/migrations/001_domain.sql` (`bank_account_number`, `id_number`, `tax_id_number`) | البيانات الحساسة مكتوبة نصّ عادي في ملف SQLite | Disk encryption على السيرفر + صلاحيات الملف، أو تشفير الحقول (SQLCipher) | owner + ساعة |
| F6 | | Authorization / design | `backend/app/api/domain.py` (`/transactions/<id>/authorize`) | بوابة المعالجة تطلب session تاع موظف + CSRF. نظام الدفع ماعندوش طريقة آمنة باش يستعملها بلا ما يتقاسم حساب بشري | Service account بـ API key مخصّص، صلاحية `transactions:authorize` فقط | 2 ساعة |
| F7 | | Personal data | `backend/app/services/users.py:64` + `frontend/js/pages/users.js` | البحث بالرقم البنكي أو رقم التعريف يمشي في الـ URL، ويتسجّل في logs تاع الـ proxy والـ WSGI | البحث الحسّاس بـ POST، أو تقنيع الـ query في الـ logs | 30 دقيقة |
| F8 | | Authentication | `backend/app/services/staff.py:23-24` | ردّ 423 للحساب الموجود و401 للمجهول = كشف usernames | نفس الرسالة ونفس الكود | 5 دقائق |
| F9 | | Authentication | `backend/app/services/staff.py` (`change_own_password`) | تبديل كلمة السر ما يقفلش الجلسات الأخرى | حذف الجلسات الأخرى بعد التبديل | 5 دقائق |
| F10 | | Operations | `backend/app/security.py:182` · جدول `staff_session` | الـ limiter ما ينظّفش المفاتيح القديمة، والجلسات المنتهية ما تتمسحش | تنظيف دوري | 15 دقيقة |
| F11 | | Authorization | `backend/app/api/admin.py:16`, `backend/app/api/fraud.py:46` | الـ viewer يقرا العتبات وأوزان القواعد = يعرف كيفاش يدوز تحت العتبة | حصرها على analyst وadmin | 5 دقائق |
| F12 | | Dependencies | `backend/requirements.txt:1` | `Flask>=3.0,<4` بلا lockfile ولا hashes. `pip-audit` ما اتّنفّذش (ماكانش network) | ملف requirements مثبّت بالـ hashes + `pip-audit` | 15 دقيقة |
| F13 | | Transport / ops | `backend/manage.py:53` | `run` يستعمل الـ dev server (banner `Werkzeug/x Python/x`). ماكانش entrypoint WSGI جاهز | `wsgi.py` + waitress/gunicorn في الـ docs والـ requirements | 15 دقيقة |

### F1: Rate limiting وIP خلف الـ proxy (High)
- **Where:** `backend/app/security.py:171-173`, `:204-212`
- **What I saw:**
  ```python
  def client_ip() -> str:
      return request.remote_addr or "unknown"
  ...
  if not limiter.hit(f"login:{client_ip()}", 10, 60):
  ```
- **Scenario:** خلف nginx، `remote_addr` = `127.0.0.1` لكل الناس. شخص يبعث 10 محاولات دخول في الدقيقة، وكل الموظفين يتلقاو 429 وما يقدروش يدخلو. وفريق تاع 5 analysts يفوت 300 طلب في الدقيقة بسهولة. زيد على هذا، الـ IP في `audit_log` يولّي بلا فايدة.
- **Fix:** متغيّر `AMLG_TRUSTED_PROXIES` (عدد الـ proxies) يركّب `werkzeug.middleware.proxy_fix.ProxyFix` فقط كي يكون معرّف. وحدّ إضافي per-username على `/api/auth/login`.
- **How to check it's fixed:** test يبعث `X-Forwarded-For` مختلف من client واحد مع `AMLG_TRUSTED_PROXIES=1`: الحدّ يتحسب لكل IP. وبلا المتغيّر، الـ header يتجاهل.

### F2: قفل الحسابات عن قصد (Medium)
- **Where:** `backend/app/services/staff.py:23-35`
- **What I saw:** بعد `login_max_attempts` (5) فشل، `locked_until = now + 15 min` للحساب، مهما كان مصدر المحاولات.
- **Scenario:** موظف سابق يعرف `admin` يقفلو كل 15 دقيقة، فالـ admin ما يقدرش يتدخّل وقت أزمة.
- **Fix:** تأخير تصاعدي قصير (مثلاً 30 ث، 1 د، 5 د…)، والعدّ per (username + IP) بدل username وحده.
- **How to check it's fixed:** test: 5 فشل من IP A، والدخول الصحيح من IP B يمشي.

### F3: سجلّ التدقيق قابل للتعديل (Medium)
- **Where:** `backend/app/migrations/002_platform.sql:89-99`
- **What I saw:** `CREATE TABLE audit_log (...)` بلا أي حماية، بالمقابل `transaction_status_history` محمي بـ triggers.
- **Scenario:** شخص وصل لقاعدة البيانات يمسح سطور `transaction.export` ويخبّي أنه صدّر كل المعاملات.
- **Fix:** migration `004` تزيد `BEFORE UPDATE` و`BEFORE DELETE` triggers تمنع التعديل. والأرشفة تكون بنسخ للخارج، ماشي بالحذف.
- **How to check it's fixed:** `DELETE FROM audit_log` يرجع `AUDIT_LOG_IMMUTABLE`.

### F4: ماكانش 2FA (Medium)
- **Where:** `backend/app/api/auth.py` (login بكلمة سر فقط)
- **Scenario:** كلمة سر analyst تتسرّق (phishing)، فيقدر يبدّل statuses، يصدّر المعاملات، ويقرا أرقام الحسابات كاملة.
- **Fix:** TOTP (تطبيق authenticator) مع رموز احتياطية، إجباري للـ admin. يحتاج مكتبة `pyotp`، وماقدرتش نثبّتها هنا (الـ network مقفول)، فنكتبو بـ `hmac` من المكتبة القياسية.
- **How to check it's fixed:** الدخول بلا الرمز يرجع `401 otp_required`.

### F5: البيانات الحساسة بلا تشفير (Medium)
- **Where:** ملف SQLite (`AMLG_DATABASE`). الحقول `bank_account_number`، `id_number`، `tax_id_number`، `phone_number`، `email`.
- **Scenario:** نسخة backup تضيع أو ملف قاعدة البيانات يتسرّق، فكل أرقام الحسابات والتعريف تتقرا مباشرة.
- **Fix:** (1) تشفير القرص في السيرفر وصلاحيات `600` على الملف (owner). (2) اختياري: SQLCipher. (3) Backups مشفّرة.
- **How to check it's fixed:** `ls -l` يبيّن `-rw-------`، والقرص مشفّر (LUKS/BitLocker).

### F6: بوابة المعالجة بلا مصادقة آلية (Medium)
- **Where:** `POST /api/transactions/<id>/authorize` في `backend/app/api/domain.py`
- **Scenario:** باش نظام الدفع يستعمل البوابة، يضطرّ يدخل بحساب analyst حقيقي، فكلمة سر بشرية تتخزّن في سيرفر آخر وعندها صلاحية تبديل الـ statuses وتصدير البيانات.
- **Fix:** جدول `api_client` (token hash، صلاحية واحدة `transactions:authorize`)، مصادقة بـ `Authorization: Bearer`، بلا CSRF لأنها ماشي cookie، ومسجّلة في الـ audit.
- **How to check it's fixed:** الـ token ينجح على `/authorize` ويرجع 403 على أي endpoint آخر.

### F7–F13 (Low)
- **F7:** البحث بالرقم البنكي أو رقم التعريف يظهر في الـ URL (`?q=0079…`)، وهذا يتسجّل في logs تاع nginx. **Fix:** نقل البحث الدقيق لـ POST، أو تقنيع الأرقام الطويلة في الـ logs.
- **F8:** `423 locked` كشف أن الـ username موجود. **Fix:** رسالة واحدة. ينحلّ مع F2.
- **F9:** بعد `change_own_password`، الجلسات الأخرى تبقى حيّة. **Fix:** `DELETE FROM staff_session WHERE account_id=? AND token_hash<>?`.
- **F10:** `RateLimiter._hits` يكبر بلا حدّ، و`staff_session` تتعمّر بالجلسات المنتهية. **Fix:** تنظيف دوري.
- **F11:** الـ viewer يقرا `/api/admin/detection-settings` و`/api/detection/overview` (العتبات والأوزان). **Fix:** صلاحية `investigation:read`.
- **F12:** dependencies غير مثبّتة، و`pip-audit` ماتّنفّذش هنا. **Fix:** `requirements.lock` بالـ hashes، و`pip-audit` في الـ CI.
- **F13:** الـ dev server يكشف النسخ في `Server` header، وماكانش entrypoint إنتاج. **Fix:** `wsgi.py` + `waitress-serve`/`gunicorn` موثّق.

## ⚪ Info
- **Single-tenant بالتصميم:** كل موظف يشوف كل المعاملات حسب دورو. ماكانش IDOR بين "زبائن" لأن ماكانش زبائن يدخلو.
- **`AMLG_MODEL_PATH`** يحمّل ملف joblib، وهذا يقدر ينفّذ كود. لازم يكون ملف موثوق في مسار ما يكتب فيه حدّ غير الـ admin.
- **CORS** ماهوش مفعّل (same-origin فقط) ✓.
- **القانون 18-07 (حماية المعطيات الشخصية):** المنصّة تعالج معطيات شخصية لجزائريين (هوية، حسابات، هواتف). لازم: تصريح/ترخيص عند السلطة الوطنية لحماية المعطيات (ANPDP)، غرض محدّد (مكافحة الاحتيال)، أقل بيانات ممكنة، إجراءات أمان، مدّة حفظ محدّدة، وعدم النقل للخارج (hosting خارج الجزائر) بلا ترخيص.

## Already good
- كلمات السر بـ **scrypt**، سياسة 12 حرف، والمسار ثابت الوقت للمستعملين المجهولين.
- الـ session: token عشوائي 256-bit، يتخزّن **hash** فقط، والـ cookie `HttpOnly; Secure; SameSite=Strict`. يتجدّد عند الدخول، وفيه انتهاء مطلق وانتهاء بعد خمول.
- **CSRF token** على كل طلب يبدّل حاجة، و`body()` يقبل JSON فقط.
- **Authorization في السيرفر** على كل endpoint (`@require`)، بثلاثة أدوار، والـ viewer يشوف البيانات الحساسة وتفاصيل التحقيق مخفية.
- **SQL:** كل القيم parameterised، والـ `ORDER BY` يمرّ على whitelist. test الـ injection موجود.
- **XSS:** ماكانش `innerHTML`، كل النص بـ `textContent`، و**CSP صارمة** (`script-src 'self'`، بلا inline).
- **Headers:** `X-Frame-Options: DENY`، `nosniff`، `Referrer-Policy: no-referrer`، `Permissions-Policy`، HSTS، و`Cache-Control: no-store` على الـ API.
- **CSV export** محمي من formula injection. والـ **CSV import** فيه حدّ حجم، UTF-8، تحقّق بنفس قواعد الـ forms، وall-or-nothing.
- **أخطاء عامّة** بلا stack trace ولا SQL.
- ماكانش أسرار في الكود، وماكانش حساب admin افتراضي. الإنشاء بالـ CLI وكلمة السر تنطلب.
- **status history immutable** بـ triggers، وأي تبديل مباشر في قاعدة البيانات يتسجّل `direct`.
- **audit** على الدخول، الفشل، الإنشاء، التعديل، الحذف، التصدير، الاستيراد، العتبات، الـ statuses، والـ scans.

## To verify (not confirmed)
- HTTPS وإعادة التوجيه HTTP→HTTPS على الـ proxy (يعتمد على الاستضافة).
- `AMLG_COOKIE_SECURE=1` مضبوط فعلاً في السيرفر.
- صلاحيات ملف قاعدة البيانات ومجلّد الـ backups.
- نتيجة `pip-audit` (ماقدرتش نشغّلو، الـ network مقفول هنا).
- إعدادات nginx: إخفاء `Server`، حدّ حجم الطلب، timeouts.

## Not covered
- البنية التحتية (السيرفر، الشبكة، الـ firewall)، الـ social engineering، والأمن الفيزيائي.
- اختبار اختراق حيّ: ماتبعثش حتى payload لسيرفر حقيقي.
- النموذج الذكي المستقبلي (data poisoning، model evasion).

## Fix plan
1. **F1:** اليوم، قبل أي تشغيل خلف proxy.
2. **F3، F2، F6، F4:** هذا الأسبوع (F3 وF2 سريعين).
3. **F7–F13:** التحديث القادم (أغلبها 5–15 دقيقة).
4. **F5:** نصّها owner (تشفير القرص)، ونصّها اختياري (SQLCipher).

## Owner to-do (not code)
- [ ] تشفير قرص السيرفر وbackups مشفّرة، وتجربة restore واحدة على الأقل.
- [ ] 2FA على حسابات الاستضافة، الدومين، والـ email تاع الـ admin.
- [ ] ضبط `AMLG_COOKIE_SECURE=1` وHTTPS على الـ proxy.
- [ ] تصريح/ترخيص ANPDP (القانون 18-07) وتحديد مدّة حفظ البيانات.
- [ ] اختيار استضافة داخل الجزائر، أو طلب ترخيص النقل للخارج.


---

# Before / after (بعد التصليح + بوابة الزبائن)

| # | Severity | Status | Changed |
|---|---|---|---|
| F1 | | fixed | `AMLG_TRUSTED_PROXIES` + `ProxyFix` في `app/__init__.py`؛ `X-Forwarded-For` يتجاهل بلاه. test: `test_trusted_proxy_gives_each_client_its_own_limit`، `test_forwarded_for_ignored_without_trusted_proxy` |
| F2 | | fixed | القفل ولّى per (حساب + IP) في `security.login_guard`. المهاجم يتقفل هو، والموظف الحقيقي من IP آخر يدخل عادي. test: `test_wrong_password_generic_message_and_lockout_per_ip` |
| F3 | | fixed | Triggers `AUDIT_LOG_IMMUTABLE` في `004_portal_security.sql`. test: `test_audit_log_is_append_only` |
| F4 | | fixed | TOTP (RFC 6238) + 10 recovery codes + منع إعادة استعمال الرمز، و`AMLG_REQUIRE_ADMIN_2FA`، وreset من الـ admin. `app/totp.py`، `services/staff.py`، Settings → Profile |
| F5 | | ⏳ نصّها owner | ملف القاعدة يتخلق بصلاحية `600` تلقائياً (`db._restrict`). تشفير القرص والـ backups على السيرفر يبقى عندك |
| F6 | | fixed | جدول `api_client` + `Authorization: Bearer`، صلاحية وحدة `transactions:authorize`. Settings → API clients. test: `test_machine_client_can_only_call_the_processing_gate` |
| F7 | | fixed | البحث الدقيق بالحساب/التعريف/NIF ولّى `POST /api/users/lookup`، ما يدخلش في الـ URL |
| F8 | | fixed | نفس الرسالة ونفس الكود 401 لكل حالات الفشل |
| F9 | | fixed | تبديل كلمة السر يقفل الجلسات الأخرى (موظفين وزبائن) |
| F10 | | fixed | مسح الجلسات المنتهية كل 10 دقائق + تنظيف الـ limiter |
| F11 | | fixed | العتبات وصفحة Fraud & risk غير لـ `investigation:read` |
| F12 | | ⏳ needs network | الإصدارات مثبّتة في `requirements.txt`. الـ hashes و`pip-audit` يحتاجو إنترنت: الأوامر مكتوبة في رأس الملف |
| F13 | | fixed | `wsgi.py` + `waitress` في المتطلبات، و`manage.py run` ينبّه أنه dev فقط |

## Bugs صلّحتهم في الطريق
- **ترتيب المعاملات في نفس الثانية:** الـ features كانت ترتّبها بالـ id (عشوائي)، فدفعات متتالية ما كانتش تشوف بعضها كتاريخ. ولّت بترتيب الإدخال (`rowid`).
- **فجوة كشف:** حساب جديد بلا تاريخ كان يقدر يبعث أي مبلغ بلا ما يتلاحظ. زدت قاعدتين: `large_amount` و`new_sender_high_amount`.
- **قائمة الهاتف في البوابة** كانت تتحبس فوق بسبب `backdrop-filter`.

## مراجعة بوابة الزبائن (الجديدة)
- **Authentication:** cookie منفصلة `amlg_customer` وجدول sessions منفصل، scrypt، نفس سياسة كلمة السر، قفل per (email + IP)، رسائل عامة، و10 تسجيلات/ساعة لكل IP.
- **Authorization:** كل route في `/api/portal/*` عليه `@require_customer`. الـ session تاع موظف ما تخدمش في البوابة والعكس. test يمرّ على **كل** routes الـ API ويتأكد أنها ترفض المجهول.
- **IDOR:** الزبون يشوف غير دفعاتو (404 لغيرها). المستفيد ما يشوفش دفعة محبوسة أو مرفوضة.
- **Mass assignment:** `sender_id`، `transaction_status`، التاريخ، والـ `user_id` عند التسجيل يتجاهلو، والسيرفر هو اللي يحدّدهم. test: `test_sender_is_always_the_signed_in_customer`.
- **Enumeration:** التسجيل يرجع نفس الرفض مهما كان الحقل المكرّر. البحث عن المستفيد يعطي اسم مقنّع ومحدود بـ 30 طلب/10 دقائق.
- **Double payment:** `Idempotency-Key` إجباري، وفريد لكل زبون في قاعدة البيانات.
- **تسريب قواعد الكشف:** الزبون ما يشوفش score ولا rules ولا ملاحظات. test يتأكد أن كلمات مثل score/rule/threshold ما تظهرش.
- **CSRF / XSS / CSP:** نفس الحماية تاع لوحة الإدارة. الكاميرا (مسح QR) مسموحة لنفس الموقع فقط.
- **تفعيل الزبائن القدامى:** برمز مرة وحدة من الـ admin (72 bit، 48 ساعة، hash فقط)، ماشي بـ «رقم حساب + رقم تعريف» اللي يسمح بانتحال الهوية.

## نقاط باقية (ماشي ثغرات، لكن لازم تعرفهم)
| # | Severity | Note |
|---|---|---|
| N1 | | سرّ الـ TOTP مخزّن نصّاً في القاعدة. اللي يسرق القاعدة يقدر يولّد الرموز، لكن عندو البيانات أصلاً. الحلّ: تشفيره بمفتاح من env |
| N2 | ⚪ | الحدود والقفل في الذاكرة: worker واحد فقط، أو Redis قبل التوسّع |
| N3 | ⚪ | الموقع في البوابة يصرّح بيه الزبون، فيقدر يكذب. في الإنتاج لازم يجي من القناة (terminal، GeoIP) |
| N4 | ⚪ | `device_id` يجي من المتصفح (عشوائي، ماشي fingerprint)، والزبون يقدر يبدّلو |

## Checks run
`python -m pytest -q` **106 passed** · تجارب متصفح (Playwright): لوحة الإدارة، الـ statuses، 2FA، البوابة desktop وmobile (customer → AML → admin) · `node --check` على كل ملفات JS · `pip-audit` ⏳ (ماكانش إنترنت)

## Owner to-do (محدّث)
- [ ] `AMLG_TRUSTED_PROXIES=1`، `AMLG_REQUIRE_2FA=1`، `AMLG_DUAL_CONTROL=1`، `AMLG_COOKIE_SECURE=1`، `AMLG_SECRET_KEY` في السيرفر
- [ ] تفعيل 2FA لكل admin (Settings → Profile)
- [ ] تشفير القرص + backups مشفّرة + تجربة restore
- [ ] `pip-compile --generate-hashes` و`pip-audit` على جهاز فيه إنترنت
- [ ] تصريح ANPDP (القانون 18-07) واستضافة داخل الجزائر
- [ ] قبل ربط بوابة دفع حقيقية: مراجعة أمنية ثانية للـ webhooks والتوقيعات

## 3 عادات تحافظ على الأمان
1. حدّث الـ dependencies كل شهر وشغّل `pip-audit`.
2. ما تدخلش `.env` ولا ملف القاعدة في git أبداً.
3. كل خاصية جديدة: اسأل «شكون يقدر يعيّط على هاد الـ route، وواش يقدر يشوف؟» وزيد test.


---

# Phase 1–7 — hardening (December 2026)

Starting point: `docs/PHASE0-AUDIT.md`. Each finding was reproduced on a throw-away database with
fictional data before the fix, then covered by an automated test.

| # | Severity | Before | Status | Fix (where) | Test |
|---|---|---|---|---|---|
| C1 | | Editing the amount after approval kept APPROVED and the gate let it through | fixed | Fingerprint + signed approval; edit → REVIEW; trigger invalidates approvals; gate verifies signature (`services/integrity.py`, `transaction_status.py`, migration 005) | `test_lifecycle::test_edit_after_approval_forces_new_review_C1`, `test_database_tampering_is_detected_by_the_gate` |
| H1 | | Creator could record a transaction already APPROVED | fixed | APPROVED refused at creation and import; creator can never approve | `test_creator_cannot_create_approved_or_approve_own`, `test_status::test_cannot_create_already_approved` |
| H2 | | One analyst could approve a BLOCKED high-risk transaction | fixed | Dual approval (2 distinct people) for high/critical, BLOCKED or large amounts + step-up | `test_high_risk_needs_two_distinct_approvers` |
| H3 | | Deleting a transaction erased its alert and assessment | fixed | Delete refused (API 409 + trigger); reject / reversal instead | `test_transactions_are_never_deleted_H3` |
| H4 | | 2FA optional, customers without 2FA | fixed | Mandatory TOTP for all humans, enrolment-only sessions | `test_mfa.py` |
| H5 | | TOTP secrets in clear in the database | fixed | AES-256-GCM with a key outside the DB; migration 006 re-encrypts existing secrets | `test_login_requires_otp_after_enrolment_and_secret_is_encrypted` |
| M1 | | No step-up for sensitive operations | fixed | `@require(..., stepup=True)`, customer payments ≥ 50 000 DZD | `test_approval_needs_step_up`, `test_customer_two_factor_…` |
| M3 | | Stolen session cookie usable from any browser | mitigated | Session bound to the User-Agent hash, `__Host-` cookies, Security Center revocation | `test_session_bound_to_browser_and_security_center` |
| M8 | | Audit log editable by anyone with the file | mitigated | Keyed hash chain + verification + optional external copy | `test_audit_chain_detects_tampering` |
| L1 | | Portal showed "authorized" as if executed | fixed | Execution status separate, shown as such; simulator labelled | `test_portal`, portal E2E |
| L2 | | Sessions opened before enabling 2FA stayed valid | fixed | All sessions revoked, a fresh one issued on enrolment | `test_mfa` |
| L5 | | Thresholds changed silently, no history | fixed | Four-eyes approval + versioned configuration recorded on assessments | `test_threshold_change_and_2fa_reset_need_a_second_admin` |
| L7 | | Cookie name without prefix | fixed | `__Host-` prefix when Secure | config |
| N1 | | (earlier report) TOTP secret in clear | fixed | see H5 | |
| — | new | Machine API needed for banks | added | OAuth2, HMAC signatures, nonce replay protection, idempotency, scopes, mTLS, rotation, signed SSRF-safe webhooks | `test_bank_api.py` |
| — | new | Multi-bank isolation | added | `bank_id` scoping in every service; counterparty masked | `test_bank_staff_only_see_their_bank` |

### Still open (honest list)
- **No CVE scan was run**: `pip-audit`, `bandit` and `semgrep` could not be installed (no network in the
  build environment). Run them before going live. `ruff` (rules S, B, F, E9) was run: the remaining
  items are S608 (SQL built from constants/whitelists, each checked by hand), S101/S105 in tests only.
- Rate limits and lockout are in-process: single worker or Redis.
- Customer location and `device_id` are declared by the client (N3, N4).
- mTLS is verified by the reverse proxy; the app trusts its headers only with `AMLG_TRUSTED_PROXIES`.
- The key file next to the database (simulation default) is for development only; real mode requires
  `AMLG_SECRET_KEY` from a secret manager.
- SQLite remains the database; see `docs/POSTGRES-MIGRATION.md`.
- No penetration test by an independent party; no legal review of Law 18-07 compliance yet.

### Checks run in this phase
`python -m pytest -q` **138 passed** (106 earlier + 32 new) · Playwright: staff 2FA enrolment, double
approval by two admins, hand-over for execution, threshold change through four-eyes, bank staff isolation,
customer registration → mandatory 2FA → payment with step-up → Security Center, in English / French /
Arabic (RTL) × light / dark, desktop and mobile · no JavaScript errors · `ruff` (see above) ·
`pip-audit` / `bandit` / `semgrep` ❌ not executed (no network).
