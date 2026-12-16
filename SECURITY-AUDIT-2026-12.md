# Security report: AML Guardian — تدقيق أمني شامل للعمليات والبيانات والصلاحيات
التاريخ: 14 ديسمبر 2026 · Stack: Flask 3.1 / Python 3، SQLite (WAL)، JavaScript بدون build · النطاق: كامل (Staff app، Customer portal، Bank API، قاعدة البيانات، الملفات الثابتة)

كل الاختبارات تمت على قاعدة مؤقتة ببيانات وهمية. ما تمّ حتى هجوم على سيرفر حقيقي، وما يظهر حتى سرّ في هذا التقرير.

## الملخّص
- **الخطر العام: متوسط قبل هذه الجولة → منخفض بعدها** (في حدود ما تمّ فحصه — لا يوجد نظام آمن 100%).
- **الثغرات الجديدة المكتشفة:** 0 · 0 · 3 · 1 · ⚪ 2 — **كل الثلاث تصلّحت.**
- الأهم بكلمات بسيطة:
  1. موظف بنك (أ) كان يقدر يجرّب أرقام موظفين ويعرف إذا كان واحد منهم موجود في بنك (ب)، عن طريق إسناد تنبيه له.
  2. مبلغ مكتوب بصيغة غريبة (`1e309`) كان يطيّح الطلب بخطأ 500 بدل رفض نظيف.
  3. عنوان webhook تاع بنك كان يقدر يحوّل (redirect) السيرفر نحو عنوان داخلي بعد الفحص.

## مساحة الهجوم
| نقطة الدخول | شكون يقدر يعيّطها | البيانات |
|---|---|---|
| `POST /api/auth/login`، `/api/portal/auth/login\|register\|activate` | عام (محدود بالسرعة) | الحسابات |
| `/api/transactions*`، `/api/users*`، `/api/alerts*` | موظف مسجّل + صلاحية + نطاق البنك | المعاملات، الزبائن، التنبيهات |
| `/api/admin/*` | Admin (+ step-up، + موافقة ثانية للحساس) | الموظفين، الإعدادات، السجل، النسخ |
| `/api/portal/*` | الزبون صاحب الحساب فقط | مدفوعاته وملفه |
| `/api/bank/oauth/token`، `/api/bank/v1/*` | نظام بنكي (OAuth2 + توقيع HMAC) | معاملات بنكه فقط |
| `POST /api/admin/import/<entity>` | Admin منصّة (رفع CSV) | الإدخال الجماعي |
| ملفات ثابتة `/css` `/js` `/assets` `/favicon.ico` | عام | لا بيانات |
| `manage.py` (CLI) | صاحب السيرفر | كل شيء |

مخازن البيانات: ملف SQLite (mode 600)، ملف المفتاح أو `AMLG_SECRET_KEY`، النسخ الاحتياطية (dir 700، ملفات 600)، نسخة السجل الخارجية الاختيارية.

## الثغرات المكتشفة في هذه الجولة

| # | الخطورة | المجال | المكان | المشكلة | الحالة |
|---|---|---|---|---|---|
| S1 | | Broken Access Control / IDOR بين البنوك | `backend/app/services/alerts.py` (`update_alert`)، `api/fraud.py` (`alerts_update`) | إسناد تنبيه يقبل أي محلّل نشط من أي بنك، والجواب يختلف إذا الرقم موجود أو لا | |
| S2 | | التحقق من المدخلات / توفّر الخدمة | `backend/app/validation.py` (`parse_money`) | `Decimal.quantize` يرمي استثناء على مبالغ ضخمة ← HTTP 500 | |
| S3 | | SSRF | `backend/app/services/banks.py` (`deliver_pending`) | `urllib` يتبع الـ redirect بعد فحص العنوان العام | |
| S4 | | SSRF (DNS rebinding) | نفس الملف | العنوان يُحلّ (DNS) مرّة للفحص ومرّة للاتصال | ⏳ يحتاج جدار ناري للخروج |
| S5 | ⚪ | معلومة | `frontend/assets/brand/*-HD.png` | الشعارات الأصلية متاحة للعموم | لا خطر (شعارات عامة) |
| S6 | ⚪ | معلومة | `detection/engine.py` | ملف النموذج (joblib) يقدر ينفّذ كود إذا تبدّل | محمي ببصمة SHA-256 إجبارية |

### S1: إسناد التنبيهات بين البنوك ()
- **المكان:** `services/alerts.py` — كان الشرط فقط `account_id=? AND is_active=1 AND role IN ('admin','analyst')`.
- **السيناريو:** محلّل في البنك (أ) يرسل `PATCH /api/alerts/<id>` مع `assigned_to` = 1، 2، 3… ويعرف من الجواب (200 أو 422) شكون موجود في بنوك أخرى، ويقدر يسند تنبيه لموظف ما يقدرش حتى يفتحه.
- **الإصلاح:** المُسنَد إليه لازم يقدر يشوف التنبيه (موظف منصّة، أو من بنك أحد طرفي المعاملة)، وموظف البنك يسند فقط داخل بنكه. نفس رسالة الخطأ سواء الرقم غير موجود أو غير مسموح.
- **التحقق:** `tests/test_security_audit.py::test_alert_cannot_be_assigned_across_banks`.

### S2: مبلغ ضخم يسبب خطأ 500 ()
- **المكان:** `validation.py::parse_money`.
- **السيناريو:** إرسال `"transaction_amount": "1e309"` يرجع 500 (خطأ داخلي) بدل 422؛ يملأ السجلات ويكشف أن المدخل غير مُعالج.
- **الإصلاح:** رفض أي مبلغ غير منتهٍ أو ≥ 10¹⁵ قبل أي حساب، والتقاط `InvalidOperation`.
- **التحقق:** `test_invalid_amounts_are_refused` (9 قيم خبيثة: سالب، صفر، `1e309`، `NaN`، 3 أرقام عشرية، نص، `true`، `null`، رقم ضخم) ← كلها 422.

### S3: إعادة التوجيه في الـ webhooks ()
- **المكان:** `services/banks.py` — `urllib.request.urlopen` يتبع 301/302.
- **السيناريو:** عنوان webhook عام يجاوب `302 → http://127.0.0.1:8000/...` فيرسل السيرفر طلباً لعنوان داخلي رغم أن العنوان الأصلي فُحص.
- **الإصلاح:** `opener` يرفض أي redirect (يُحسب فشل تسليم ويُعاد لاحقاً).
- **التحقق:** `test_webhook_client_does_not_follow_redirects`.

## نتائج الفحص حسب طلبك

| البند | النتيجة | الدليل |
|---|---|---|
| **أولاً — العمليات** | | |
| كل عملية فقط للمخوّل | `@require(permission)` على كل route في السيرفر، والواجهة تخفي فقط | `test_roles_are_enforced_on_the_server` |
| منع العمليات بدون تسجيل دخول | | `test_every_api_route_requires_authentication`، `test_no_session_no_action` |
| منع الوصول لعمليات الآخرين | (S1 صُلّح) | `test_customer_cannot_read_another_customers_payment`، `test_bank_staff_cannot_reach_another_bank_by_changing_ids` |
| التحقق من البيانات | (S2 صُلّح) | `Validator` في كل route؛ `test_invalid_amounts_are_refused` |
| التلاعب بالمعرّفات | لا يُقبل `sender_id` ولا حالة ولا بنك من الزبون؛ معرّفات بنك آخر = 404 | `test_customer_cannot_choose_the_sender…` |
| عدم تكرار العمليات | Idempotency-Key للمدفوعات والـ Bank API؛ تسليم للتنفيذ مرة واحدة | `test_payment_replayed_with_same_key…` |
| التنفيذ المتزامن | compare-and-set + قيود فريدة | `test_concurrent_processing_requests_hand_over_once` (6 طلبات متزامنة ← نجاح واحد) |
| Database Transactions | `atomic()` (BEGIN/SAVEPOINT) للمعاملات والموافقات والاستيراد | مراجعة الكود |
| **ثانياً — الدخول والجلسات** | | |
| Hash آمن | scrypt | `security.py` |
| منع المحاولات المتكررة | قفل لكل (حساب، IP) + حدّ لكل IP + 5 محاولات رمز/5 دقائق | اختبارات سابقة |
| حماية الجلسة | HttpOnly، SameSite=Strict، Secure + `__Host-`، مربوطة بالمتصفح، تخزين SHA-256 فقط | `test_session_bound_to_browser…` |
| انتهاء الصلاحية | مطلق + خمول (موظف 8س/30د، زبون 2س/15د) | الإعدادات |
| خروج آمن | الجلسة تُحذف من القاعدة | `test_logout_really_ends_the_session` |
| الروابط المباشرة | كل البيانات من API محمي؛ الصفحة نفسها فارغة بدون جلسة | `test_every_api_route…` |
| **ثالثاً — الأدوار** | admin / analyst / viewer، صلاحيات المنصّة ممنوعة على موظفي البنوك، الزبون لا يدخل لوحة الإدارة | `test_customer_session_never_opens_staff_api…` |
| **رابعاً — الثغرات** | | |
| SQL Injection | معاملات `?` في كل مكان؛ الترتيب عبر قائمة بيضاء | `test_sql_injection_attempts_are_inert` (3 حمولات × 4 routes) |
| XSS | لا `innerHTML` بالبيانات، CSP صارم `script-src 'self'` | `test_script_payload_is_stored_as_text…` |
| CSRF | رمز لكل جلسة + SameSite=Strict | `test_cross_site_request_without_csrf_token_is_refused` |
| Broken Access Control / IDOR | (S1) | أعلاه |
| Session Hijacking | | أعلاه |
| رفع الملفات | CSV نصّي فقط، حدّ للحجم، لا يُخزَّن على القرص، الكل أو لا شيء | `test_upload_rejects_non_csv_and_oversized_files` |
| Path Traversal | `send_from_directory` + قائمة مجلدات مسموحة | `test_path_traversal_on_static_files` (5 مسارات) |
| RCE | لا `eval`/`exec`/`subprocess`/`shell`؛ النموذج مقيّد ببصمة | ruff + grep |
| كشف معلومات حساسة | أخطاء عامة، لا Traceback، `/api/health` يرجع `ok` فقط، الإخفاء للـ viewer | `test_security_headers_and_generic_errors` |
| SSRF | (S3) / ⏳ (S4) | أعلاه |
| **خامساً — قاعدة البيانات** | Prepared statements؛ مفاتيح أجنبية + CHECK + triggers؛ لا حذف للمعاملات؛ الأسرار مشفّرة؛ الملف 600؛ النسخ 600 + اختبار استرجاع؛ لا كلمة سر اتصال (SQLite) | `test_important_records_cannot_be_deleted`، `verify-audit` |
| **سادساً — سجل العمليات** | من، متى، ماذا، أي كيان، IP، البنك؛ غير قابل للتعديل + سلسلة بصمات؛ لا كلمات سر ولا رموز فيه | `test_passwords_and_secrets_never_reach_the_audit_log`، `test_audit_chain_detects_tampering` |

## الملفات المعدّلة في هذه الجولة
- `backend/app/services/alerts.py`، `backend/app/api/fraud.py` — S1
- `backend/app/validation.py` — S2
- `backend/app/services/banks.py` — S3
- `backend/tests/test_security_audit.py` — **جديد، 35 اختبار هجوم**
- لم تُعدَّل قاعدة البيانات (لا migration)، ولا نظام تسجيل الدخول، ولا التصميم. نسخة احتياطية قبل التغيير: `backups/aml-guardian-before-branding-*.tgz`.

## الاختبارات ونتائجها
- `python -m pytest -q` **173 ناجح، 0 فاشل** (138 سابق + 35 جديد)
- `ruff --select S,B,F,E9` — المتبقي S608 فقط (SQL مبني من ثوابت/قائمة بيضاء، مراجع يدوياً) و S101/S105 داخل الاختبارات
- تجربة متصفح بعد التعديلات: كل الصفحات تُحمَّل بلا أخطاء JavaScript ولا روابط مكسورة (404)
- ❌ `pip-audit` / `bandit` / `semgrep` لم تُنفّذ: البيئة بدون إنترنت. **لا أدّعي أنها نجحت.**

## ما لم يُصلَح ولماذا
| # | السبب |
|---|---|
| S4 DNS rebinding | يحتاج تحكّم على مستوى الشبكة: جدار ناري/proxy للخروج يسمح فقط بعناوين البنوك. التخفيف الحالي: فحص العناوين المحلولة + منع redirect + HTTPS فقط |
| فحص CVE للمكتبات | لا إنترنت هنا |
| الحدود في الذاكرة | تحتاج Redis قبل أكثر من worker |
| الموقع و`device_id` يصرّح بهما الزبون | يجب أن يأتيا من قناة البنك في الإنتاج |
| اختبار اختراق مستقل، مراجعة القانون 18-07 | خارج ما يمكن للكود إثباته |

## التوصيات
1. شغّل `pip-audit -r requirements.txt` و `bandit -r app` قبل النشر، ثم كل شهر.
2. `AMLG_SECRET_KEY` في secret manager، بعيد عن القاعدة ونسخها.
3. HTTPS + HSTS عبر nginx، `AMLG_COOKIE_SECURE=1`، `AMLG_TRUSTED_PROXIES=1`.
4. جدار ناري للخروج: السيرفر لا يتصل إلا بعناوين webhooks البنوك (يغلق S4).
5. جدولة `manage.py backup` (يومي) و `verify-audit` (يومي) و `deliver-webhooks` (كل دقيقة)، وتجربة استرجاع كل شهر.
6. 2FA على الاستضافة والدومين والبريد، وليس فقط على المنصّة.
7. **القانون 18-07:** المنصّة تجمع بيانات شخصية ومالية — موافقة واضحة، غرض محدّد، أقل قدر من البيانات، تصريح لدى السلطة الوطنية (ANPDP)، واستضافة داخل الجزائر أو إذن مسبق لأي نقل للخارج.

## Owner to-do
- [ ] `pip-audit` / `bandit` على جهاز فيه إنترنت
- [ ] ضبط `AMLG_SECRET_KEY` في السيرفر
- [ ] جدار ناري للخروج (S4)
- [ ] نسخ احتياطية مجدولة + تجربة استرجاع
- [ ] اختبار اختراق مستقل + مراجعة قانونية قبل أي بيانات حقيقية

## 3 عادات تحافظ على الأمان
1. حدّث المكتبات كل شهر وشغّل `pip-audit`.
2. لا تُدخل `.env` ولا ملف القاعدة ولا `secret.key` في git أبداً.
3. كل ميزة جديدة: «شكون يقدر يعيّط على هذا الـ route، وماذا يقدر يشوف؟» — وأضف اختباراً في `test_security_audit.py`.
