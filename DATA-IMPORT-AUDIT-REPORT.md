# تقرير: تدقيق قاعدة البيانات، تصحيح الاستيراد، وإصلاح المنتجات والخدمات — 15 ديسمبر 2026

## 1. الفحص الأولي
- **المحرّك:** SQLite (WAL). الملف `backend/data/amlg.sqlite3`، أو المسار في `AMLG_DATABASE`.
- **الترحيلات:** للأمام فقط، تُطبَّق عند التشغيل. كانت `001`→`008`، وأُضيف `009`.
- **43 جدولًا.** الكيانات السبعة موجودة: `user`، `org_user`، `p_user`، `transaction`، `product_service`، `qr_code`، `device`.
- **العلاقات السبع المطلوبة موجودة كمفاتيح أجنبية حقيقية:**
  - `org_user.user_id` ← `user`
  - `p_user.user_id` ← `user`
  - `transaction.sender_id` و`receiver_id` ← `user`
  - `transaction.product_id` ← `product_service`
  - `transaction.device_id` ← `device`
  - `transaction.qr_code_id` (= pr_code_id) ← `qr_code`
- `product_id` و`device_id` و`qr_code_id` اختيارية في المعاملة. المعاملة دون منتج صالحة (مُختبَر).
- **الفروقات بين المخطط الرسمي وقاعدة البيانات** في الجدول التالي. قرارك: نُبقي أسماء القاعدة، والقوالب والواجهة بالأسماء الرسمية.

| الرسمي | في قاعدة البيانات |
|---|---|
| USER.bank_acount_nuber (PK) | `user.bank_account_number` (UNIQUE)، والمفتاح `user_id` |
| ORG_USER.NIF (PK) | `org_user.tax_id_number` (UNIQUE) |
| P_USER.NIN (PK) | `p_user.id_number` (UNIQUE) |
| TRANSACTION.pr_code_id | `transaction.qr_code_id` |
| PRODUCT.max_price | `product_service.price` |
| QR_CODE.qr_exipiration | `qr_code.qr_expiration` |
| USER.avg_transaction_amount، transaction_rate_per_day، QR_CODE.qr_reuse_count | تُحسب من المعاملات (ليست مخزَّنة) |

## 2. النسخة الاحتياطية (قبل أي تعديل)
- **المكان:** `/home/claude/backups/full-20261215-0829/`، خارج مجلد المشروع:
  - `source.tgz`: المشروع كامل (193 ملفًا: الكود، الترحيلات، الإعدادات، القوالب، الشعارات).
  - `db-consistent.sqlite3`: نسخة متسقة بـ SQLite backup API.
  - `schema.sql`: المخطط.
- **التحقق:**
  - `integrity_check = ok`، 43 جدولًا.
  - العدد المسجَّل: 39 user، 33 p_user، 6 org_user، 387 transaction، 3 product، 8 qr_code، 34 device، 97 audit_log.
  - `manage.py restore-test`: `ok=True`، واسترجاع إلى نسخة مؤقتة ناجح، و0 أخطاء FK.
- **ملاحظة مهمة:** هذه نسخة من بيئة عملي. **قاعدة بياناتك على جهازك لا أصل إليها.** قبل تشغيل هذه النسخة عندك نفّذ:
  - `python manage.py backup` (تُحفظ في `AMLG_BACKUP_DIR` مع بصمة واختبار استرجاع)، **أو**
  - انسخ ملف القاعدة ومفتاح `secret.key` إلى مكان آمن.

  الترحيل 009 يُطبَّق تلقائيًا عند التشغيل، وهو إضافي فقط.

## 3. السبب الحقيقي لخطأ «Could not load this view»
- **السبب:** منذ إضافة دورة حياة QR، صفحة المنتجات تحسب الوقت المحلي لكل منتج بـ `ZoneInfo("Africa/Algiers")`.
  - على **Windows** لا توجد قاعدة مناطق زمنية إلا بحزمة `tzdata`، وهي لم تكن في `requirements.txt`.
  - فيرمي Python `ZoneInfoNotFoundError`، ويرجع `/api/products` الخطأ 500 بمجرد وجود منتج واحد. والقائمة الفارغة كانت تعمل.
- **إعادة الإنتاج:** بمحاكاة غياب قاعدة المناطق، رجع POST وGET الخطأ 500. على Linux لا يظهر.
- **الإصلاح:**
  - `app/timeutil.py` جديد: يستعمل `ZoneInfo`، وإن غابت القاعدة يرجع إلى UTC+01:00 الثابت للجزائر (لا توقيت صيفي منذ 1981) مع تحذير في السجل. لا يرمي أبدًا.
  - استُعمل في `qr_lifecycle.py` و`portal.py`.
  - أُضيف `tzdata==2025.2 ; sys_platform == "win32"` إلى المتطلبات.
- **معالجة الأخطاء عمومًا:** أي خطأ 500 يحمل الآن رقم مرجع يظهر في الرسالة ويُكتب مع التفاصيل في سجل الخادم، دون كشف أي تفاصيل داخلية للمتصفح.
- **التحقق:** الصفحة تعمل مع قاعدة فارغة، وحقول NULL، ومنتجات موجودة، ومنتجات بلا معاملات، وصلاحية المشاهد (اختبارات + Chrome).

## 4. تصحيحات الاستيراد
- **سبعة كيانات بالترتيب:** USER ← ORG_USER ← P_USER ← PRODUCT ← QR_CODE ← DEVICE ← TRANSACTION. كانت أربعة، وUSER مدمج.
- **الترويسة:**
  - فحص الأعمدة الإلزامية.
  - رفض العمود المكرر (حتى الاسم الرسمي مع بديله).
  - قبول الأسماء القديمة (`bank_account_number`، `price`، `qr_expiration`، `qr_code_id`، `transaction_id`…) مع إظهار الربط.
- **الأعمدة غير المعروفة لا تُهمَل بصمت:** تُعرض مع اقتراح (مثلًا `device_locaton2` ← `device_location`) أو بعبارة «قيمه لا تُستورد: احذفه أو حدّد مكانه».
- **التحقق لكل سطر مع رقم السطر:**
  - الأنواع: التاريخ ISO، الوقت HH:MM[:SS]، المبالغ بالدينار بخانتين عشريتين كحد أقصى، الأعداد الصحيحة، IP.
  - الإلزامي، والمفتاح الأساسي، والتكرار داخل الملف ومع القاعدة.
  - **المراجع:** المستخدم بالرقم البنكي أو بـ user_id، نوع المستخدم (P/ORG)، الشكل القانوني، الجهاز، رمز QR، المنتج.
- **معاينة:** أول 10 أسطر بعد الربط. «تحقق فقط» لا يكتب شيئًا.
- **الاستيراد:**
  - معاملة واحدة (`BEGIN IMMEDIATE`) كل شيء أو لا شيء. سطر صالح لا يُحفظ إذا فشل سطر آخر (مُختبَر).
  - يتطلب رمز 2FA جديدًا (step-up) كما كان (مُختبَر).
  - نفس الملف لا يُستورد مرتين.
- **سجل الاستيراد أوضح:** اسم الكيان الرسمي، الأسطر الصالحة/المقروءة، النتيجة، و**أول مشكلة** مع رقم السطر.
  - فسّرتُ «Clear import logs» بمعنى «سجلات واضحة»، لأن الطلب يمنع حذف السجلات. إذا قصدتَ زر مسح السجل، أخبرني: هذا حذف يحتاج موافقتك.

## 5. قوالب CSV المصحّحة
```
USER:        bank_acount_nuber,kind,phone_number,email,avg_transaction_amount,transaction_rate_per_day,usual_locations
ORG_USER:    NIF,commercial_name,legal_form,location,user_id
P_USER:      NIN,first_name,last_name,residence,user_id
PRODUCT:     product_id,type,name,max_price,stock_quantity,expires_at
QR_CODE:     qr_code_id,qr_status,qr_exipiration,qr_reuse_count
DEVICE:      device_id,device_IP,device_location
TRANSACTION: transaction_ID,transaction_type,transaction_date,transaction_time,transaction_amount,device_id,pr_code_id,sender_id,receiver_id,product_id
```

**حقلان ليسا في القائمة الرسمية (موضَّحان في القالب):**
- `USER.kind` تشترطه قاعدة البيانات ليكون المستخدم إما P_USER أو ORG_USER.
- `stock_quantity` و`expires_at` في PRODUCT حسب قرارك.

**مقبولة أيضًا دون أن تكون في القالب:**
- **TRANSACTION:** `ip` و`transaction_location` و`transaction_status` و`status_reason`. معلومات AML موجودة في القاعدة.
- **PRODUCT:** `category` و`payment_purpose` و`is_recurring` من الملفات القديمة. تُحفظ ولا تُرمى.

## 6. المنتجات والخدمات
- **القائمة:** الاسم، النوع، السعر الأقصى، المخزون، رمز QR، المعاملات. حالة فارغة واضحة.
- **البحث:** بالاسم أو المعرّف. **التصفية:** بالنوع.
- **الإنشاء والتعديل:** النموذج فيه `product_id` و`name` و`type` و`max_price` و`stock_quantity` و`expires_at`.
- **التفاصيل:** تعرض السعر الأقصى، التوفر، والرمز النشط.
- **`max_price`:** مبلغ بالدينار، ≥ 0، خانتان عشريتان كحد أقصى، حد أقصى للقيمة. الرسالة تحت الحقل نفسه.
- **الحذف محمي:** منتج مستعمل في معاملات أو رموزه مستعملة → 409.
- **`max_price` لم يعد يُخلط مع `transaction_amount`:** البوابة كانت تملأ مبلغ الدفع تلقائيًا بسعر المنتج. الآن تعرض «حتى X دج» ولا تملأ المبلغ.
- **العملة:** DZD هي العملة المضبوطة في المشروع (كل المبالغ في الكود بالدينار).

## 7. الحقول المُخفاة (لم يُحذف أي عمود ولا أي بيانات)
| الحقل | لماذا وُجد | أين يُستعمل | القرار |
|---|---|---|---|
| `category` | تصنيف المنتجات في الوثيقة القديمة | البوابة (عنوان صغير على بطاقة المنتج) | مُخفى من واجهة الموظفين والقوالب، **محفوظ** في القاعدة، لا يتغير عند التعديل |
| `payment_purpose` | غرض الدفع | البحث، البوابة | نفس الشيء |
| `is_recurring` | دفع متكرر | شارة «متكرر» في البوابة | نفس الشيء |
| `price` | اسم قديم | هو نفسه `max_price` | الاسم الرسمي في الواجهة والقوالب، والعمود باقٍ |

**لماذا لم أحذفها من القاعدة:** حذف عمود في SQLite يعني إعادة بناء الجدول، وهذا مخالف لقاعدة «عدم إسقاط الجداول أو إعادة إنشائها». ثم إن البوابة تستعملها في المنتجات الموجودة. يمكن حذفها لاحقًا بترحيل مخطَّط مع نسخة احتياطية **إن وافقت**.

## 8. الحقول المحتفظ بها وتصنيفها
| الجدول | إلزامي | اختياري | آلي | زائد / غير مستعمل / خاطئ الربط |
|---|---|---|---|---|
| USER | user_id (المفتاح)، bank_account_number، kind | phone_number، email، usual_locations (AML)، avg_transaction_amount_ref، transaction_rate_per_day_ref | created_at؛ bank_id (تعدد البنوك والصلاحيات) | كان الربط خاطئًا: القالب بأسماء القاعدة لا الرسمية ← صُحّح |
| P_USER | user_id، first_name، last_name، id_number (NIN) | residence | kind (اتساق التخصص) | — |
| ORG_USER | user_id، tax_id_number (NIF)، commercial_name، legal_form | location | kind | — |
| TRANSACTION | transaction_id، date، time، amount، sender_id، receiver_id، transaction_type (يُستنتج إن غاب) | device_id، qr_code_id، product_id، ip، transaction_location | device_ref، created_at، status_*، origin، created_by، execution_*، fingerprints والتوقيع (دورة الحياة والأمان) | qr_code_id = pr_code_id (ربط بالاسم الرسمي) |
| PRODUCT | product_id، name | type، price (max_price)، stock_quantity، expires_at | created_at | category، payment_purpose، is_recurring ← مُخفاة |
| QR_CODE | qr_code_id، qr_status | qr_expiration (qr_exipiration)، qr_reuse_count_ref | created_at، product_id، token، replaces_qr_id، status_* (دورة الحياة) | qr_reuse_count يُحسب |
| DEVICE | الثلاثة | — | — | — |

**حقول AML الواردة في القسم 8 من طلبك محفوظة كلها:**
- avg/rate: محسوبة، مع قيمتها المرجعية.
- usual_locations، transaction_type، transaction_amount، sender_id، receiver_id، device_id.
- pr_code_id، qr_reuse_count، qr_status، qr_exipiration.

قواعد الكشف لم تتغير، والقيم المرجعية لا يستعملها الكشف.

## 9. تغييرات قاعدة البيانات
- **`009_reference_profile.py` (إضافي، قابل للعكس):**
  - `user.avg_transaction_amount_ref` (INTEGER، بالسنتيم، ≥ 0)
  - `user.transaction_rate_per_day_ref` (REAL، ≥ 0)
  - `qr_code.qr_reuse_count_ref` (INTEGER، ≥ 0)
- **الأثر:** لا تغيير على أي سطر أو عمود موجود.
- **تحقق على نسخة من قاعدتك الاحتياطية:** بعد الترحيل كل الأعداد مطابقة، `integrity_check = ok`، و0 أخطاء FK.
- **لم يحدث:** لا حذف لسجلات، لا إسقاط لجداول، لا تغيير في المفاتيح الأساسية أو الأجنبية.

## 10. التحقق من الوحدات
| البيان | الملف CSV | القاعدة | API والواجهة |
|---|---|---|---|
| transaction_amount، max_price، avg_transaction_amount | DZD (خانتان عشريتان كحد أقصى) | INTEGER بالسنتيم | DZD (تحويل واحد في كل اتجاه: `parse_money` / `cents_to_amount`) |
| الكشف والتحليلات | — | تحسب بالسنتيم | تُعرض بالدينار |
| transaction_date | YYYY-MM-DD | ISO 8601 | ISO 8601 |
| transaction_time | HH:MM أو HH:MM:SS | HH:MM:SS دائمًا | HH:MM:SS |
| qr_reuse_count | عدد صحيح ≥ 0 | INTEGER | — |
| IP | IPv4/IPv6 مُفحوص | نص موحَّد | — |
| NIF، NIN، رقم الحساب | معرّفات نصية | TEXT (الأصفار البادئة محفوظة) | مُقنَّعة لمن لا يملك صلاحية |

**مُختبَر:** 1500.50 ← 150050 في القاعدة ← 1500.5 في الـ API. ومجموع التحليلات ولوحة القيادة = 3001.25 بالضبط.

## 11. نتائج الاختبار (منفَّذة فعليًا)
- **pytest: 300 ناجح، 0 فاشل، 0 متجاوز.** منها 30 اختبارًا جديدًا في `test_official_import.py`، وكلها ناجحة. تغطي:
  - القوالب السبعة.
  - استيراد الكيانات السبعة كلها.
  - المفاتيح، والمراجع، والتكرار.
  - الأعمدة المجهولة، والمعاينة، والملفات القديمة.
  - step-up للاستيراد.
  - المنتجات: الإنشاء، التعديل، التصفية، `max_price`، الحذف المحمي.
  - غياب قاعدة المناطق الزمنية، ومرجع الخطأ 500، والقاعدة الفارغة، والوحدات.
  - عمل لوحة القيادة والتحليلات والكشف على البيانات المستوردة.
- **الاختبارات السابقة (270):** كلها ناجحة دون حذف أو إضعاف أي اختبار. عُدّلت قائمة الترحيلات المتوقعة فقط بإضافة 009.
- **متصفح Chrome، 13 فحصًا، بلا أخطاء JavaScript:**
  - صفحة المنتجات تُحمَّل، والأعمدة والنموذج بدون الحقول الثلاثة.
  - رسالة خطأ `max_price`، والتصفية بالنوع.
  - 7 تبويبات استيراد، والعمود المجهول يُعرض، والمعاينة تظهر.
  - استيراد USER ثم P_USER ثم ORG_USER، وصفحة المستخدم بالقيم المرجعية.
  - الهاتف دون تجاوز للشاشة.
- **التباين والتجاوز:** 0 مشكلة (فاتح وداكن، 1440 و390 بكسل) على صفحات المنتجات والاستيراد والمستخدمين.
- `ruff`: نظيف.

## 12. ما بقي
1. **قاعدتك على جهازك:** خذ نسخة احتياطية قبل التشغيل (القسم 2).
2. **التحقق من `max_price` عند الدفع:** هل يُرفض الدفع الأكبر من السعر الأقصى؟ هذه قاعدة عمل جديدة لم أضفها دون موافقتك.
3. **حذف `category` و`payment_purpose` و`is_recurring` نهائيًا من القاعدة:** ممكن بترحيل مخطَّط، بعد موافقتك.
4. **«Clear import logs»:** إن كان المقصود حذف السجل، يحتاج موافقتك.
5. **`tzdata` على Windows:** شغّل `pip install -r requirements.txt` بعد التحديث. حتى بدونه لم تعد الصفحة تتعطل.

## الملفات
**جديدة:**
- `backend/app/timeutil.py`
- `backend/app/migrations/009_reference_profile.py`
- `backend/tests/test_official_import.py`
- `DATA-IMPORT-AUDIT-REPORT.md`

**معدّلة:**
- **الخادم:**
  - `services/importer.py`: سبعة كيانات، أسماء رسمية، معاينة، أعمدة مجهولة، تكرار.
  - `services/users.py`: استيراد USER وP_USER وORG_USER منفصلة، المراجع بالرقم البنكي، القيم المرجعية.
  - `services/catalog.py`: `max_price`، والحقول المخفاة محفوظة عند التعديل.
  - `services/portal.py` و`services/qr_lifecycle.py`: الوقت المحلي الآمن، و`max_price`.
  - `errors.py`: رقم مرجع للخطأ 500.
  - `api/admin.py`: مواصفة الاستيراد.
  - `requirements.txt` و`requirements.in`: `tzdata`.
- **الواجهة:**
  - `js/pages/catalog.js`: المنتجات.
  - `js/pages/settings.js`: الاستيراد.
  - `js/pages/admin-extra.js`: سجل الاستيراد.
  - `js/pages/users.js`: تفاصيل ناقصة، والقيم المرجعية.
  - `js/portal/pages.js`: السعر الأقصى، وإلغاء الملء التلقائي.
  - `css/app.css`، والترجمات `i18n-fr.js` و`i18n-ar.js` (51 نصًا).
- **الاختبارات:** `test_status.py` و`test_devices.py` (قائمة الترحيلات).
- **التوثيق:** `README.md`، `docs/API.md`، `docs/DECISIONS.md`، `tools/i18n/extra.txt`.

**محذوفة:** لا شيء.
