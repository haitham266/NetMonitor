# 📡 Net Microtik Monitor | مراقب الشبكة

**العربية** | [English](#english)

مراقبة لحظية لشبكات MikroTik من الجوال (Android) ومن ويندوز. مجاني ومفتوح المصدر.

## المزايا
- حالة الإنترنت وموارد الراوتر
- HOST و ACTIVE مع استهلاك كل مستخدم
- المودمات والأكسسات: بنق مستمر وتنبيه عند الانقطاع
- الواجهات: السرعة اللحظية والاستهلاك بالجيجا
- سجل الراوتر (LOG) لحظياً مع إشعار فوري للأخطاء الحمراء
- حفظ أكثر من راوتر والتبديل بينها
- اتصال واحد بالراوتر (لا يملأ سجل الراوتر بجلسات متعددة)

## التحميل
- الجوال (Android): ملف APK من صفحة [Releases](https://github.com/haitham266/NetMonitor-updates/releases).
- ويندوز: من تبويب **Actions** ← آخر عملية ناجحة ← **Artifacts** ← `NetMonitor-Windows`.

## المطلوب في الميكروتيك
- تفعيل خدمة `api` من IP → Services (المنفذ 8728)
- مستخدم بصلاحيات: `api, read, test, write`

## الخصوصية
التطبيق يتصل مباشرة بالراوتر الخاص بك. بيانات الدخول تبقى على جهازك.

## الترخيص
MIT، انظر ملف [LICENSE](LICENSE).

---

<a name="english"></a>
# Net Microtik Monitor

Real-time monitoring for MikroTik networks, from Android and Windows. Free and open source.

## Features
- Internet status and router resources
- HOST and ACTIVE users with per-user usage
- Modems and access points: continuous ping with an alert on outage
- Interfaces: live speed and usage in GB
- Live router LOG with instant notification for red (serious) entries
- Saved list of multiple routers
- A single connection to the router (does not flood the router log with many sessions)

## Download
- Android: download the APK from [Releases](https://github.com/haitham266/NetMonitor-updates/releases).
- Windows: open the **Actions** tab, pick the latest successful run, and download the `NetMonitor-Windows` artifact.

## MikroTik setup
- Enable the `api` service under IP → Services (port 8728)
- Use a user with the policies: `api, read, test, write`

## Privacy
The app connects directly to your own router. Login details stay on your device.

## License
MIT, see [LICENSE](LICENSE).
