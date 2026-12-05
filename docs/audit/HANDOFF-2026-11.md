# یادداشت تحویل AROPL VPN

## پایه و قابلیت‌های برنامه

این کپی بر پایهٔ مخزن upstream [`armanlife/arman-vpn-client`](https://github.com/armanlife/arman-vpn-client)، شاخهٔ `main` و commit پایهٔ `984fcea` است. مجوز GPL-3.0 upstream در فایل `LICENSE` حفظ شده است. نام نمایشی Android و عنوان‌های Flutter به **AROPL VPN** تغییر کرده‌اند؛ نام پوشهٔ دادهٔ قدیمی دسکتاپ برای سازگاری حفظ شده است.

ورود Firefox/Mozilla همان جریان OAuth upstream است. در WebView Android/macOS ناوبری صفحهٔ اصلی اکنون به HTTPS origin دقیق `accounts.firefox.com` محدود است؛ پیوندهای بیرونی در مرورگر سیستم باز می‌شوند و پیام WebChannel به nonce تصادفی فریم اصلی مقید است. چون افزونهٔ WebView2 فعلی metadata لازم را ارائه نمی‌کند، ورود مرورگری Windows غیرفعال و فرم اعتبارنامه fallback است. هستهٔ Go به‌طور پیش‌فرض WARP داخلی را فعال می‌کند و قواعد WARP تلگرام را از مسیرهای مشخص عبور می‌دهند؛ حساب جداگانهٔ Cloudflare/WARP لازم نیست. کنترل بهینه‌سازی تماس گروهی Telegram در تجربهٔ اتصال اصلی Android قرار دارد، نه در صفحه‌ای جدا. پس از دریافت APK آزمایشی Debug ARM64 نسخهٔ 1.0.24، کاربر گزارش داد برنامه به‌درستی اجرا شد و ویس‌چت را باز کرد. این مشاهده روی دستگاه کاربر است و مستقلاً بازتولید نشده؛ بازشدن ویس‌چت به‌تنهایی عبور همهٔ ترافیک رسانه از WARP، حریم خصوصی شبکه یا پایداری تماس را تأیید نمی‌کند. پس از ممیزی، پوشهٔ `core/accounts/` از پشتیبان‌گیری خودکار و انتقال دستگاه Android مستثنا شد؛ خروجی‌گیری دستی داخل برنامه تغییر نکرده است.

## گیرکردن صفحهٔ آغاز و تغییر کد

در `app/lib/main.dart` مسیر Android اکنون بلافاصله `AndroidBootstrap` را با `runApp` اجرا می‌کند. این صفحه پیش از فراخوانی کانال‌های Android یا خواندن دیسک، نخستین فریم Flutter را نشان می‌دهد. مقداردهی بعدی timeout دارد و در صورت خطا دکمهٔ تلاش دوباره می‌آورد؛ مسیر دسکتاپ حفظ شده است. آزمون regression این رفتار و timeout هشت‌ثانیه‌ای را پوشش می‌دهد.

کاربر اجرای نسخهٔ Debug 1.0.24 روی دستگاه و بازشدن ویس‌چت را گزارش کرده است. در مقابل، Logcat نسخهٔ Release قبلی علت مستقیم صفحهٔ آغاز سیاه را نشان داد: snapshot داخل آن APK برای `arm64 linux` و بدون compressed pointers ساخته شده بود، درحالی‌که Flutter Android به snapshot با `arm64 android` و compressed pointers نیاز دارد. بنابراین Dart root isolate پیش از اجرای `main()` ساخته نمی‌شد و تغییر رابط به‌تنهایی نمی‌توانست APK اشتباه‌ساخته‌شده را درست کند. آزمون گزارش‌شدهٔ کاربر، مشکل APK قدیمی Release را نفی نمی‌کند.

## ساخت و آزمون

سورس اکنون روی نسخهٔ `1.0.24+247` است؛ Android versionCode برابر `2247` است. پس از اصلاح M2، `flutter analyze` بدون مورد تحلیل تمام شد، آزمون هدفمند `browser_signin_test.dart` موفق شد، هر ۲۳۴ آزمون Flutter سبز شدند و `:app:processDebugResources` موفق شد. آزمون Go قبلاً با `cd core && go test ./...` موفق بوده است. آزمون‌های regression، قواعد backup سه مسیر Android و اعتبارسنجی origin/frame/nonce/URL ورود FxA را پوشش می‌دهند.

در M3، شکست `startCore` یا نبودن هستهٔ در حال اجرا دیگر شروع VPN موفق گزارش نمی‌شود: سرویس خاموش می‌شود و خطا از `MainActivity` با `start_failed` به Flutter می‌رسد. آزمون `android_core_startup_test.dart` تبدیل `PlatformException(start_failed)` به `CoreApiException` را می‌سنجد.

در M4، `onStartCommand` سرویس را پیش از آغاز کار سنگین foreground می‌کند و راه‌اندازی هسته/تونل را به executor جدا می‌سپارد؛ پاسخ `setOn` تا موفقیت یا خطای واقعی معلق می‌ماند. tile و ویجت هم مسیر callback ناهمگام دارند، توقف حین آغاز بی‌اثر نمی‌ماند و خروج Activity دیگر `stopCore` را هم‌زمان روی رابط کاربری اجرا نمی‌کند. پس از M4، `flutter analyze` پاک، آزمون هدفمند `android_core_startup_test.dart` و هر **۲۳۶ آزمون Flutter** موفق، `:app:compileDebugKotlin` موفق و `git diff --check` پاک بود. هشدارهای Gradle/Kotlin چاپ‌شده deprecation/نسخهٔ آینده بودند، نه خطای build. آزمون دستگاه/شبیه‌ساز برای M3/M4 انجام نشده؛ این نتایج رفتار زمان‌بندی foreground و تونل را روی دستگاه واقعی اثبات نمی‌کنند. build/runtime مستقل macOS نیز انجام نشده است.

APK Release معتبر 1.0.24 در این محیط تولید نشد. میزبان فعلی Linux ARM64 است؛ Flutter 3.50.1 در cache این میزبان ابزار AOT لازم برای Android را در مسیر `linux-arm64/gen_snapshot` فراهم نمی‌کند و ابزار موجود `linux-x64/gen_snapshot` است. اجرای کامل snapshotter x86_64 با QEMU، حتی با `QEMU_GUEST_BASE=0x800000000000` که به‌عنوان workaround برای بعضی برنامه‌های x86_64 زیر QEMU گزارش شده، با SIGSEGV متوقف شد.[2] اجرای `gen_snapshot --version` به‌تنهایی موفق بود، اما این آزمون ساخت AOT را اثبات نمی‌کند. Flutter upstream نیز ساخت Android از میزبان Linux ARM64 را در وضعیت فعلی پشتیبانی‌شده نمی‌داند.[1]

ساخت Debug برای x86_64 از همین میزبان در QEMU پس از ۱۰ دقیقه timeout شد و APK خروجی نداد. دو APK آزمایشی ARM64 روی شبیه‌ساز Run Cloud که ABI آن x86_64 بود، به رابط قابل‌استفاده نرسیدند و با SIGSEGV در RenderThread متوقف شدند؛ خاموش‌کردن Impeller هم نتیجه را تغییر نداد. این نتیجه با گزارش موفق کاربر از دستگاه خودش تناقضی ندارد؛ آزمایش Run Cloud روی ABI متفاوت انجام شده بود. هیچ شبیه‌ساز فعالی باقی نمانده است.

APK قدیمی `1.0.23` با اندازهٔ 22,640,943 بایت و SHA-256 برابر `f87ae84d2fcff04e90d96f6aff259d5c54c43109d179e31328b3c872a10abd5d` هنوز در `/home/ubuntu/AROPL-VPN-1.0.23-arm64.apk` موجود است، اما مشکل شروع آن حل‌شده تلقی نمی‌شود و نباید به‌عنوان نسخهٔ اصلاح‌شده تحویل شود. APK Debug آزمایشی `1.0.24` به کاربر داده شد و او اجرای آن و بازشدن ویس‌چت را گزارش کرده است. فایل‌های Release نامعتبر 1.0.24 حذف شده‌اند؛ APK Release صحیحی که روی Run Cloud نیز تأیید شده باشد، در حال حاضر وجود ندارد.

برای ادامه، پروژه را روی میزبان واقعی x86_64 یا CI x86_64 بسازید تا Flutter ابزار AOT مخصوص Android را بدون QEMU اجرا کند. سپس APK ARM64 را از نظر versionName/versionCode، ABI، امضا و snapshot بررسی کنید و آن را روی دستگاه یا شبیه‌ساز ARM64 اجرا کنید. APK قدیمی با گواهی Android Debug امضا شده و برای انتشار عمومی/Play Store مناسب نیست؛ در این نوبت keystore انتشار یا APK Release تازه‌ای تحویل نشده است.

## شناسهٔ نصب Android مستقل

در `app/android/app/build.gradle.kts`، `applicationId` به `com.alirezaiwisi1.aropl.vpn` تغییر کرد تا AROPL کنار Arman VPN نصب شود. `namespace` و packageهای Kotlin/native به `com.arman.firefoxvpn` باقی مانده‌اند تا نام کلاس‌های Android و JNI هسته تغییر نکنند. پس از این تغییر `flutter analyze` پاک و هر 236 آزمون Flutter موفق بود؛ `:app:processDebugMainManifest` و `:app:compileDebugKotlin` نیز موفق شدند. ساخت کامل APK روی میزبان Linux ARM64 به‌خاطر NDK 30 خطای `Unknown host CPU architecture: aarch64` داد؛ برای APK باید از CI/میزبان x86_64 استفاده شود. آزمون نصب هم‌زمان روی دستگاه هنوز انجام نشده است.

## محیط و منابع

ساخت‌های این محیط از Flutter 3.50.1/Dart 3.14، Android API 36، NDK `30.0.16248370` و OpenJDK 21 استفاده کردند. `app/android/app/libs/core.aar` پیش‌تر برای `android/arm64` ساخته و بررسی شده است؛ شامل `jni/arm64-v8a/libgojni.so` است. باینری ARM64 موتور Aether/WARP نسخهٔ upstream `arman-v2.4.0-1` در `jniLibs/arm64-v8a/libaether.so` قرار دارد.

اعتبارنامهٔ موقت Run Cloud از محیط پاک و نشست‌های شبیه‌ساز آزاد شده‌اند. چون کلید دسترسی در گفت‌وگو وارد شده است، آن را از پنل سرویس لغو/تعویض کنید؛ مقدار آن در این یادداشت تکرار نشده است.

[1]: https://github.com/flutter/flutter/issues/177936 "Flutter Android builds from Linux ARM64 hosts"
[2]: https://github.com/NixOS/nix/issues/16184 "QEMU guest-base workaround"
