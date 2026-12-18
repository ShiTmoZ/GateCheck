# GateCheck 3

Windows x64 utility for checking VPN Gate public relays with SoftEther VPN Client. It imports the open VPN Gate table, checks US relays first, and measures latency and HTTPS download speed through the VPN adapter.

## منابع رسمی

- [فهرست عمومی سرورهای VPN Gate](https://www.vpngate.net/en/)
- [دانلود SoftEther VPN Client همراه افزونهٔ VPN Gate برای ویندوز](https://www.vpngate.net/en/download.aspx)
- [مرکز دانلود رسمی SoftEther](https://www.softether.org/Download)
- [راهنمای اتصال با SoftEther](https://www.vpngate.net/en/howto_softether.aspx)

## راه‌اندازی

۱. روی ویندوز ۶۴ بیتی، کلاینت انگلیسی همراه افزونهٔ VPN Gate را نصب کنید. این نسخه برای SoftEther 4.44، مسیر نصب پیش‌فرض و کارت مجازی با نام `VPN` طراحی شده است.

۲. فایل `GateCheck3.exe` را از بخش **Releases** دریافت کنید. برنامه مستقل است و نصب جداگانه ندارد.

۳. در SoftEther پنجرهٔ **VPN Gate Public VPN Relay Servers** را باز کنید و **Refresh List** را بزنید. پنجره را باز نگه دارید. در GateCheck گزینهٔ «خواندن فهرست افزونه» را بزنید. در شروع برنامه یک فهرست نمونه از ۲۰۰ ردیف نمایش داده می‌شود. آدرس‌های آن ممکن است قدیمی باشند.

۴. پیش از شروع تست، VPNهای دیگر را خودتان قطع کنید و برنامه‌های حساس را ببندید. «بررسی همه» را بزنید. برای کاهش مصرف، سنجش خودکار سرعت را غیرفعال کنید و از «سرعت ردیف انتخابی» استفاده کنید.

۵. روی ردیف تأییدشده کلیک کنید و «اتصال در SoftEther» را بزنید. برنامه بررسی جاری را متوقف می‌کند و در صورت موفقیت پروفایل `GateLink_` را متصل نگه می‌دارد. اتصال را از داخل SoftEther قطع کنید.

## روش سنجش و محدودیت‌ها

- برنامه از طریق `vpncmd_x64.exe` سرورهای فهرست افزونه را به‌ترتیب، با اولویت آمریکا، امتحان می‌کند. در حالت کامل زمان انتظار بیشتر است و مسیرهای جایگزین نیز بررسی می‌شوند.
- برای ردیف‌های فقط UDP، برنامه از SoftEther درخواست NAT Traversal می‌کند. ستون UDP قابلیت اعلام‌شدهٔ سرور را نشان می‌دهد. نوع انتقال واقعی مستقلاً تأیید نمی‌شود.
- برنامه مسیر کارت مجازی را بررسی می‌کند و برای تأیید دسترسی به اینترنت ۸ کیلوبایت از Cloudflare دریافت می‌کند. مشکل DNS یا دسترسی به Cloudflare ممکن است باعث رد شدن یک سرور سالم شود.
- برای سنجش دقیق، برنامه حداکثر پنج پینگ به `1.1.1.1` می‌فرستد و میانهٔ سرعت حداقل دو نمونهٔ کامل از سه دانلود دو مگابایتی را نشان می‌دهد. هر تست سرعت تا ۶ مگابایت به‌علاوهٔ سربار مصرف می‌کند.
- هنگام تست، ترافیک سایر برنامه‌ها نیز ممکن است از سرورهای داوطلبانه عبور کند. همهٔ VPNها و پراکسی‌های فعال قابل شناسایی نیستند. پس از بسته‌شدن غیرمنتظره، پروفایل‌های آزمایشی `GateCheck_` را در کلاینت بررسی کنید.

## وضعیت نسخه

خواندن جدول افزونه با ۲۰۰ ردیف واقعی بررسی شده است. آزمون‌های آفلاین منطق برنامه را با جایگزین شبیه‌سازی‌شده بررسی می‌کنند. اتصال واقعی، NAT-T و سرعت‌سنجی سرتاسری هنوز آزمایش نشده‌اند.

## Build and offline checks

Run in Windows PowerShell or PowerShell 7 from the source directory with .NET Framework 4.x installed.

```powershell
. .\Build.ps1
.\TestOffline.ps1
```

The build produces `GateCheck3.exe`. The offline test generates a temporary C# harness with simulated connection commands. No GitHub token is required.

GateCheck is an independent project. It is not affiliated with VPN Gate or SoftEther.
