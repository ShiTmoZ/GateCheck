# GateCheck 5.1

A Windows x64 desktop tool for testing public VPN Gate relays with SoftEther VPN Client. Filter by country and estimated network type, measure speed and latency, and connect to the selected relay.

[Download for Windows](https://github.com/ShiTmoZ/GateCheck/releases/latest) · [VPN Gate servers](https://www.vpngate.net/en/) · [SoftEther with VPN Gate plug-in](https://www.vpngate.net/en/download.aspx) · [SoftEther downloads](https://www.softether.org/Download)

## شروع سریع

۱. کلاینت انگلیسی SoftEther همراه افزونهٔ VPN Gate را در مسیر پیش‌فرض نصب کنید. نام کارت مجازی باید `VPN` باشد. برنامه برای ویندوز ۶۴ بیتی و کلاینت ۴٫۴۴ طراحی شده است.

۲. پنجرهٔ **VPN Gate Public VPN Relay Servers** را باز نگه دارید. فایل **GateCheck5.exe** را اجرا کنید و «همگام‌سازی» را بزنید.

۳. کشورها و نوع شبکه را انتخاب کنید. قبل از «تست کشورها» سایر VPNها و برنامه‌های حساس را ببندید. آزمون‌ها به ترتیب، با اولویت آمریکا و با مصرف حداکثر ۶ مگابایت دانلود آزمایشی برای هر سرور موفق انجام می‌شوند. ترافیک کل سیستم ممکن است از سرورهای عمومی عبور کند.

۴. دکمه‌های اتصال و سنجش سرعت ردیف انتخابی زیر جدول قرار دارند. برای قطع اتصال از SoftEther استفاده کنید.

## امکانات و محدودیت‌ها

- دریافت مستقیم جدول افزونه، تازه‌سازی دوره‌ای و ذخیرهٔ محلی سابقهٔ بررسی‌ها
- تخمین نوع شبکه با داده‌های محلی [IPtoASN](https://iptoasn.com/) تحت [PDDL 1.0](https://opendatacommons.org/licenses/pddl/1-0/). نوع شبکهٔ آدرس ورودی، خانگی بودن آدرس خروجی را تضمین نمی‌کند.
- امکان استفاده از پروفایل‌های از قبل ساخته‌شدهٔ VPN Jantit
- اسپلیت اختیاری برای دامنه‌های ایرانی و فهرست دلخواه. فقط پس از اتصال پایدار اجرا کنید. این قابلیت با دسترسی مدیر، مسیرهای موقت IPv4 در کل ویندوز می‌سازد. سایت‌های روی IP مشترک هم ممکن است مستقیم باز شوند. DNS مستقل مرورگر و IPv6 پوشش کامل ندارند. برای توقف در پنجرهٔ مسیریابی Q بزنید.
- [راهنمای کامل فارسی](README.txt)

## Build and test

Run in PowerShell on Windows x64 with the .NET Framework compiler installed.

```powershell
.\Test.ps1
.\LayoutTest.ps1
.\BatchTest.ps1
.\Split.ps1 -SelfTest
```

Test.ps1 builds GateCheck5.exe and runs offline checks. LayoutTest.ps1 checks control bounds and text widths off screen. The other tests simulate the queue and check bypass rules. Live VPN connections and elevated routing have not been verified in this release. The executable is unsigned.

GateCheck is independent of SoftEther, VPN Gate and VPN Jantit.
