# PPTP2Socks

Userspace PPTP (MS-CHAPv2 + MPPE-128) client and Android controller for rooted Android 12+ devices (Magisk / KernelSU / APatch).

Google removed PPTP from Android 12+. **PPTP2Socks** brings PPTP back entirely in userspace without kernel PPP or routing table modifications, and supports **two modes**:

1. **Proxy Mode (for VPN Chaining):** Exposes a local **SOCKS5 proxy** (`127.0.0.1:10870`) without occupying Android's single VPN slot. You can chain another VPN client (such as **Arman VPN**, **NekoBox**, or **v2rayNG**) on top of it as an upstream SOCKS5 proxy, while `SO_MARK` protection prevents routing loops.
2. **System VPN / TUN Mode:** Runs PPTP directly as the system-wide VPN on Android (`VpnService` + raw IPv4 packet forwarding) with full TCP, UDP, DNS, and ICMP support.

---

## Traffic Flow

**Proxy Mode (Chained):**
```
Apps → Second VPN (TUN) → Upstream SOCKS5 (127.0.0.1:10870)
     → pptp2socks (gVisor + PPP/MPPE-128 over protected GRE/TCP)
     → PPTP Server → Internet
```

**VPN / TUN Mode (Standalone):**
```
Apps → PPTP2Socks VpnService (TUN)
     → pptp2socks (PPP/MPPE-128 over protected GRE/TCP)
     → PPTP Server → Internet
```

---

## Features (v2.0)

- **Multi-Profile Management:** Save, edit, duplicate, delete, and switch between multiple PPTP accounts/servers.
- **Two Operating Modes:** Switch between **SOCKS5 Proxy Mode** and **System VPN (TUN) Mode**.
- **Material 3 UI + Dynamic Color:** Light/Dark themes, live traffic stats & uptime, built-in latency/ping test, and live log viewer.
- **Quick Settings Tile:** Toggle PPTP2Socks directly from Android's quick settings panel.
- **Auto-Stop on Wi-Fi Change/Disconnect:** Optional battery-saving toggle to stop automatically when leaving Wi-Fi.
- **Bilingual UI:** English and Persian (فارسی).
- **Zero-Bloat Userspace Core:** Go binary (`arm64` & `armv7`) bundled inside the APK.

---

## معرفی (فارسی)

**PPTP2Socks** یک کلاینت کامل PPTP (با احراز هویت MS-CHAPv2 و رمزنگاری اجباری MPPE-128) برای گوشی‌های روت‌شدهٔ اندروید ۱۲ به بالا است (جایی که گوگل پشتیبانی PPTP را حذف کرده است).

### دو حالت کاری
1. **حالت پراکسی (Proxy Mode) برای چِین کردن:** یک پراکسی SOCKS5 محلی روی `127.0.0.1:10870` می‌سازد و اسلات VPN اندروید را اشغال نمی‌کند. می‌توانید VPN دوم (مثل Arman VPN، NekoBox یا v2rayNG) را به این پراکسی متصل کنید تا زنجیرهٔ ترافیک بدون حلقه (`SO_MARK`) برقرار شود.
2. **حالت VPN کل سیستم (TUN Mode):** بدون نیاز به VPN دوم، اتصال PPTP را مستقیماً برای کل گوشی فعال می‌کند.

---

## Building from Source

### 1. Build Go Core Binaries
```powershell
$env:CGO_ENABLED="0"; $env:GOOS="linux"; $env:GOARCH="arm64"
go build -trimpath -ldflags "-s -w" -o android/app/src/main/jniLibs/arm64-v8a/libpptp2socks.so ./cmd/pptp2socks

$env:GOARCH="arm"; $env:GOARM="7"
go build -trimpath -ldflags "-s -w" -o android/app/src/main/jniLibs/armeabi-v7a/libpptp2socks.so ./cmd/pptp2socks
```

### 2. Build Android APK
```powershell
cd android
gradle assembleDebug
```
