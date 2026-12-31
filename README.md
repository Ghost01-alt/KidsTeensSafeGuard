# Kids/Teens SafeGuard

Kids/Teens SafeGuard is a parental-control project. A parent uses a website to choose which websites and apps a child or teen may use. The Windows program and the Android app follow those rules on the device.

This repository holds the final versions of three parts: the parent website, the Windows 4.0.1 program, and the Android 2.1.0 app. Ready-to-install builds are in `downloads/`. The `python-lessons/` folder contains beginner Python lessons and study notes.

Signing keys, API keys, passwords, and user data are not included.

## What is in each folder

| Folder | What it is |
| --- | --- |
| `website/` | The parent website. It runs on Cloudflare as a Worker (a small server program). Parents log in here, manage devices, and download the apps. |
| `windows/` | The Windows 4.0.1 program, written in Python. It includes a built-in installer, a build script, a repair script, and tests. |
| `android/` | The Android 2.1.0 app, written in Java. It includes the app source, pictures, fonts, a build script, and a test. |
| `downloads/` | The ready-to-install Windows program and Android app. |
| `python-lessons/` | Beginner Python lessons, a runnable learning project, and HTML/PDF study notes. |

## Downloads

**Windows:** Open `downloads/KidsTeensSafeGuard-4.0.1.exe`, right-click it, choose **Run as administrator**, and follow the installer. After it is installed, enter the activation key from the parent website when the program asks for it.

**Android:** Copy `downloads/KidsTeensSafeGuard-2.1.0.apk` to the phone, open it, and allow install from this source if Android asks. Open the app and enter the activation key from the parent website.

## Website

1. In `website/wrangler.toml`, replace the placeholder D1 and KV IDs with your own.
2. For a new database, run the schema from the `website` folder:
   - `npx wrangler d1 execute DB --file=schema.sql --remote`
3. Upload each image and font in `website/assets/` to the FILES KV namespace, using the file name as the key.
4. In `website/worker.js`, replace the placeholder sender address `noreply@example.com` with your verified sender address.
5. Set the Resend secret: `npx wrangler secret put RESEND_API_KEY`
6. Deploy: `npx wrangler deploy`

The website can also serve the Windows and Android downloads from KV. Upload the files from `downloads/` to make those downloads available. The optional older `background.jpg` asset is not included.

## Windows

Run `build.bat` on Windows, or run `py -m PyInstaller KidsTeensSafeGuard.spec` from the `windows` folder. Run the resulting executable as administrator to install it; the installer is part of `KidsTeensSafeGuard.py`. `fix-safeguard.ps1` repairs an installation.

## Android

Requires JDK 17, Android SDK platform 34, Android build-tools 34.0.0, and zip. Set `JAVA_HOME` and `ANDROID_SDK_ROOT` for your computer.

Create your own signing key, or use your existing private key to publish updates to an already installed app. Set `SAFEGUARD_KEYSTORE` to the keystore path and `SAFEGUARD_KEY_ALIAS` to its alias (default: `safeguard`). Export `KSPW` with the keystore password, then run `bash android/build.sh`.

The clients currently point to the existing Kids/Teens SafeGuard website. Change their server addresses if you deploy your own copy.
