# What Ghidra found inside your iPod

I ran Ghidra on the iPod's own app files. It turned their machine code back into C-like code you can read.

- **Decompiled methods:** `~/ipod-decompiled/<App>/`, one `.c` file per method
- **Every function in an app:** `~/ipod-decompiled/<App>/_all-functions.txt`, a full list with addresses
- **Class headers (from class-dump):** `~/ipod-headers/<App>/`, the "table of contents" for each app
- **Ghidra project:** `~/ghidra-projects/ipod.gpr`, which you can open in the Ghidra window later if you want to click around

## How to read the decompiled files

A method like `SpringBoard::relaunchSpringBoard` is the C version of the Objective-C method `-[SpringBoard relaunchSpringBoard]`.

| You'll see | It means |
|---|---|
| `param_1` | `self`, the object the method belongs to |
| `param_2` | the method's own name (the selector); you can ignore it |
| `param_3`, `param_4` … | the method's real arguments |
| `_objc_msgSend(obj, PTR_s_name…)` | calling the method `name` on `obj` |
| `PTR_s_something_…` | a method name, written in the text after `PTR_s_` |
| `cf_Something` | a text string written into the app |
| `FUN_000230e0` | a function with no name left in the file |

## SpringBoard (the home screen): 10,718 functions

**`SpringBoard__relaunchSpringBoard.c`**: what happens when the home screen restarts (a "respring"):
1. It stops accepting touches (`beginIgnoringInteractionEvents`).
2. It hides the status bar.
3. It calls `_relaunchSpringBoardNow` after a delay. `0x40100000` is the number 4.0 stored as a decimal number, so the delay is 4 seconds.

**`SpringBoard__menuButtonUp_.c`**: what pressing the Home button does:
- **Hidden setting.** It first reads a preference called **`SBDisableHomeButton`**. If that's on, the Home button is ignored and it logs "Ignoring menu button events". Apple never showed this setting anywhere.
- It announces the press to the rest of the system (`SBMenuButtonPressedNotification`). Tweaks listen for this.
- It does nothing during an emergency call or a phone call. That's iPhone code left in the iPod's build.

**`SBApplicationIcon__setBadge_.c`**: how the red number on an app icon is set:
- A badge of 0 is treated as "no badge".
- The badge is saved, so it survives a restart (`SBApplicationPersistence`).
- Clearing a badge also clears that app's push notifications (`SBPushStore clearNotificationsForBundleID`).

**`SBIconController__iconTapped_.c`**: tapping an icon gets the icon object and passes it to `iconWasTapped:`, which starts the app launch (see `SBIconController___launchIcon_.c`).

**`SBAwayController__*`**: the lock screen ("away" is Apple's old internal name for it). This includes undimming the screen and handling the lock button.

## Safari: 4,969 functions

**`BrowserController__clearPrivateBrowsingData.c`**: what happens when you leave Private Browsing:
- It clears the search box and then deletes **every cookie in Safari** (`CFHTTPCookieStorageDeleteAllCookies`), not just the ones from private tabs. On iOS 6, using Private Browsing can log you out of sites you visited normally too.

**`BrowserController__userAgentForURL_.c`**: Safari doesn't choose its own browser ID (the "user agent" that sites see). It asks the current tab's web view. That's why tweaks that fake a newer browser hook the web view, not Safari itself.

**`BrowserController__loadURL_.c`** and **`BrowserController__goToAddress_fromAddressView_.c`**: what happens when you type an address and press Go. GoogleFix most likely hooks in around here.

## Settings: 2,317 functions

**`PrefsListController__setAirplaneMode_.c`**: the Airplane Mode switch doesn't do the work itself. It hands it to a shared `RadiosPreferences` object, which is the real control for every radio. A tweak or Cycript can call that object directly.

**`PSSystemConfigurationDynamicStoreWifiWatcher__*`**: how Settings watches whether Wi-Fi is on and which network you're on. That's where the Wi-Fi name in the main Settings list comes from.

**`FTDeviceSupport__supportsNonWiFiFaceTime.c`**: checks whether FaceTime may use cellular data. It's iPhone code that's also in the iPod's build.

## Music: 542 functions

The Music app itself is tiny. Almost all of its code lives in shared system libraries (MediaPlayer and iPodUI) that aren't in this file, so only three now-playing methods matched. To dig into music playback, the next step would be pulling those libraries out of the iPod's shared system cache.

## Try it live with Cycript

What Ghidra shows you, you can call on the running iPod. For example, this restarts the home screen by calling the same method you just read:

```bash
ssh ipod
```

Then, on the iPod:

```bash
cycript -p SpringBoard
```

Inside Cycript, type:

```
[[UIApplication sharedApplication] relaunchSpringBoard]
```

It restarts the home screen after the 4-second delay found above, so you can see the decompiled code doing exactly what it says.
