# iPod touch 4 (iOS 6.1.6) jailbreak: what's left for you

## Already done
- **Backup:** full iPod backup saved to `~/ipod-backup`.
- **Legacy iOS Kit:** downloaded to `~/Legacy-iOS-Kit`, with its dependencies installed.
- **SHSH blob for 6.1.6:** saved in `~/Legacy-iOS-Kit/saved/shsh/`.
- **Firmware:** official iOS 6.1.6 firmware from Apple (`iPod4,1_6.1.6_10B500_Restore.ipsw`) is in `~/Legacy-iOS-Kit/`, checksum verified. Apple still signs it, so the restore will work.

## What you do (about 15–20 minutes)
⚠️ This wipes the iPod. Charge it above 50% and use a good cable.

1. Unplug the iPod and plug it back in.
2. Run:
   ```bash
   cd ~/Legacy-iOS-Kit && ./restore.sh
   ```
   Enter your password when it asks.
3. In the menu, choose **Restore/Downgrade**, then **iOS 6.1.6**.
4. When it asks about the **Jailbreak option**, choose **Y / enable**.
5. When it asks for the IPSW, select `iPod4,1_6.1.6_10B500_Restore.ipsw` (it may find it automatically).
6. It builds a custom firmware, then tells you to enter **DFU mode**. Follow its on-screen countdown:
   - Hold **Home + Power** together for about 10 seconds.
   - Release **Power** but keep holding **Home** for about 10 more seconds.
   - The screen stays **black**. That's correct.
7. Wait for the restore to finish. The iPod reboots on its own.
8. Set up the iPod. **Cydia** appears on the home screen: open it once and let it set itself up.

## After the jailbreak
In Cydia, install **OpenSSH**. Then from Linux, replacing `IPOD_IP` with the iPod's IP address (Settings → Wi-Fi → tap your network):
```bash
ssh root@IPOD_IP
```
The default password is `alpine`. Change it right away with `passwd` for both `root` and `mobile`.

## If something goes wrong
- **Stuck on the Apple logo, or in recovery mode:** run `./restore.sh` again and redo the restore. The A4 chip can't be permanently bricked by this.
- **DFU timing failed:** retry it; it often takes a couple of tries.
