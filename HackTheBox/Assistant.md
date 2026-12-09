# Assistant - Very Easy

* given scenario - we have PCA logs from a compromised system, which was accessed remotely without authorization

* unzip the given archive:

    ```sh
    unzip Assistant.zip
    # 'hacktheblue' password

    cd Assistant/C/Windows/appcompat/pca/

    ls -la
    ```

* we have a few [PCA (Program Compatibility Assessment) log files](https://www.sygnia.co/blog/new-windows-11-pca-artifact/) here - 'PcaAppLaunchDic.txt', 'PcaGeneralDb0.txt' & 'PcaGeneralDb1.txt' (empty file)

* the 'PcaAppLaunchDic.txt' file would include the filepath and the execution time in UTC format

* the 'PcaGeneralDb0.txt' file would contain process-related events

* we can view the 'PcaAppLaunchDic.txt' file first:

    ```js
    D:\setup.exe|2025-10-27 09:31:49.928
    E:\Exterro_FTK_Imager_(x64).exe|2026-02-16 19:40:54.609
    C:\Program Files\CodeMeter\Runtime\bin\CodeMeterCC.exe|2026-02-16 19:42:13.918
    C:\Windows\Installer\MSIA3F4.tmp|2026-02-16 19:44:41.618
    C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2510.14.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe|2026-03-04 14:49:39.141
    C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.23.20211.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe|2026-04-08 10:12:30.451
    C:\Users\cyberjunkie\Downloads\dotnet-runtime-9.0.13-win-x64.exe|2026-02-17 11:22:29.208
    C:\Program Files\WindowsApps\Microsoft.Windows.Photos_2025.11120.5001.0_x64__8wekyb3d8bbwe\Photos.exe|2026-02-17 11:27:48.626
    C:\Users\cyberjunkie\Downloads\windowsdesktop-runtime-9.0.13-win-x64.exe|2026-02-19 12:17:41.263
    C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.27.459.0_x64__8wekyb3d8bbwe\AppInstaller.exe|2026-02-22 19:25:18.528
    C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2507.26.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe|2026-02-22 20:56:11.492
    C:\Program Files\WindowsApps\Microsoft.MSIXPackagingTool_1.2024.405.0_x64__8wekyb3d8bbwe\MsixPackageTool.exe|2026-02-22 19:13:49.370
    C:\Users\cyberjunkie\Downloads\winsdksetup.exe|2026-02-22 19:27:02.022
    C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2501.31.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe|2026-02-22 16:33:15.082
    C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2510.14.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe|2026-03-04 18:06:26.595
    C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.18.10301.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe|2026-02-22 18:51:50.829
    C:\Windows\Temp\KAPE\KAPE\gkape.exe|2026-03-04 17:18:03.221
    C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2512.26.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe|2026-04-08 10:33:11.997
    C:\Users\cyberjunkie\Downloads\7z2600-x64.exe|2026-04-08 11:30:37.758
    C:\Users\cyberjunkie\Downloads\rclone-v1.73.3-windows-amd64\rclone.exe|2026-04-08 11:32:00.303
    C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.23.20211.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe|2026-04-08 11:40:16.828
    C:\Program Files\7-Zip\7zFM.exe|2026-04-08 11:37:07.600
    C:\Users\cyberjunkie\Downloads\Eraser 6.2.0.2996.exe|2026-04-08 11:42:11.726
    C:\Program Files\Eraser\Eraser.exe|2026-04-08 11:43:38.671
    C:\Users\cyberjunkie\Desktop\KAPE\gkape.exe|2026-04-08 12:00:25.475
    ```

* similarly, we can also check 'PcaGeneralDb0.txt' - this file shows the process view in the exact timeline order; both these files can be checked together for analysis

* here, we are given that the attacker had downloaded and installed an archive utility

* this tracks with the log indicating the '.exe' - ```C:\Users\cyberjunkie\Downloads\7z2600-x64.exe|2026-04-08 11:30:37.758```

* from the process logs, we can see that this '.exe' file has been mentioned multiple times

* it initially fails in installation, but at ```2026-04-08 11:30:39.242``` it succeeds

* after this, a command-line tool for data exfiltration was downloaded, as seen from this log - ```C:\Users\cyberjunkie\Downloads\rclone-v1.73.3-windows-amd64\rclone.exe|2026-04-08 11:32:00.303```

* this tool is CLI-based, but as it was executed via GUI, it left evidence of execution in the PSA logs

* the logs also show that this process was killed at ```2026-04-08 11:32:08```

* based on limited evidence, the data collection was likely started at ```2026-04-08 11:37:07``` - as it matches with the 7zip file manager logs

* using this timestamp, and the timestamp of '7zFM.exe' in the process logs, we can see that it took the attacker roughly 175.443 seconds (11:37:07.600 ~ 11:40:03.043) to conclude data collection

* after this, the tool ```C:\Program Files\Eraser\Eraser.exe``` was likely used to delete files and leave no traces on the system
