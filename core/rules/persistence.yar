rule Registry_Persistence:persistence registry {
    meta:
        description = "Detects common Windows registry persistence locations"
        severity = "High"
        author = "ELDShell"
        date = "2026-09-05"
    
    strings:
        $reg1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
        $reg2 = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" ascii wide nocase
        $reg3 = "Software\\Microsoft\\Windows\\CurrentVersion\\RunServices" ascii wide nocase
        $reg4 = "Software\\Microsoft\\Windows\\CurrentVersion\\RunServicesOnce" ascii wide nocase
        $reg5 = "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" ascii wide nocase
        $reg6 = "Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options" ascii wide nocase
        $reg7 = "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppInit_DLLs" ascii wide nocase
    condition:
        1 of them
}