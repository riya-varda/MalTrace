rule Suspicious_PowerShell_Execution: execution powershell download {
    meta:
        description = "Detects highly suspicious PowerShell command strings and downloads"
        date = "2026-09-05"
        author = "ELDShell"
        severity = "High"

    strings:
        $f1 = "-WindowStyle Hidden" ascii wide nocase
        $f2 = "-NoProfile" ascii wide nocase
        $f3 = "-ExecutionPolicy Bypass" ascii wide nocase
        $f4 = "-EncodedCommand" ascii wide nocase
        $f5 = "-NonInteractive" ascii wide nocase

        $m1 = "Invoke-Expression" ascii wide nocase
        $m2 = "IEX" fullword ascii wide nocase
        $m3 = "DownloadString" ascii wide nocase
        $m4 = "DownloadFile" ascii wide nocase
        $m5 = "Net.WebClient" ascii wide nocase
        $m6 = "FromBase64String" ascii wide nocase

        $fp1 = "chocolatey" ascii wide nocase

    condition:
        (2 of ($f*)) and (1 of ($m*)) and not ($fp1)
}
