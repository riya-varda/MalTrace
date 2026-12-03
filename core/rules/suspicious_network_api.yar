rule Suspicious_Network_API: network c2 download{
    meta:
        description = "Detects network API calls that are commonly used in malware"
        severity = "Medium"
        author = "ELDShell"
        date = "2026-09-05"
    
    strings:
        $download1 = "URLDownloadToFileA" ascii wide
        $download2 = "URLDownloadToFileW" ascii wide

        $winhttp1 = "WinHttpOpen" ascii wide
        $winhttp2 = "WinHttpConnect" ascii wide
        $winhttp3 = "WinHttpOpenRequest" ascii wide
        $winhttp4 = "WinHttpSendRequest" ascii wide

        $wininet1 = "InternetOpenA" ascii wide
        $wininet2 = "InternetOpenW" ascii wide
        $wininet3 = "InternetConnectA" ascii wide
        $wininet4 = "HttpOpenRequestA" ascii wide
        $wininet5 = "HttpSendRequestA" ascii wide

        $socket1 = "WSAStartup" ascii wide
        $socket2 = "socket" ascii wide
        $socket3 = "connect" ascii wide
        $socket4 = "send" ascii wide
        $socket5 = "recv" ascii wide
    condition:
        uint16(0) == 0x5A4D and // Must be a PE (Windows Executable)
        (
            (1 of ($download*) and 2 of ($winhttp*, $wininet*, $socket*))
            or 3 of ($winhttp*, $wininet*, $socket*)
        )
        

}