rule Detect_Classic_Process_Injector: injection process {
    meta:
        description = "Detects common Windows API patterns used in process injection"
        author = "ELDShell"
        date = "2026-09-05"
        threat_level = "Medium-High"

    strings:
        $api_open = "OpenProcess" ascii wide nocase
        $api_create = "CreateProcess" ascii wide nocase
        
        $api_alloc = "VirtualAllocEx" ascii wide nocase
        
        $api_write = "WriteProcessMemory" ascii wide nocase
        
        $api_thread = "CreateRemoteThread" ascii wide nocase
        $api_queue = "QueueUserAPC" ascii wide nocase
        $api_ctx = "SetThreadContext" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and // Must be a PE (Windows Executable)
        (($api_open or $api_create) and $api_alloc and $api_write and ($api_thread or $api_queue or $api_ctx))
}
