rule Scheduled_Task_Persistence: persistence scheduled_task {
    meta:
        description = "Detects scheduled task persistence indicators"
        severity = "Medium"
        author = "ELDShell"
        date = "2026-09-05"
    strings:
        $schtasks = "schtasks.exe" ascii wide nocase
        $create = "/create" ascii wide nocase
        $schedule = "Schedule.Service" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and // Must be a PE (Windows Executable)
        $schtasks and ($create or $schedule)
}