import "pe"

rule Suspicious_PE: pe anomaly {
    meta:
        description = "Detects suspicious PE files with an unusually high number of sections"
        severity = "Medium"
        author = "ELDShell"
        date = "2026-09-05"
    condition:
        pe.number_of_sections > 8
}