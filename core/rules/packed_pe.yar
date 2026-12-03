rule Possible_Packed_Executable: packing evasion {
    meta: 
        description = "Detects possible executable packing indicators"
        severity = "Medium"
        author = "ELDShell"
        date = "2026-09-05"
    strings:
        $upx1 = "UPX!" ascii wide
        $upx2 = "UPX0" ascii wide
        $upx3 = "UPX1" ascii wide

        $mpress = "MPRESS1" ascii wide

        $aspack1 = "ASPack" ascii wide
        $aspack2 = ".aspack" ascii wide

        $themida = "Themida" ascii wide
        $vmprotect = "VMProtect" ascii wide
        $petite = "Petite" ascii wide
        $fsg = "FSG!" ascii wide
    condition:
        1 of them
}