"""Patch Sank6/Anisette-on-Wine harness/src/main.cpp to support both Microsoft Store
iCloud 15.10.39 (0x16d10 / 0x28400) and iCloud 15.11.50 (0x16d00 / 0x282e0)."""

import pathlib

p = pathlib.Path("/src/harness/src/main.cpp")
s = p.read_text(encoding="utf-8")

old = """    return register_client == base + 0x16d10 &&
        exported_string(aoskit, "kAOSMDOneTimePasswordHeaderName") != nullptr &&
        exported_string(aoskit, "kAOSMDMachineIdHeaderName") != nullptr &&
        byte_signature(base, 0x28400, {0x40, 0x55, 0x57, 0x41, 0x54, 0x41, 0x57}) &&
        byte_signature(base, 0x1080, {0x41, 0x57, 0x41, 0x56, 0x56, 0x57, 0x53}) &&
        byte_signature(base, 0x5a70, {0x56, 0xb8, 0x50, 0x10}) &&
        byte_signature(base, 0x7910, {0x56, 0xb8, 0x50, 0x10}) &&
        byte_signature(base, 0x5830, {0x56, 0x57, 0x53});
}

CopyOtpHeaders copy_otp_function(HMODULE aoskit) {
    const auto base = reinterpret_cast<std::uintptr_t>(aoskit);
    return reinterpret_cast<CopyOtpHeaders>(base + 0x28400);
}"""

new = """    const bool build_15_10 =
        register_client == base + 0x16d10 &&
        byte_signature(base, 0x28400, {0x40, 0x55, 0x57, 0x41, 0x54, 0x41, 0x57});
    const bool build_15_11 =
        register_client == base + 0x16d00 &&
        byte_signature(base, 0x282e0, {0x40, 0x55, 0x57, 0x41, 0x54, 0x41, 0x57});
    return (build_15_10 || build_15_11) &&
        exported_string(aoskit, "kAOSMDOneTimePasswordHeaderName") != nullptr &&
        exported_string(aoskit, "kAOSMDMachineIdHeaderName") != nullptr &&
        byte_signature(base, 0x1080, {0x41, 0x57, 0x41, 0x56, 0x56, 0x57, 0x53}) &&
        byte_signature(base, 0x5a70, {0x56, 0xb8, 0x50, 0x10}) &&
        byte_signature(base, 0x7910, {0x56, 0xb8, 0x50, 0x10}) &&
        byte_signature(base, 0x5830, {0x56, 0x57, 0x53});
}

CopyOtpHeaders copy_otp_function(HMODULE aoskit) {
    const auto base = reinterpret_cast<std::uintptr_t>(aoskit);
    const auto register_client = reinterpret_cast<std::uintptr_t>(
        GetProcAddress(aoskit, "AOSRegisterClientInfo")
    );
    const std::uintptr_t offset = (register_client == base + 0x16d00) ? 0x282e0 : 0x28400;
    return reinterpret_cast<CopyOtpHeaders>(base + offset);
}"""

if old not in s:
    raise SystemExit("error: expected AOSKit 15.10.39 snippet not found in main.cpp")
p.write_text(s.replace(old, new, 1), encoding="utf-8")
