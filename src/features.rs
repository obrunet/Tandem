//! Which imported functions and strings say something about what a function does.

use std::sync::LazyLock;

use regex::Regex;

use crate::store::Func;

const NETWORK: &[&str] = &[
    "socket",
    "connect",
    "bind",
    "listen",
    "accept",
    "accept4",
    "send",
    "recv",
    "sendto",
    "recvfrom",
    "sendmsg",
    "recvmsg",
    "getaddrinfo",
    "gethostbyname",
    "inet_pton",
    "inet_addr",
    "SSL_read",
    "SSL_write",
    "SSL_connect",
    "WSAStartup",
    "WSASocket",
    "WSAConnect",
    "WSASend",
    "WSARecv",
    "InternetOpen",
    "InternetOpenUrl",
    "InternetConnect",
    "InternetReadFile",
    "HttpOpenRequest",
    "HttpSendRequest",
    "WinHttpOpen",
    "WinHttpConnect",
    "WinHttpSendRequest",
    "WinHttpReadData",
    "URLDownloadToFile",
    "curl_easy_perform",
];
const FILE: &[&str] = &[
    "open",
    "open64",
    "openat",
    "fopen",
    "fopen64",
    "read",
    "write",
    "fread",
    "fwrite",
    "unlink",
    "remove",
    "rename",
    "mkdir",
    "opendir",
    "readdir",
    "CreateFile",
    "ReadFile",
    "WriteFile",
    "DeleteFile",
    "CopyFile",
    "MoveFile",
    "FindFirstFile",
    "MapViewOfFile",
];
const CRYPTO: &[&str] = &[
    "EVP_EncryptInit_ex",
    "EVP_DecryptInit_ex",
    "EVP_DigestInit_ex",
    "EVP_CipherInit_ex",
    "AES_encrypt",
    "AES_decrypt",
    "AES_set_encrypt_key",
    "AES_set_decrypt_key",
    "MD5",
    "MD5_Init",
    "MD5_Update",
    "SHA1",
    "SHA1_Init",
    "SHA256",
    "SHA256_Init",
    "SHA256_Update",
    "RC4",
    "RC4_set_key",
    "RSA_public_encrypt",
    "RSA_private_decrypt",
    "CryptEncrypt",
    "CryptDecrypt",
    "CryptHashData",
    "CryptAcquireContext",
    "BCryptEncrypt",
    "BCryptDecrypt",
    "BCryptHashData",
    "crypt",
];
const PROCESS: &[&str] = &[
    "system",
    "popen",
    "execl",
    "execlp",
    "execle",
    "execv",
    "execve",
    "execvp",
    "fork",
    "vfork",
    "posix_spawn",
    "CreateProcess",
    "ShellExecute",
    "ShellExecuteEx",
    "WinExec",
    "CreateRemoteThread",
    "WriteProcessMemory",
    "VirtualAllocEx",
    "NtCreateThreadEx",
    "dlopen",
    "LoadLibrary",
];
const ANTI_DEBUG: &[&str] = &[
    "ptrace",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
    "OutputDebugString",
    "prctl",
];

/// Where data from outside enters.
pub const SOURCES: &[&str] = &[
    "read",
    "recv",
    "recvfrom",
    "recvmsg",
    "fgets",
    "gets",
    "scanf",
    "fscanf",
    "sscanf",
    "fread",
    "getline",
    "getenv",
    "getchar",
    "fgetc",
    "getc",
    "readline",
    "SSL_read",
    "ReadFile",
    "WSARecv",
    "InternetReadFile",
    "WinHttpReadData",
    "GetWindowText",
    "GetDlgItemText",
    "GetCommandLine",
];

/// Where such data does damage, and how.
pub const SINKS: &[(&str, &str)] = &[
    ("strcpy", "BUFFER_OVERFLOW"),
    ("strcat", "BUFFER_OVERFLOW"),
    ("sprintf", "BUFFER_OVERFLOW"),
    ("vsprintf", "BUFFER_OVERFLOW"),
    ("gets", "BUFFER_OVERFLOW"),
    ("scanf", "BUFFER_OVERFLOW"),
    ("sscanf", "BUFFER_OVERFLOW"),
    ("fscanf", "BUFFER_OVERFLOW"),
    ("stpcpy", "BUFFER_OVERFLOW"),
    ("wcscpy", "BUFFER_OVERFLOW"),
    ("lstrcpy", "BUFFER_OVERFLOW"),
    ("lstrcat", "BUFFER_OVERFLOW"),
    ("memcpy", "UNCHECKED_LENGTH"),
    ("memmove", "UNCHECKED_LENGTH"),
    ("strncpy", "UNCHECKED_LENGTH"),
    ("alloca", "UNCHECKED_LENGTH"),
    ("system", "COMMAND_INJECTION"),
    ("popen", "COMMAND_INJECTION"),
    ("execl", "COMMAND_INJECTION"),
    ("execlp", "COMMAND_INJECTION"),
    ("execv", "COMMAND_INJECTION"),
    ("execve", "COMMAND_INJECTION"),
    ("execvp", "COMMAND_INJECTION"),
    ("WinExec", "COMMAND_INJECTION"),
    ("CreateProcess", "COMMAND_INJECTION"),
    ("ShellExecute", "COMMAND_INJECTION"),
    ("mktemp", "INSECURE_TEMP_FILE"),
    ("tmpnam", "INSECURE_TEMP_FILE"),
];

/// The printf family and which argument is the format.
pub const FORMATTERS: &[(&str, usize)] =
    &[("printf", 0), ("fprintf", 1), ("dprintf", 1), ("sprintf", 1), ("snprintf", 2), ("syslog", 1), ("vprintf", 0)];

/// `__isoc99_scanf` -> `scanf`, `__strcpy_chk` -> `strcpy`, `CreateFileW` -> `CreateFile`.
pub fn normalize_api(name: &str) -> String {
    let mut n = name.split('@').next().unwrap_or(name);
    n = n.trim_start_matches("__imp_").trim_start_matches("j_").trim_start_matches('_');
    for prefix in ["isoc99_", "isoc23_", "GI_", "libc_"] {
        // __libc_start_main is its own function rather than a variant of start_main.
        if !n.starts_with("libc_start") {
            n = n.strip_prefix(prefix).unwrap_or(n);
        }
    }
    n = n.strip_suffix("_chk").unwrap_or(n);
    let bytes = n.as_bytes();
    if bytes.len() > 2
        && matches!(bytes[bytes.len() - 1], b'A' | b'W')
        && bytes[bytes.len() - 2].is_ascii_lowercase()
        && bytes[0].is_ascii_uppercase()
    {
        n = &n[..n.len() - 1];
    }
    n.to_string()
}

static STRING_FLAGS: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    [
        ("CONTAINS_URL", r"(?i)\b(?:https?|ftp|wss?)://\S+"),
        ("CONTAINS_IP", r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
        ("ACCESSES_REGISTRY", r"(?i)\b(?:HKEY_|HKLM|HKCU|SOFTWARE\\)"),
        ("ACCESSES_SYSTEM_PATHS", r"(?i)^/(?:etc|root|proc|dev|var)/|\\windows\\|\\system32\\"),
        ("SECRET_STRINGS", r"(?i)\b(?:flag|pass(?:word|wd|phrase)?|secret|serial|licen[sc]e|key|token|admin)\b|\w+\{"),
        (
            "VERDICT_STRINGS",
            r"(?i)\b(?:correct|wrong|invalid|incorrect|congrat\w*|success|denied|granted|try again|nope)\b",
        ),
    ]
    .into_iter()
    .map(|(flag, re)| (flag, Regex::new(re).unwrap()))
    .collect()
});

/// Fills in `flags` and `risk` from the APIs and strings of the function.
pub fn classify(f: &mut Func) {
    let uses = |list: &[&str]| f.apis.iter().any(|a| list.contains(&a.as_str()));
    let mut flags: Vec<String> = vec![];
    let mut score = 0;
    let (network, file, crypto) = (uses(NETWORK), uses(FILE), uses(CRYPTO));
    for (on, flag, points) in [
        (network, "NETWORK", 2),
        (file, "FILE_IO", 1),
        (crypto, "CRYPTO", 1),
        (uses(PROCESS), "PROCESS", 2),
        (uses(ANTI_DEBUG), "ANTI_DEBUG", 1),
        (uses(SOURCES), "READS_INPUT", 1),
        (network && file, "POSSIBLE_EXFILTRATION", 2),
        (network && crypto, "ENCRYPTED_NETWORK", 1),
    ] {
        if on {
            flags.push(flag.into());
            score += points;
        }
    }
    let mut dangers: Vec<&str> =
        SINKS.iter().filter(|(api, _)| f.apis.iter().any(|a| a == api)).map(|(_, danger)| *danger).collect();
    dangers.sort();
    dangers.dedup();
    for danger in dangers {
        flags.push(format!("{danger}_RISK"));
        score += if danger == "UNCHECKED_LENGTH" { 1 } else { 3 };
    }
    for (flag, re) in STRING_FLAGS.iter() {
        if f.strings.iter().any(|s| re.is_match(s)) {
            flags.push(flag.to_string());
            score += 1;
        }
    }
    f.risk = match score {
        6.. => "high",
        3..=5 => "medium",
        _ => "low",
    }
    .into();
    f.flags = flags;
}

/// Calls to a printf-like function whose format is not a literal, in decompiled code.
pub fn nonliteral_formats(code: &str) -> Vec<String> {
    let mut out = vec![];
    for (name, index) in FORMATTERS {
        let call = Regex::new(&format!(r"\b(?:__)?{name}(?:_chk)?\(")).unwrap();
        for found in call.find_iter(code) {
            // A definition such as `int printf(char *format, ...)` is preceded by its type.
            let before = code[..found.start()].trim_end();
            let is_call = before.is_empty() || before.ends_with(['{', '}', ';', '=', '(', ',', ')', '!', ':']);
            let Some(args) = arguments(&code[found.end()..]) else { continue };
            // Fortified variants take a flag first, and those writing to a buffer its size as well.
            let extra = match (found.as_str().contains("_chk"), name.starts_with('s') && *name != "syslog") {
                (false, _) => 0,
                (true, false) => 1,
                (true, true) => 2,
            };
            let index = index + extra;
            if let Some(format) = args.get(index)
                && is_call
                && !format.contains('"')
                && !format.is_empty()
            {
                out.push(format!("{}{})", found.as_str(), args.join(", ")));
            }
        }
    }
    out
}

/// Splits `a, f(b, c), "d")...` at its top-level commas, up to the closing parenthesis.
fn arguments(text: &str) -> Option<Vec<String>> {
    let (mut depth, mut current, mut out) = (0, String::new(), vec![]);
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' | '\'' => {
                current.push(c);
                while let Some(d) = chars.next() {
                    current.push(d);
                    if d == '\\' {
                        current.extend(chars.next());
                    } else if d == c {
                        break;
                    }
                }
            }
            ')' if depth == 0 => {
                out.push(current.trim().to_string());
                return Some(out);
            }
            ',' if depth == 0 => out.push(std::mem::take(&mut current).trim().to_string()),
            _ => {
                depth += matches!(c, '(' | '[' | '{') as i32 - matches!(c, ')' | ']' | '}') as i32;
                current.push(c);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_names() {
        for (from, to) in [
            ("__isoc99_scanf", "scanf"),
            ("__strcpy_chk", "strcpy"),
            ("CreateFileW", "CreateFile"),
            ("__libc_start_main", "libc_start_main"),
            ("puts@GLIBC_2.2.5", "puts"),
            ("RSA", "RSA"),
        ] {
            assert_eq!(normalize_api(from), to);
        }
    }

    #[test]
    fn format_strings() {
        let code = "int f(void)\n{\n  printf(\"a, %s)\", x);\n  printf(&format);\n  snprintf(cmd, 0x80, \"echo %s\", x);\n  n = snprintf(b, 4, g(1, 2));\n}";
        assert_eq!(nonliteral_formats(code), ["printf(&format)", "snprintf(b, 4, g(1, 2))"]);
        let fortified =
            "x = 1;\n__snprintf_chk(s, 1, 1, 1, \"%s\", a);\n__printf_chk(1, a);\n__sprintf_chk(s, 1, 9, a);";
        assert_eq!(nonliteral_formats(fortified), ["__printf_chk(1, a)", "__sprintf_chk(s, 1, 9, a)"]);
        assert!(nonliteral_formats("int32_t printf(char const* format, ...)\n{").is_empty());
    }

    #[test]
    fn classification() {
        let mut f = Func {
            apis: vec!["system".into(), "fgets".into()],
            strings: vec!["Wrong password".into()],
            ..Default::default()
        };
        classify(&mut f);
        for flag in ["PROCESS", "COMMAND_INJECTION_RISK", "VERDICT_STRINGS", "SECRET_STRINGS"] {
            assert!(f.flags.iter().any(|x| x == flag), "{flag} missing from {:?}", f.flags);
        }
        assert_eq!(f.risk, "high");
    }
}
