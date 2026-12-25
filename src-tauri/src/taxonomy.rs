//! CVEDeck vulnerability taxonomy.
//!
//! Provides a curated catalogue of CTF / pentest categories (domains, bug
//! classes and languages) plus a signal-driven `classify` function that maps a
//! normalized CVE record onto the most relevant categories.
//!
//! Only the standard library and `serde` (derive) are used. All matching is
//! implemented with plain lowercase substring / word-boundary scanning.

#[derive(serde::Serialize, Clone, Copy)]
pub struct Category {
    /// kebab-case, unique, e.g. "pwn", "web", "lang-python", "sqli".
    pub slug: &'static str,
    /// display name, e.g. "Binary Exploitation", "Python".
    pub name: &'static str,
    /// exactly one of: "domain", "class", "lang".
    pub group: &'static str,
    /// <= 60 chars, punchy subtitle.
    pub tagline: &'static str,
    /// 2-4 sentences, expert: what it is + what CTF/pentest work looks like.
    pub description: &'static str,
    /// "lucide:<name>" or "si:<slug>" — guaranteed to resolve to an icon file.
    pub icon: &'static str,
    /// 0..360, used for gradient cover art; hues are spread so neighbours differ.
    pub hue: u16,
}

/// The full, ordered catalogue: domains, then bug classes, then languages.
pub fn categories() -> &'static [Category] {
    CATEGORIES
}

macro_rules! cat {
    ($slug:expr, $name:expr, $group:expr, $tag:expr, $icon:expr, $hue:expr, $desc:expr) => {
        Category { slug: $slug, name: $name, group: $group, tagline: $tag, icon: $icon, hue: $hue, description: $desc }
    };
}

static CATEGORIES: &[Category] = &[
    // ---------------------------------------------------------------- domains
    cat!("pwn", "Binary Exploitation", "domain", "Hijack native control flow",
        "lucide:binary", 8,
        "Exploitation of memory-unsafe native programs to corrupt state and seize control of execution. Work centres on crafting inputs that overwrite saved pointers, function tables or allocator metadata, then pivoting to a ROP/JOP chain or a `one_gadget` shell. In CTF this is the archetypal category: a provided binary plus a remote service, solved with pwntools and a debugger."),
    cat!("web", "Web Security", "domain", "Attack HTTP applications and APIs",
        "lucide:globe", 205,
        "Vulnerabilities in HTTP-facing applications, APIs and their server stacks. Spans injection, broken access control, SSRF and logic flaws reached through crafted requests. Pentest and CTF work means mapping routes, fuzzing parameters and chaining primitives into data exfiltration or RCE with Burp, ffuf and nuclei."),
    cat!("crypto", "Cryptography", "domain", "Break flawed cryptographic schemes",
        "lucide:key-round", 46,
        "Attacks against cryptographic primitives and their misuse: weak parameters, bad randomness, padding oracles, nonce reuse and homemade schemes. CTF challenges hand you ciphertext, an oracle or source and expect recovery of the key or plaintext. Tooling leans on SageMath, RsaCtfTool and bespoke math rather than off-the-shelf exploits."),
    cat!("reverse", "Reverse Engineering", "domain", "Recover logic from binaries",
        "lucide:scan-search", 280,
        "Static and dynamic analysis of compiled or obfuscated code to recover its logic, hidden keys or license checks. Involves disassembly, decompilation and emulation to understand an algorithm well enough to defeat or reimplement it. Core tools are Ghidra, IDA, radare2 and angr."),
    cat!("forensics", "Digital Forensics", "domain", "Reconstruct events from artifacts",
        "lucide:microscope", 160,
        "Recovery and interpretation of evidence from disk images, memory dumps, packet captures and log files. The task is to reconstruct what happened and extract the hidden artifact, often carving deleted data or decoding layered file formats. Volatility, Autopsy, Wireshark and binwalk dominate."),
    cat!("misc", "Miscellaneous", "domain", "Everything that defies a bucket",
        "lucide:shapes", 0,
        "A catch-all for challenges and findings that do not fit a cleaner category: scripting puzzles, esoteric formats, trivia and glue problems. Also the classifier's fallback when no signal is strong enough to commit. Approach is improvisational and tool-agnostic."),
    cat!("osint", "OSINT", "domain", "Hunt through public exposure",
        "lucide:eye", 190,
        "Open-source intelligence and the exposure flaws that leak it: user enumeration, metadata, public buckets and indexed secrets. CTF variants ask you to trace a person, place or account from scattered public breadcrumbs. Pentest overlap is reconnaissance and attack-surface mapping."),
    cat!("stego", "Steganography", "domain", "Decode data hidden in media",
        "lucide:images", 320,
        "Data concealed inside images, audio, video or documents, and the parsers that process such media. Challenges embed payloads in pixel LSBs, metadata, spectrograms or appended blobs. Overlaps with parser bugs in libpng, ImageMagick, ffmpeg and exiftool; tooling includes zsteg, steghide and stegseek."),
    cat!("mobile-android", "Android", "domain", "Break Android apps and the OS",
        "si:android", 120,
        "Security of Android applications, the runtime and the platform: insecure storage, exported components, intent abuse and native library bugs. Work means unpacking APKs, reading smali/Java and hooking the app at runtime. jadx, apktool, MobSF and Frida are the staples."),
    cat!("mobile-ios", "iOS", "domain", "Break iOS apps and the platform",
        "si:apple", 222,
        "Security of iOS/iPadOS apps and the platform: keychain misuse, insecure IPC, WebKit exposure and sandbox weaknesses. Analysis involves decrypting IPAs, inspecting Objective-C/Swift binaries and instrumenting with Frida/objection. Overlaps heavily with WebKit and kernel work on jailbreaks."),
    cat!("hardware-iot", "Hardware & IoT", "domain", "Firmware, routers and embedded",
        "lucide:cpu", 25,
        "Embedded devices, firmware and consumer IoT: routers, cameras, NAS and home gear. Flaws cluster around command injection in web UIs, hardcoded credentials and unsigned firmware. Work means extracting firmware with binwalk/unblob, emulating services and auditing cross-compiled binaries."),
    cat!("network", "Network Services", "domain", "Protocols and remote services",
        "lucide:network", 212,
        "Vulnerabilities in network services and protocols: SMB, SSH, RDP, DNS, SNMP, FTP and the like. The target is a listening port whose protocol handling can be abused for crash, bypass or RCE. Nmap with NSE, Metasploit and protocol-aware fuzzers are the entry points."),
    cat!("cloud", "Cloud", "domain", "AWS, Azure, GCP and SaaS",
        "lucide:cloud", 200,
        "Misconfiguration and abuse of cloud platforms and SaaS: over-permissive IAM, exposed storage, metadata SSRF and token theft. Engagements pivot from a single credential or role into lateral movement across managed services. Pacu, ScoutSuite, Prowler and provider CLIs lead the work."),
    cat!("active-directory", "Active Directory", "domain", "Own the Windows domain",
        "lucide:user-cog", 216,
        "Attacks against Windows domains: Kerberos, NTLM, AD CS, delegation and Exchange. The goal is to escalate from a foothold to Domain Admin via relaying, roasting, coercion and certificate abuse. BloodHound, Impacket, Certipy, Rubeus and NetExec define the toolkit."),
    cat!("windows-privesc", "Windows Privilege Escalation", "domain", "SYSTEM on a Windows host",
        "lucide:app-window", 228,
        "Local escalation on Windows from a low-privileged user to SYSTEM or admin. Vectors include service and DLL hijacking, unquoted paths, token impersonation and vulnerable drivers. WinPEAS, PrivescCheck, Seatbelt and LOLBAS references drive the hunt."),
    cat!("linux-privesc", "Linux Privilege Escalation", "domain", "Root on a Linux host",
        "si:linux", 40,
        "Local escalation on Linux/Unix from a user shell to root. Vectors include SUID binaries, sudo misconfig, writable paths, capabilities and cron abuse. LinPEAS, pspy and GTFOBins references are the standard aids, often paired with a kernel exploit."),
    cat!("kernel", "Kernel Exploitation", "domain", "Corrupt the OS core",
        "lucide:microchip", 15,
        "Exploitation of OS kernel code: drivers, syscalls and subsystems reachable from user space. Bugs are memory-corruption or logic flaws that yield ring-0 execution or privilege escalation. CTF supplies a custom module and a kernel image; work means heap grooming, KASLR defeat and crafting a ROP payload in kernel context."),
    cat!("blockchain", "Blockchain", "domain", "Smart contracts and wallets",
        "si:ethereum", 232,
        "Security of smart contracts, chains and wallets: reentrancy, access control, oracle manipulation and key handling. CTF challenges deploy a vulnerable contract and ask you to drain or hijack it. Foundry, Slither, Mythril and Echidna are the core tools."),
    cat!("ai-ml", "AI / ML", "domain", "LLM apps and ML pipelines",
        "lucide:brain-circuit", 292,
        "Security of ML systems and LLM-backed applications: prompt injection, insecure model deserialization, agent tool abuse and training-data exposure. Attacks range from jailbreaking a chatbot into tool misuse to loading a malicious pickle model. garak, promptfoo and manual payload craft lead testing."),
    cat!("containers", "Containers", "domain", "Docker, Kubernetes and escapes",
        "si:docker", 196,
        "Security of container runtimes and orchestration: Docker, containerd, runc and Kubernetes. Flaws enable escape to the host or lateral movement across a cluster via mounts, capabilities and exposed APIs. kube-hunter, trivy, deepce and CDK support the work."),
    cat!("wireless", "Wireless & RF", "domain", "Wi-Fi, Bluetooth and radio",
        "lucide:wifi", 185,
        "Attacks over radio links: Wi-Fi, Bluetooth, Zigbee and arbitrary RF. Covers handshake capture and cracking, rogue access points, BLE abuse and SDR-based protocol reversing. aircrack-ng, bettercap and SDR toolchains are typical."),
    cat!("ics-scada", "ICS / SCADA", "domain", "Industrial control systems",
        "lucide:factory", 30,
        "Industrial control systems and operational technology: PLCs, HMIs and protocols like Modbus and S7. Flaws are often unauthenticated control, weak protocols and fragile firmware with safety impact. Work blends network analysis, protocol fuzzing and vendor-specific tooling."),
    cat!("browser", "Browser Exploitation", "domain", "Engines, JITs and sandboxes",
        "lucide:panel-top", 262,
        "Exploitation of browser engines and their JavaScript JITs: V8, SpiderMonkey, JavaScriptCore plus the DOM and renderer. Bugs are typically type confusion or UAF leading to an addrof/fakeobj primitive and arbitrary read/write, then a renderer escape. Deeply tied to pwn and reverse engineering."),
    cat!("supply-chain", "Supply Chain", "domain", "Packages, CI/CD and builds",
        "lucide:package", 35,
        "Attacks on the software supply chain: malicious or typosquatted packages, dependency confusion, poisoned CI/CD and compromised build systems. The payload rides a trusted distribution channel into downstream consumers. osv-scanner, Dependabot and registry forensics support defence and research."),
    cat!("vpn-edge", "VPN & Edge Appliances", "domain", "Perimeter gear in the KEV crosshairs",
        "lucide:shield-alert", 352,
        "Internet-facing security and networking appliances: Fortinet, Ivanti, Citrix, Palo Alto, SonicWall, F5 and Cisco ASA. They concentrate an outsized share of actively exploited CVEs, usually unauthenticated path traversal or RCE on the management plane. A single bug yields a perimeter breach, so these dominate KEV."),
    cat!("telecom", "Telecom & Mobile Networks", "domain", "5G, LTE, VoIP and signalling cores",
        "lucide:radio-tower", 190,
        "Telecommunications infrastructure and protocols: 4G/5G cores and base stations, IMS and VoIP (SIP, RTP), SS7, Diameter and GTP signalling, baseband modems and SIM/eSIM. Bugs range from parser memory corruption in basebands and SIP stacks to unauthenticated control of core network functions. Work mixes protocol fuzzing, SDR labs (srsRAN, Open5GS) and Wireshark dissectors."),
    cat!("devsecops", "DevSecOps & CI/CD", "domain", "Pipelines, IaC and secrets",
        "lucide:workflow", 96,
        "Security of the delivery pipeline itself: CI/CD servers and runners, GitHub Actions and GitLab CI, infrastructure-as-code, artifact registries and secrets management. Typical flaws are poisoned pipeline execution, script injection through untrusted inputs, leaked tokens and over-privileged runners. Tooling: gitleaks/trufflehog, semgrep, trivy, checkov and the pipeline's own audit logs."),
    cat!("malware", "Malware Analysis", "domain", "Dissect hostile code",
        "lucide:biohazard", 350,
        "Analysis of malicious software and backdoored components: droppers, loaders, RATs, ransomware and trojanised packages. Work combines static triage (strings, imports, YARA), sandbox detonation and debugger-driven unpacking to extract configs, C2 and IOCs. CTF malware challenges hand you a sample or a memory image and ask for the hidden key, domain or flag; tools are Ghidra, x64dbg, FLARE-VM, CAPA and YARA."),
    cat!("firmware", "Firmware & Embedded", "domain", "Extract, emulate, exploit devices",
        "lucide:cpu", 30,
        "Security of the software baked into routers, cameras, BMCs, PLCs and boot chains: UEFI, bootloaders, RTOS images and vendor web panels. Work means pulling an image (vendor download, SPI flash dump, UART/JTAG), unpacking it with binwalk, then emulating it with QEMU/FirmAE to hunt command injection, hardcoded secrets and memory bugs. In CTFs it shows up as 'here is a .bin, find the backdoor'."),
    cat!("automotive", "Automotive", "domain", "Cars, CAN bus and ECUs",
        "lucide:car", 20,
        "Vehicle security: infotainment head units, telematics units, ECUs, key fobs and the CAN/UDS diagnostic protocols that tie them together. Bugs include unauthenticated diagnostic services, Bluetooth/Wi-Fi stack memory corruption in IVI systems and remote telematics takeovers. Practice uses ICSim, SocketCAN (can-utils), and CTFs such as the Car Hacking Village challenges."),
    cat!("game-hacking", "Game Hacking", "domain", "Cheats, anti-cheat and game engines",
        "lucide:gamepad-2", 300,
        "Attacks on game clients, servers and engines: memory editing, network protocol manipulation, save-file tampering and anti-cheat drivers that become kernel privilege-escalation primitives. CVEs cover engines (Unreal, Source), launchers and vulnerable anti-cheat drivers. CTF game challenges ship a Unity/Godot build where the flag is unlocked by patching logic with dnSpy, Cheat Engine or Frida."),
    cat!("macos", "macOS Security", "domain", "TCC, sandbox and XNU",
        "si:apple", 210,
        "Vulnerabilities in macOS: TCC privacy-control bypasses, Gatekeeper and notarization bypasses, sandbox escapes, XPC service abuse and XNU kernel bugs. Exploitation chains a user-land logic bug to a privileged helper or kernel primitive. Tooling: Hopper/Ghidra, lldb, Frida, and the objective-see utilities."),
    cat!("api-security", "API Security", "domain", "REST, GraphQL and gRPC",
        "lucide:plug", 175,
        "Flaws specific to machine-facing APIs, following the OWASP API Top 10: broken object- and function-level authorization, mass assignment, excessive data exposure, GraphQL introspection and batching abuse, and missing rate limits. Testing means recovering the schema (OpenAPI, introspection), then replaying and mutating requests with Burp, Postman, graphql-cop and Kiterunner."),
    cat!("radio-sdr", "Radio & SDR", "domain", "Sub-GHz, RFID, Bluetooth, satellites",
        "lucide:radio", 260,
        "Attacks on radio links outside classic Wi-Fi: sub-GHz remotes and garage doors (replay, rolling-code attacks), RFID/NFC badges, Bluetooth Low Energy, Zigbee/Z-Wave, LoRa, GPS spoofing and satellite downlinks. CTF radio challenges hand you an IQ capture to demodulate in GNU Radio, Universal Radio Hacker or inspectrum; hardware labs use HackRF, Flipper Zero and Proxmark3."),
    cat!("side-channel", "Side Channels", "domain", "Leak secrets through timing and hardware",
        "lucide:activity", 120,
        "Information leaks through observable behaviour rather than a logic bug: timing differences, cache attacks (Flush+Reload, Prime+Probe), speculative execution (Spectre, Meltdown, Downfall), power and EM analysis, and fault injection (glitching, Rowhammer). CTFs feature timing oracles on password checks, power traces to recover AES keys (ChipWhisperer) and cache-timing puzzles."),
    cat!("space", "Space & Satellites", "domain", "Ground stations, CubeSats, telemetry",
        "lucide:satellite", 230,
        "Security of space systems: satellite command and telemetry links, ground-station software, flight software frameworks (NASA cFS, F Prime) and the protocols between them (CCSDS). Vulnerabilities include unauthenticated telecommands and memory bugs in flight software. Hack-A-Sat style CTFs mix RF, reverse engineering and orbital mechanics."),
    cat!("databases", "Databases", "domain", "Engines and data stores",
        "lucide:database", 172,
        "Vulnerabilities in database engines and data stores: MySQL, PostgreSQL, MongoDB, Redis, Oracle and SQLite. Issues include authentication bypass, unsafe functions, deserialization and memory corruption in the native engine. Distinct from SQL injection in an application layered on top."),
    cat!("cms", "CMS & Plugins", "domain", "WordPress, Drupal, Joomla et al.",
        "si:wordpress", 206,
        "Content-management platforms and their plugin ecosystems: WordPress, Drupal, Joomla and friends. The platform core is usually hardened, so most real-world bugs live in third-party plugins and themes. A vast attack surface of PHP web flaws: SQLi, XSS, file upload and auth bypass."),
    cat!("virtualization", "Virtualization", "domain", "Hypervisor and VM escapes",
        "lucide:server-cog", 244,
        "Security of hypervisors and emulators: VMware ESXi/Workstation, Hyper-V, VirtualBox and QEMU. The prize is a guest-to-host escape via emulated device bugs or shared-component flaws. Research needs deep device-model knowledge and native exploitation skill."),
    cat!("email", "Email", "domain", "Mail servers and clients",
        "lucide:mail", 155,
        "Mail transfer agents and clients: Exim, Postfix, Sendmail, Zimbra, Roundcube and Exchange. Flaws range from unauthenticated RCE in message parsing to header injection and webmail XSS. Historically a source of wormable, pre-auth internet-wide bugs."),

    // ---------------------------------------------------------------- classes
    cat!("nosql-injection", "NoSQL Injection", "class", "Operator injection in document stores",
        "lucide:braces", 140,
        "Injection into NoSQL query languages, typically MongoDB operators (`$ne`, `$gt`, `$regex`, `$where`) smuggled through JSON bodies or `param[$ne]=` query strings. It yields authentication bypass, blind data extraction via regex oracles and, with `$where` or server-side JS, code execution. Test with Burp and nosqlmap; fix with strict schema validation and typed queries."),
    cat!("ldap-injection", "LDAP & XPath Injection", "class", "Inject into directory and XML queries",
        "lucide:folder-tree", 150,
        "Untrusted input concatenated into LDAP filters or XPath expressions, letting an attacker rewrite the query: `*)(uid=*))(|(uid=*` to bypass a login, or blind boolean extraction of directory attributes. Common in enterprise SSO portals and XML-backed apps. Fix by escaping per RFC 4515 and using parameterised XPath."),
    cat!("jwt-oauth", "JWT, OAuth & SSO Flaws", "class", "Forge tokens, hijack logins",
        "lucide:ticket", 40,
        "Broken token and federation logic: JWT `alg:none` or RS256->HS256 confusion, weak HMAC secrets, `kid`/`jku` header injection, OAuth redirect-URI and state flaws, SAML signature wrapping and missing audience checks. The result is account takeover or forged admin sessions. Tools: jwt_tool, hashcat mode 16500, Burp's JWT Editor and SAML Raider."),
    cat!("cache-poisoning", "Web Cache Poisoning & Deception", "class", "Make the CDN serve your payload",
        "lucide:layers", 195,
        "Abusing caches between the user and the application: unkeyed headers (`X-Forwarded-Host`) reflected into cached responses, parameter cloaking, and cache deception that stores a victim's private page under a static-looking URL. One request can poison every visitor. Test with Param Miner and the PortSwigger research techniques."),
    cat!("crlf-injection", "CRLF & Header Injection", "class", "Split responses, inject headers",
        "lucide:corner-down-left", 185,
        "Carriage-return/line-feed sequences (`%0d%0a`) injected into HTTP headers, logs or SMTP commands. Effects: response splitting, setting cookies, XSS through injected bodies, log forging and email header injection. Detect by fuzzing redirects and header-reflecting parameters with encoded CRLF variants."),
    cat!("clickjacking-cors", "CORS & Clickjacking", "class", "Abuse browser trust boundaries",
        "lucide:mouse-pointer-click", 215,
        "Misconfigured cross-origin policies: CORS that reflects any `Origin` with credentials, trusts `null` or suffix-matches domains, and pages framable without `X-Frame-Options`/`frame-ancestors`. Attackers read authenticated API responses cross-site or trick users into clicks. Test with a crafted Origin header in Burp and a framing PoC."),
    cat!("redos", "ReDoS", "class", "Catastrophic regex backtracking",
        "lucide:repeat", 30,
        "Regular expressions with nested or overlapping quantifiers (`(a+)+$`) that backtrack exponentially on crafted input, pinning a CPU core per request. Extremely common in npm/PyPI validation libraries. Find candidates with regexploit or recheck, and fix with linear-time engines (RE2) or rewritten patterns."),
    cat!("mass-assignment", "Mass Assignment & Logic Flaws", "class", "Set fields you should not",
        "lucide:list-checks", 70,
        "Frameworks that bind request parameters straight onto models let attackers set `isAdmin`, `role` or `balance`; related business-logic flaws break workflows (negative quantities, skipped steps, race-free coupon reuse). No payload signature — found by reading responses for hidden fields and replaying requests with extra parameters."),
    cat!("dll-hijacking", "DLL & Binary Planting", "class", "Load the attacker's library",
        "lucide:file-cog", 220,
        "A privileged program loads a library or executable from a location the attacker can write: DLL search-order hijacking, phantom DLLs, unquoted service paths, writable `PATH` entries, `LD_PRELOAD`/RPATH issues on Linux and dylib hijacking on macOS. Yields privilege escalation or persistence. Find with Procmon, PrivescCheck, WinPEAS and linpeas."),
    cat!("symlink", "Link Following & TOCTOU", "class", "Win the race on the filesystem",
        "lucide:link-2", 100,
        "Privileged code that follows symlinks, hard links or junctions an attacker controls, or checks a file and then uses it later. Classic outcomes: overwrite `/etc/shadow` or a system DLL, read root-only files, escalate via installers and AV engines. Exploit tooling: symboliclink-testing-tools (Windows), inotify-based race scripts on Linux."),
    cat!("insecure-randomness", "Insecure Randomness", "class", "Predict the unpredictable",
        "lucide:dices", 55,
        "Security tokens, keys or nonces generated from predictable sources: `Math.random`, `rand()` seeded with time, Mersenne Twister state recovery, short or reused IVs. Lets attackers predict password-reset tokens, session IDs or keys. CTF classics: recover MT19937 state from 624 outputs, brute-force a time seed."),
    cat!("sqli", "SQL Injection", "class", "Inject into SQL queries",
        "lucide:database-zap", 176,
        "Untrusted input concatenated into SQL lets an attacker alter query structure. Impact spans authentication bypass, full data exfiltration and, on some engines, file access or RCE. Detected and weaponized with sqlmap or hand-crafted UNION/boolean/time-based payloads."),
    cat!("xss", "Cross-Site Scripting", "class", "Run script in victims' sessions",
        "lucide:braces", 300,
        "Attacker-controlled data reflected or stored without encoding executes as script in a victim's browser. Enables session theft, request forgery in-context and UI redress. Found with dalfox or XSStrike and exploited via crafted DOM, reflected or stored sinks."),
    cat!("csrf", "Cross-Site Request Forgery", "class", "Force authenticated actions",
        "lucide:refresh-cw", 310,
        "A victim's browser is tricked into issuing state-changing requests to a site where they are authenticated, with no valid anti-CSRF token required. Leads to unwanted account or configuration changes. Testing checks token presence, binding and SameSite posture."),
    cat!("ssrf", "Server-Side Request Forgery", "class", "Make the server fetch for you",
        "lucide:waypoints", 198,
        "The server is coerced into issuing requests to attacker-chosen destinations, reaching internal services or cloud metadata. A classic pivot to the 169.254.169.254 IMDS for credential theft. Probed with interactsh/Gopherus and URL-parser bypass tricks."),
    cat!("xxe", "XML External Entity", "class", "Abuse XML entity expansion",
        "lucide:file-code", 148,
        "A permissive XML parser resolves attacker-defined external entities, enabling file read, SSRF and sometimes RCE or DoS. Out-of-band variants exfiltrate data to an attacker server. XXEinjector and manual DOCTYPE payloads drive exploitation."),
    cat!("ssti", "Server-Side Template Injection", "class", "Escape the template sandbox",
        "lucide:code-2", 286,
        "User input evaluated as part of a server-side template (Jinja2, Freemarker, Velocity, Twig) lets an attacker break out into code execution. Impact runs from information disclosure to full RCE via the language runtime. SSTImap and tplmap automate detection and escape."),
    cat!("deserialization", "Insecure Deserialization", "class", "Weaponize object graphs",
        "lucide:package-open", 40,
        "Untrusted serialized data is reconstructed into objects, invoking gadget chains that reach code execution. Prominent in Java, .NET, PHP and Python pickle. ysoserial, ysoserial.net, phpggc and marshalsec generate the payloads."),
    cat!("command-injection", "OS Command Injection", "class", "Smuggle shell commands",
        "lucide:terminal", 5,
        "Input reaches a shell or command interpreter without neutralization, letting an attacker append or alter OS commands. A direct route to RCE on the host. commix automates discovery; manual testing uses separators, substitution and blind out-of-band callbacks."),
    cat!("code-injection", "Code Injection", "class", "Inject into eval/OGNL/EL",
        "lucide:square-code", 20,
        "Input is evaluated as code by an interpreter or expression language: eval, OGNL, EL/SpEL or dynamic require. Distinct from OS command injection in that it runs inside the application runtime. Log4Shell/JNDI and Struts OGNL are canonical examples."),
    cat!("path-traversal", "Path Traversal", "class", "Escape the intended directory",
        "lucide:folder-tree", 55,
        "Insufficiently validated path input lets an attacker reference files outside the intended directory, including LFI and RFI. Reads secrets and source, and can reach RCE via log poisoning or include of attacker content. Dot-dot sequences, encodings and null bytes are the levers."),
    cat!("file-upload", "Unrestricted File Upload", "class", "Plant an executable file",
        "lucide:file-up", 62,
        "An upload feature accepts dangerous file types or fails to constrain storage, letting an attacker place a web shell or overwrite files. Often the shortest path to RCE on a web server. Exploitation plays with extensions, content-type, magic bytes and path control."),
    cat!("auth-bypass", "Authentication Bypass", "class", "Get in without valid creds",
        "lucide:lock-open", 345,
        "Flaws in the authentication mechanism let an attacker assume an identity without valid credentials: missing checks, logic errors, token forgery or default accounts. Includes broken session handling and MFA bypass. The outcome is pre-auth access to protected functionality."),
    cat!("idor", "Broken Access Control", "class", "Reach objects you shouldn't",
        "lucide:user-x", 330,
        "Authorization is not enforced per object or function, so an attacker reaches another user's data or privileged actions, classically by tampering with an identifier (IDOR). Covers missing function-level checks and forced browsing. Testing enumerates references and cross-tenant access."),
    cat!("open-redirect", "Open Redirect", "class", "Redirect to attacker domains",
        "lucide:route", 194,
        "A redirect target is taken from unvalidated input, sending users to an attacker-chosen site. Useful for phishing and as a component in OAuth token theft and SSRF filter bypass. Testing manipulates return/next/url parameters and header-based redirects."),
    cat!("prototype-pollution", "Prototype Pollution", "class", "Poison Object.prototype",
        "lucide:git-merge", 296,
        "A JavaScript merge or property-assignment routine lets an attacker write to Object.prototype, injecting properties inherited by all objects. Consequences range from DoS to privilege escalation, XSS and gadget-driven RCE in Node. Payloads target __proto__, constructor and prototype keys."),
    cat!("request-smuggling", "HTTP Request Smuggling", "class", "Desync front and back ends",
        "lucide:split", 210,
        "Disagreement between front-end and back-end servers on request boundaries (CL vs TE) lets an attacker smuggle a hidden request. Enables cache poisoning, request hijacking and bypass of front-end controls. Burp's smuggler tooling drives detection of CL.TE/TE.CL/TE.TE variants."),
    cat!("buffer-overflow", "Buffer Overflow", "class", "Overrun a stack or heap buffer",
        "lucide:memory-stick", 10,
        "A write past a buffer's bounds corrupts adjacent memory on the stack or heap, overwriting return addresses, pointers or allocator metadata. The classic road to native code execution. Exploited with pattern offsets, ROP chains and heap grooming under pwntools and GEF."),
    cat!("use-after-free", "Use-After-Free", "class", "Dangle a freed pointer",
        "lucide:recycle", 14,
        "Memory is used after being freed, so an attacker who reclaims that allocation controls the stale object's contents. A dominant bug class in browsers and kernels, yielding type confusion and arbitrary read/write. Exploitation grooms the heap to place a controlled object over the hole."),
    cat!("double-free", "Double Free", "class", "Free the same chunk twice",
        "lucide:copy-x", 18,
        "The same allocation is freed more than once, corrupting allocator freelists and enabling overlapping allocations. On glibc this seeds tcache/fastbin poisoning for an arbitrary-write primitive. A staple heap technique in pwn challenges."),
    cat!("integer-overflow", "Integer Overflow", "class", "Wrap arithmetic into a bug",
        "lucide:calculator", 48,
        "Arithmetic that exceeds a type's range wraps around, producing a wrong size or index. Frequently the precursor to an undersized allocation and a subsequent heap overflow. Found by auditing size computations and bounds math around allocations and loops."),
    cat!("format-string", "Format String", "class", "Abuse uncontrolled format args",
        "lucide:percent", 52,
        "Attacker-controlled data is used as a printf-family format string, exposing %x/%s reads and %n writes. Yields memory disclosure (including stack canaries and libc leaks) and arbitrary write. A classic CTF primitive for leaking and then overwriting GOT entries."),
    cat!("type-confusion", "Type Confusion", "class", "Mistake one type for another",
        "lucide:shuffle", 275,
        "Code treats an object as a different type than it actually is, so fields are interpreted incorrectly and bounds are mismatched. In JIT engines this directly yields addrof/fakeobj and arbitrary read/write. A leading browser and language-runtime exploitation class."),
    cat!("out-of-bounds", "Out-of-Bounds Access", "class", "Read or write past the edge",
        "lucide:scan-line", 12,
        "An index or pointer steps outside an allocation's bounds for a read or a write. OOB reads leak adjacent memory (as in Heartbleed); OOB writes corrupt it toward control-flow hijack. Rooted in missing or incorrect bounds checks in native code."),
    cat!("race-condition", "Race Condition / TOCTOU", "class", "Win the window between steps",
        "lucide:timer", 260,
        "Behaviour depends on the timing of concurrent operations, so an attacker interleaving steps reaches an inconsistent state. Time-of-check/time-of-use file races and double-fetch kernel bugs are typical. Exploitation hammers the narrow window, often with filesystem or signal tricks."),
    cat!("null-deref", "NULL Pointer Dereference", "class", "Crash on a null access",
        "lucide:circle-slash", 230,
        "Code dereferences a pointer that can be NULL, usually crashing the process for a denial of service. Occasionally exploitable where low memory can be mapped or in kernel context. Found by tracing unchecked return values and optional fields."),
    cat!("memory-leak", "Memory Leak", "class", "Exhaust memory over time",
        "lucide:droplet", 165,
        "Allocated memory is never released, so long-running or attacker-driven loops exhaust resources and degrade or crash the service. A reliability and availability problem more than a control-flow one. Detected with Valgrind/ASan and sustained load."),
    cat!("info-disclosure", "Information Disclosure", "class", "Leak data you shouldn't see",
        "lucide:file-search", 184,
        "Sensitive data is exposed through error messages, verbose responses, debug output, logs or predictable endpoints. Ranges from stack traces and internal paths to credentials and PII. Often the reconnaissance step that unlocks a heavier attack."),
    cat!("hardcoded-creds", "Hardcoded / Default Credentials", "class", "Keys baked into the product",
        "lucide:key", 44,
        "Credentials, API keys or cryptographic material are embedded in code or firmware, or ship as unchangeable defaults. Anyone with the binary or the product gains the secret. Recovered by stringing, decompiling firmware or consulting default-credential lists."),
    cat!("weak-crypto", "Weak Cryptography", "class", "Broken primitives and RNG",
        "lucide:key-square", 46,
        "Use of broken or misconfigured cryptography: obsolete ciphers and hashes, ECB mode, insufficient randomness, static IVs/salts or improper signature verification. Enables forgery, decryption or predictable token guessing. Assessed by reviewing algorithm choice, mode and key/nonce handling."),
    cat!("cert-validation", "Improper Certificate Validation", "class", "Trust a bad certificate",
        "lucide:file-key-2", 52,
        "TLS/X.509 validation is missing or flawed: skipped checks, unverified hostnames or accepted self-signed chains. Opens the door to man-in-the-middle interception of otherwise encrypted traffic. Detected by inspecting trust configuration and client verification code."),
    cat!("dos", "Denial of Service", "class", "Take the target down",
        "lucide:bomb", 358,
        "A flaw lets an attacker exhaust resources or crash the target, denying service to legitimate users. Causes include unbounded allocation, algorithmic complexity (ReDoS), recursion and reachable asserts. Impact-only: catalogued when availability is the main consequence."),
    cat!("privesc", "Privilege Escalation", "class", "Gain higher privileges",
        "lucide:arrow-up-from-line", 340,
        "A flaw lets an actor gain capabilities beyond those assigned: user to root/SYSTEM, or one role to a higher one. Generic elevation-of-privilege outcome spanning OS, application and container contexts. The usual second stage after an initial foothold."),
    cat!("rce", "Remote Code Execution", "class", "Run code on the target",
        "lucide:skull", 355,
        "The impact class in which an attacker runs arbitrary code on the target, typically remotely and often unauthenticated. The most severe outcome, reached through injection, deserialization or memory corruption. Tagged as the result rather than the root-cause bug."),
    cat!("sandbox-escape", "Sandbox Escape", "class", "Break out of the jail",
        "lucide:box", 250,
        "Code breaks out of an isolation boundary meant to contain it: a VM, container, browser renderer, interpreter sandbox or seccomp jail. The escape elevates from constrained execution to the host or a broader context. Central to browser, virtualization and container exploitation."),
    cat!("injection-other", "Other Injection", "class", "LDAP, XML and header injection",
        "lucide:syringe", 140,
        "Injection into interpreters and protocols outside the common web set: LDAP, XPath, NoSQL, CRLF/header, log and mail injection. Input alters the structure of a query or message to bypass controls or forge content. Grouped together as lower-frequency but impactful variants."),

    // ------------------------------------------------------------- languages
    cat!("lang-c", "C", "lang", "The memory-unsafe workhorse",
        "si:c", 200,
        "Vulnerable code written in C, the backbone of OS kernels, network daemons and embedded firmware. Manual memory management makes it the dominant source of buffer overflows, UAF and format-string bugs. The native language most CTF pwn challenges are compiled from."),
    cat!("lang-cpp", "C++", "lang", "Native power, native footguns",
        "si:cplusplus", 212,
        "Vulnerable code written in C++, powering browsers, game engines and performance-critical servers. Adds vtables, templates and RAII atop C's memory model, making type confusion and UAF especially prominent. Common in browser-engine and virtualization bugs."),
    cat!("lang-rust", "Rust", "lang", "Safe by default, unsafe on request",
        "si:rust", 18,
        "Vulnerable code written in Rust, whose ownership model eliminates most memory bugs in safe code. Residual issues live in `unsafe` blocks, logic errors and dependency flaws. Increasingly present in systems and crypto libraries."),
    cat!("lang-go", "Go", "lang", "Concurrent services at scale",
        "si:go", 190,
        "Vulnerable code written in Go, common in cloud infrastructure, containers and network services. Memory-safe, so bugs skew toward logic, path traversal, request handling and goroutine-related DoS. The implementation language of Docker, Kubernetes and much CNCF tooling."),
    cat!("lang-python", "Python", "lang", "Glue, web and ML",
        "si:python", 50,
        "Vulnerable code written in Python, spanning web frameworks, automation and the ML stack. Typical flaws are unsafe deserialization (pickle/YAML), SSTI, command injection via os/subprocess and path traversal. The default language of AI/ML tooling."),
    cat!("lang-java", "Java", "lang", "Enterprise and the JVM",
        "si:openjdk", 25,
        "Vulnerable code written in Java, the enterprise and Android-backend mainstay. Hotspots are insecure deserialization, expression-language injection (OGNL/SpEL) and JNDI, as in Struts and Log4Shell. The JVM ecosystem is a rich gadget-chain hunting ground."),
    cat!("lang-kotlin", "Kotlin", "lang", "Modern JVM and Android",
        "si:kotlin", 300,
        "Vulnerable code written in Kotlin, prevalent in modern Android apps and JVM backends. Shares the JVM's deserialization and injection surface while reducing some null-safety bugs. Analyzed alongside Java via the same bytecode tooling."),
    cat!("lang-javascript", "JavaScript", "lang", "The browser and beyond",
        "si:javascript", 54,
        "Vulnerable code written in JavaScript, running in browsers and across the web front end. Flaws include DOM XSS, prototype pollution and unsafe dynamic evaluation. The shared language of client-side exploitation and Node.js back ends."),
    cat!("lang-typescript", "TypeScript", "lang", "Typed JavaScript at scale",
        "si:typescript", 210,
        "Vulnerable code written in TypeScript, which compiles to JavaScript for web and Node services. Type checking catches some bugs but not injection, prototype pollution or logic flaws at runtime. Common in large front ends and VSCode extensions."),
    cat!("lang-nodejs", "Node.js", "lang", "Server-side JavaScript runtime",
        "si:nodedotjs", 130,
        "Vulnerable code targeting the Node.js runtime and its npm ecosystem. Characteristic issues are prototype pollution, command injection via child_process, path traversal and gadget-driven RCE. The server-side counterpart to browser JavaScript."),
    cat!("lang-php", "PHP", "lang", "The web's long tail",
        "si:php", 232,
        "Vulnerable code written in PHP, powering a huge share of the web including WordPress and legacy apps. Classic flaws are SQLi, file inclusion (LFI/RFI), object-injection deserialization and unrestricted upload. The dominant language behind CMS plugin bugs."),
    cat!("lang-ruby", "Ruby", "lang", "Rails and DSLs",
        "si:ruby", 356,
        "Vulnerable code written in Ruby, most visibly in Rails applications. Typical bugs are mass assignment, YAML/Marshal deserialization, SSTI and command injection via backticks/system. Rails' convention-driven design concentrates several of these."),
    cat!("lang-csharp", "C# / .NET", "lang", "The Microsoft stack",
        "si:dotnet", 275,
        "Vulnerable code written in C# on the .NET platform, across ASP.NET web apps and Windows software. Hotspots are BinaryFormatter/JSON deserialization, insecure typing and SQLi. ysoserial.net generates the gadget chains for .NET exploitation."),
    cat!("lang-swift", "Swift", "lang", "Apple's modern language",
        "si:swift", 28,
        "Vulnerable code written in Swift for iOS, macOS and server use. Memory-safer than Objective-C but still exposed via interop, logic bugs and unsafe pointer APIs. Analyzed within the iOS app and platform context."),
    cat!("lang-objective-c", "Objective-C", "lang", "Legacy Apple runtime",
        "si:apple", 218,
        "Vulnerable code written in Objective-C, the historic language of Apple platforms and still present in many apps and frameworks. Its C underpinnings and dynamic messaging expose memory corruption and logic flaws. Common in older iOS/macOS binaries under reverse engineering."),
    cat!("lang-perl", "Perl", "lang", "Scripts and CGI relics",
        "si:perl", 72,
        "Vulnerable code written in Perl, lingering in system scripts and legacy CGI. Signature issues are command injection via open/backticks, taint-mode gaps and format-string-like printf misuse. Frequently found in old network appliance management code."),
    cat!("lang-lua", "Lua", "lang", "Embedded scripting",
        "si:lua", 238,
        "Vulnerable code written in Lua, embedded in games, network devices and Redis/nginx extensions. Sandbox escapes and unsafe `load`/`loadstring` evaluation are the recurring themes. Often the scripting layer on top of a C host under attack."),
    cat!("lang-scala", "Scala", "lang", "Functional JVM",
        "si:scala", 6,
        "Vulnerable code written in Scala on the JVM, common in data platforms and backends. Inherits the JVM deserialization and injection surface while adding its own serialization libraries. Analyzed with the broader Java tooling."),
    cat!("lang-elixir", "Elixir", "lang", "BEAM concurrency",
        "si:elixir", 288,
        "Vulnerable code written in Elixir on the BEAM/Erlang VM, used in Phoenix web apps and messaging systems. Flaws tend toward atom exhaustion DoS, unsafe deserialization and template/logic issues. Shares runtime traits with Erlang."),
    cat!("lang-erlang", "Erlang", "lang", "Telecom-grade BEAM",
        "si:erlang", 350,
        "Vulnerable code written in Erlang on the BEAM VM, found in telecom, messaging and the SSH/OTP stack. Distribution protocol exposure and term deserialization are notable risks. Recent OTP SSH pre-auth RCE underlined its relevance."),
    cat!("lang-haskell", "Haskell", "lang", "Pure functional",
        "si:haskell", 268,
        "Vulnerable code written in Haskell, used in compilers, finance and tooling. Strong typing removes many bug classes, leaving logic errors, space-leak DoS and dependency flaws. Rare but present in the research and fintech space."),
    cat!("lang-dart", "Dart", "lang", "Flutter apps",
        "si:dart", 182,
        "Vulnerable code written in Dart, the language of Flutter mobile and web apps. Issues cluster around insecure storage, platform-channel misuse and dependency flaws in the Pub ecosystem. Assessed within the mobile app surface."),
    cat!("lang-r", "R", "lang", "Statistics and data",
        "si:r", 150,
        "Vulnerable code written in R, dominant in statistics and data science. Risks include unsafe deserialization of RDS/RData, command execution via system and package-supply issues on CRAN. Appears where analytics pipelines process untrusted data."),
    cat!("lang-julia", "Julia", "lang", "Scientific computing",
        "si:julia", 310,
        "Vulnerable code written in Julia, used in scientific and numerical computing. Exposure comes from deserialization, `eval` of untrusted expressions and native-interop bugs. A smaller but growing ecosystem with its own package registry."),
    cat!("lang-shell", "Shell", "lang", "Bash, sh and the glue",
        "si:gnubash", 64,
        "Vulnerable code written in shell (bash/sh), the glue of system administration and init scripts. Word-splitting, unquoted variables and `eval` make command injection endemic. Shellshock remains the emblematic example of its reach."),
    cat!("lang-powershell", "PowerShell", "lang", "Windows automation",
        "lucide:square-terminal", 224,
        "Vulnerable code written in PowerShell, the automation and administration language of Windows. Risks include injection via Invoke-Expression, insecure deserialization and over-trusted remoting. Central to both Windows tooling and offensive post-exploitation."),
    cat!("lang-sql", "SQL / PLSQL", "lang", "Stored procedures and engines",
        "lucide:database", 168,
        "Vulnerable logic written in SQL dialects and procedural extensions (PL/SQL, T-SQL, PL/pgSQL). Covers unsafe dynamic SQL in stored procedures and definer-rights privilege issues inside the database. Distinct from application-layer SQL injection."),
    cat!("lang-solidity", "Solidity", "lang", "EVM smart contracts",
        "si:solidity", 240,
        "Vulnerable code written in Solidity for the Ethereum Virtual Machine. Signature bugs are reentrancy, integer and access-control flaws, and unchecked external calls. The primary language behind smart-contract exploitation and DeFi losses."),
    cat!("lang-assembly", "Assembly", "lang", "Raw machine code",
        "lucide:binary", 2,
        "Vulnerable or hand-written assembly, encountered in bootloaders, shellcode, crypto and hot paths. Analysis is pure instruction-level reasoning about registers, stack and calling conventions. The medium in which pwn payloads and reverse-engineering ultimately resolve."),
    cat!("lang-zig", "Zig", "lang", "Modern systems C replacement",
        "si:zig", 30,
        "Vulnerable code written in Zig, a systems language positioned as a safer C. Manual memory management means residual overflow and UAF risk despite safety-checked builds. An emerging presence in low-level tooling."),
    cat!("lang-nim", "Nim", "lang", "Compiled and expressive",
        "si:nim", 58,
        "Vulnerable code written in Nim, a compiled language with Python-like syntax used for tooling and, notoriously, malware. Unsafe FFI, pointer operations and `exec`-style calls are the risk areas. Rare in CVE data but present in offensive tradecraft."),
    cat!("lang-groovy", "Groovy", "lang", "Dynamic JVM scripting",
        "si:apachegroovy", 100,
        "Vulnerable code written in Groovy, the dynamic JVM language behind Jenkins pipelines and Gradle builds. Its runtime metaprogramming makes sandbox escape and code injection a recurring concern. A frequent vector in CI/CD compromise."),
    cat!("lang-clojure", "Clojure", "lang", "Lisp on the JVM",
        "si:clojure", 108,
        "Vulnerable code written in Clojure, a Lisp on the JVM used in data and web backends. Risks include unsafe `read`/`eval` of untrusted forms and the JVM's deserialization surface. A niche but security-relevant functional stack."),
    cat!("lang-ocaml", "OCaml", "lang", "ML-family systems",
        "si:ocaml", 38,
        "Vulnerable code written in OCaml, used in compilers, verification and some finance systems. Strong typing limits bug classes to Marshal deserialization, FFI and logic errors. Packaged through the opam ecosystem."),
    cat!("lang-fsharp", "F#", "lang", "Functional .NET",
        "si:fsharp", 196,
        "Vulnerable code written in F#, the functional language on .NET. Shares the platform's deserialization and interop risks while favouring immutability. Analyzed within the broader .NET ecosystem."),
    cat!("lang-vb", "Visual Basic", "lang", "VB.NET, VBA and VBScript",
        "lucide:square-code", 206,
        "Vulnerable code written in the Visual Basic family: VB.NET, VBA macros and legacy VBScript. VBA macros are a perennial malware delivery vector, while VBScript history haunts old IE/Windows components. Still encountered across Office and legacy enterprise code."),
    cat!("lang-fortran", "Fortran", "lang", "Scientific legacy",
        "si:fortran", 140,
        "Vulnerable code written in Fortran, enduring in HPC and scientific computing. Fixed-size arrays and manual bounds handling leave overflow potential in number-crunching code. Rare in CVE feeds but significant in research infrastructure."),
    cat!("lang-cobol", "COBOL", "lang", "Mainframe business logic",
        "lucide:binary", 86,
        "Vulnerable code written in COBOL, still running core banking and government mainframe systems. Risks are buffer handling in fixed PICTURE fields and insecure integration shims to modern front ends. Scarce in public CVE data yet high-impact where present."),
    cat!("lang-delphi", "Delphi / Pascal", "lang", "Object Pascal apps",
        "si:delphi", 352,
        "Vulnerable code written in Delphi/Object Pascal, common in long-lived Windows desktop and industrial software. Manual memory and string handling expose overflow and format issues. Frequently met during reverse engineering of legacy binaries."),
    cat!("lang-wasm", "WebAssembly", "lang", "Portable bytecode",
        "si:webassembly", 100,
        "Vulnerable code compiled to or written for WebAssembly, run in browsers and edge runtimes. Linear-memory bugs from the source language survive into Wasm, and host-binding boundaries add their own risk. A growing sandbox and reverse-engineering target."),
    cat!("lang-crystal", "Crystal", "lang", "Ruby-like, compiled",
        "si:crystal", 346,
        "Vulnerable code written in Crystal, a compiled language with Ruby-like syntax. Manual interop and macro code can reintroduce memory and injection risks despite its type system. A small, modern ecosystem."),
    cat!("lang-vyper", "Vyper", "lang", "Pythonic smart contracts",
        "si:ethereum", 236,
        "Vulnerable code written in Vyper, a Python-like smart-contract language for the EVM. A deliberately restricted design, but compiler bugs (notably reentrancy-guard failures) have caused real losses. The second language of on-chain exploitation after Solidity."),
    cat!("lang-apex", "Apex", "lang", "Salesforce platform code",
        "lucide:cloud", 202,
        "Vulnerable code written in Apex, the Java-like language of the Salesforce platform. Risks are SOQL/SOSL injection, sharing-rule bypass and insecure callouts. A specialized SaaS development surface."),
];

// ===========================================================================
// Classification
// ===========================================================================

pub struct ClassifyInput<'a> {
    pub title: &'a str,
    pub description: &'a str,
    pub cwes: &'a [String],
    pub cpes: &'a [String],
    pub vendor: &'a str,
    pub product: &'a str,
    pub ecosystems: &'a [String],
    pub edb_platforms: &'a [String],
    pub msf_paths: &'a [String],
    pub kev: bool,
}

/// Return category slugs, deduplicated, strongest first; always >= 1.
pub fn classify(i: &ClassifyInput) -> Vec<&'static str> {
    let mut acc = Scorer::new();

    // --- CWE signals -------------------------------------------------------
    for raw in i.cwes {
        if let Some(n) = parse_cwe(raw) {
            for (slug, score) in cwe_signals(n) {
                acc.add(slug, *score);
            }
        }
    }

    // --- keyword signals (title + description) -----------------------------
    let mut hay = String::with_capacity(i.title.len() + i.description.len() + 2);
    hay.push_str(i.title);
    hay.push(' ');
    hay.push_str(i.description);
    let hay = hay.to_lowercase();
    for (needle, slug, score) in KEYWORDS {
        if word_contains(&hay, needle) {
            acc.add(slug, *score);
        }
    }

    // --- CPE signals -------------------------------------------------------
    let mut cpe_part_a = false;
    let mut cpe_part_oh = false;
    for cpe in i.cpes {
        let (part, vendor, product, target_sw) = parse_cpe(cpe);
        match part {
            "a" => cpe_part_a = true,
            "o" | "h" => cpe_part_oh = true,
            _ => {}
        }
        if !vendor.is_empty() || !product.is_empty() {
            for (slug, score) in product_signals(&vendor, &product) {
                acc.add(slug, score);
            }
        }
        // target_sw is a strong hosting-platform signal.
        for (slug, score) in target_sw_signals(&target_sw) {
            acc.add(slug, score);
        }
    }
    // Best-guess vendor/product from the caller.
    if !i.vendor.is_empty() || !i.product.is_empty() {
        let v = i.vendor.to_lowercase();
        let p = i.product.to_lowercase();
        for (slug, score) in product_signals(&v, &p) {
            acc.add(slug, score);
        }
    }
    let _ = (cpe_part_a, cpe_part_oh);

    // --- OSV ecosystem signals --------------------------------------------
    for eco in i.ecosystems {
        for (slug, score) in ecosystem_signals(&eco.to_lowercase()) {
            acc.add(slug, score);
        }
    }
    // Supply-chain only when the text actually indicates a malicious package.
    if word_contains(&hay, "typosquat")
        || word_contains(&hay, "malicious package")
        || word_contains(&hay, "dependency confusion")
        || word_contains(&hay, "supply chain")
        || word_contains(&hay, "supply-chain")
        || word_contains(&hay, "malicious code")
    {
        acc.add("supply-chain", 3);
    }

    // --- Exploit-DB platform signals --------------------------------------
    for plat in i.edb_platforms {
        for (slug, score) in edb_signals(&plat.to_lowercase()) {
            acc.add(slug, score);
        }
    }

    // --- Metasploit path signals ------------------------------------------
    for path in i.msf_paths {
        for (slug, score) in msf_signals(&path.to_lowercase()) {
            acc.add(slug, score);
        }
    }

    // --- outcome weighting -------------------------------------------------
    if i.kev {
        // Actively exploited: nudge the exploit-outcome and perimeter signals.
        if acc.has("vpn-edge") {
            acc.add("vpn-edge", 1);
        }
    }

    // --- finalize ----------------------------------------------------------
    let mut ranked = acc.ranked(); // score >= 2, sorted desc, stable

    // Guarantee at least one domain-group slug when anything matched.
    if !ranked.is_empty() && !ranked.iter().any(|s| is_domain(s)) {
        let inferred = infer_domain(&ranked);
        if !ranked.contains(&inferred) {
            ranked.push(inferred);
        }
    }

    if ranked.is_empty() {
        return vec!["misc"];
    }
    ranked.truncate(10);
    ranked
}

// --------------------------------------------------------------------------
// Scorer
// --------------------------------------------------------------------------

struct Scorer {
    items: Vec<(&'static str, i32)>,
}

impl Scorer {
    fn new() -> Self {
        Scorer { items: Vec::new() }
    }
    fn add(&mut self, slug: &'static str, score: i32) {
        for it in &mut self.items {
            if it.0 == slug {
                it.1 += score;
                return;
            }
        }
        self.items.push((slug, score));
    }
    fn has(&self, slug: &str) -> bool {
        self.items.iter().any(|it| it.0 == slug)
    }
    fn ranked(&self) -> Vec<&'static str> {
        let mut v: Vec<(&'static str, i32)> =
            self.items.iter().copied().filter(|it| it.1 >= 2).collect();
        // Stable sort by score descending; ties keep first-seen (priority) order.
        v.sort_by(|a, b| b.1.cmp(&a.1));
        v.into_iter().map(|it| it.0).collect()
    }
}

fn is_domain(slug: &str) -> bool {
    CATEGORIES
        .iter()
        .any(|c| c.slug == slug && c.group == "domain")
}

fn infer_domain(ranked: &[&'static str]) -> &'static str {
    const WEB_CLASSES: &[&str] = &[
        "sqli", "xss", "csrf", "ssrf", "xxe", "ssti", "path-traversal", "file-upload",
        "auth-bypass", "idor", "open-redirect", "request-smuggling", "command-injection",
        "code-injection", "deserialization", "injection-other", "prototype-pollution",
        "nosql-injection", "ldap-injection", "jwt-oauth", "cache-poisoning", "crlf-injection",
        "clickjacking-cors", "mass-assignment",
    ];
    const MEM_CLASSES: &[&str] = &[
        "buffer-overflow", "use-after-free", "double-free", "out-of-bounds",
        "format-string", "type-confusion", "integer-overflow", "null-deref",
    ];
    if ranked.iter().any(|s| WEB_CLASSES.contains(s)) {
        return "web";
    }
    if ranked.iter().any(|s| MEM_CLASSES.contains(s)) {
        return "pwn";
    }
    if ranked.iter().any(|s| *s == "weak-crypto" || *s == "cert-validation") {
        return "crypto";
    }
    "misc"
}

// --------------------------------------------------------------------------
// Text helpers
// --------------------------------------------------------------------------

/// Substring match with word boundaries for single words, plain substring for
/// phrases containing a space or hyphen. `needle` must already be lowercase;
/// `hay` must already be lowercase.
fn word_contains(hay: &str, needle: &str) -> bool {
    let nb = needle.as_bytes();
    let hb = hay.as_bytes();
    let Some(&first) = nb.first() else { return false };
    if nb.len() > hb.len() {
        return false;
    }
    let multi = nb.contains(&b' ');
    // Called hundreds of times per vulnerability: skip on the first byte, and
    // only then compare the rest.
    for (i, &c) in hb[..=hb.len() - nb.len()].iter().enumerate() {
        if c != first || &hb[i..i + nb.len()] != nb {
            continue;
        }
        if multi {
            return true;
        }
        let end = i + nb.len();
        if (i == 0 || !is_word_byte(hb[i - 1])) && (end >= hb.len() || !is_word_byte(hb[end])) {
            return true;
        }
    }
    false
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn parse_cwe(raw: &str) -> Option<u32> {
    // Accept "CWE-89", "cwe-89", "89". Ignore "NVD-CWE-*".
    let t = raw.trim();
    let digits: String = t.chars().rev().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    // Must be preceded by "CWE-" or be all digits, to avoid matching NVD-CWE-Other.
    let upper = t.to_uppercase();
    if upper.contains("CWE-OTHER") || upper.contains("NOINFO") || upper.contains("INSUFFICIENT") {
        return None;
    }
    let rev: String = digits.chars().rev().collect();
    rev.parse::<u32>().ok()
}

/// Parse a CPE 2.3 string into (part, vendor, product, target_sw), lowercased.
fn parse_cpe(cpe: &str) -> (&'static str, String, String, String) {
    // cpe:2.3:part:vendor:product:version:update:edition:lang:sw_edition:target_sw:target_hw:other
    let fields: Vec<&str> = cpe.split(':').collect();
    let part = match fields.get(2).map(|s| s.trim()) {
        Some("a") => "a",
        Some("o") => "o",
        Some("h") => "h",
        _ => "",
    };
    let get = |idx: usize| -> String {
        fields
            .get(idx)
            .map(|s| s.trim().to_lowercase())
            .filter(|s| s != "*" && s != "-" && !s.is_empty())
            .unwrap_or_default()
    };
    (part, get(3), get(4), get(10))
}

// --------------------------------------------------------------------------
// CWE -> signals
// --------------------------------------------------------------------------

type Sig = &'static [(&'static str, i32)];

fn cwe_signals(n: u32) -> Sig {
    match n {
        // --- Injection: SQL
        89 => &[("sqli", 3), ("web", 2)],
        564 => &[("sqli", 3), ("web", 2)],
        943 => &[("nosql-injection", 3), ("injection-other", 2), ("web", 1)],
        // --- Injection: XSS
        79 => &[("xss", 3), ("web", 2)],
        80 => &[("xss", 3), ("web", 2)],
        83 => &[("xss", 2), ("web", 2)],
        87 => &[("xss", 2), ("web", 1)],
        // --- CSRF / SSRF / XXE
        352 => &[("csrf", 3), ("web", 2)],
        918 => &[("ssrf", 3), ("web", 2)],
        611 => &[("xxe", 3), ("web", 2)],
        827 => &[("xxe", 2), ("web", 1)],
        776 => &[("xxe", 2), ("dos", 1)],
        // --- Template / code injection
        1336 => &[("ssti", 3), ("web", 2), ("code-injection", 1)],
        94 => &[("code-injection", 3), ("rce", 1)],
        95 => &[("code-injection", 3)],
        96 | 97 => &[("code-injection", 2)],
        917 => &[("code-injection", 3), ("web", 2)],
        // --- Deserialization
        502 => &[("deserialization", 3), ("rce", 1)],
        // --- Command injection
        77 => &[("command-injection", 3), ("web", 1)],
        78 => &[("command-injection", 3), ("rce", 1)],
        88 => &[("command-injection", 2)],
        624 => &[("code-injection", 2)],
        // --- Path traversal / inclusion
        22 | 23 => &[("path-traversal", 3), ("web", 1)],
        24 | 25 | 26 | 27 | 28 | 29 | 30 | 31 | 32 | 33 | 34 | 35 | 36 | 37 | 38 | 39 | 40 => {
            &[("path-traversal", 2)]
        }
        73 => &[("path-traversal", 2)],
        98 => &[("path-traversal", 2), ("web", 2), ("lang-php", 1)],
        // --- File upload
        434 => &[("file-upload", 3), ("web", 2)],
        // --- Authentication
        287 | 288 => &[("auth-bypass", 3)],
        289 => &[("auth-bypass", 2)],
        290 => &[("auth-bypass", 3)],
        291 => &[("auth-bypass", 2)],
        294 => &[("auth-bypass", 2)],
        303 | 304 | 305 => &[("auth-bypass", 2)],
        306 => &[("auth-bypass", 3)],
        307 => &[("auth-bypass", 1)],
        384 => &[("auth-bypass", 2)],
        521 => &[("auth-bypass", 1), ("weak-crypto", 1)],
        613 | 620 => &[("auth-bypass", 2)],
        640 => &[("auth-bypass", 2)],
        1390 => &[("auth-bypass", 3)],
        // --- Access control
        639 => &[("idor", 3)],
        284 => &[("idor", 2), ("auth-bypass", 1)],
        285 => &[("idor", 3)],
        862 | 863 => &[("idor", 3)],
        425 => &[("idor", 2), ("web", 1)],
        566 => &[("idor", 2)],
        // --- Open redirect
        601 => &[("open-redirect", 3), ("web", 2)],
        // --- Prototype pollution
        1321 => &[("prototype-pollution", 3), ("lang-javascript", 2)],
        // --- Request smuggling
        444 => &[("request-smuggling", 3), ("web", 2)],
        // --- Memory: overflow / OOB
        119 => &[("buffer-overflow", 3), ("pwn", 2)],
        120 => &[("buffer-overflow", 3), ("pwn", 2)],
        121 => &[("buffer-overflow", 3), ("pwn", 2)],
        122 => &[("buffer-overflow", 3), ("pwn", 2)],
        124 | 123 => &[("buffer-overflow", 2), ("pwn", 1)],
        787 => &[("out-of-bounds", 3), ("pwn", 2), ("buffer-overflow", 1)],
        788 => &[("out-of-bounds", 2), ("pwn", 1)],
        125 => &[("out-of-bounds", 3), ("pwn", 2)],
        126 | 127 => &[("out-of-bounds", 2), ("pwn", 1)],
        129 => &[("out-of-bounds", 1)],
        680 => &[("integer-overflow", 3), ("buffer-overflow", 1), ("pwn", 1)],
        // --- Integer
        190 => &[("integer-overflow", 3), ("pwn", 1)],
        191 => &[("integer-overflow", 3)],
        192 | 194 | 195 | 196 | 197 => &[("integer-overflow", 1)],
        369 => &[("dos", 2)],
        // --- Use-after-free / double-free
        416 => &[("use-after-free", 3), ("pwn", 2)],
        415 => &[("double-free", 3), ("pwn", 2)],
        824 => &[("use-after-free", 1), ("pwn", 1)],
        825 => &[("use-after-free", 1)],
        // --- Format string
        134 => &[("format-string", 3), ("pwn", 2)],
        // --- Type confusion
        843 => &[("type-confusion", 3), ("pwn", 2)],
        704 => &[("type-confusion", 1)],
        // --- NULL deref
        476 => &[("null-deref", 3), ("dos", 1)],
        // --- Race conditions
        362 => &[("race-condition", 3)],
        363 | 364 | 365 | 366 => &[("race-condition", 2)],
        367 => &[("race-condition", 3), ("symlink", 2)],
        // --- DoS / resource
        400 => &[("dos", 3)],
        770 => &[("dos", 2)],
        771 => &[("dos", 1)],
        772 => &[("memory-leak", 3), ("dos", 1)],
        401 => &[("memory-leak", 3), ("dos", 1)],
        404 => &[("memory-leak", 2)],
        459 => &[("memory-leak", 1)],
        674 => &[("dos", 2)],
        835 => &[("dos", 2)],
        1333 => &[("redos", 3), ("dos", 2)],
        409 => &[("dos", 1)],
        // --- Info disclosure
        200 => &[("info-disclosure", 3)],
        209 => &[("info-disclosure", 3)],
        532 => &[("info-disclosure", 3), ("forensics", 2)],
        538 => &[("info-disclosure", 2), ("osint", 2)],
        204 => &[("osint", 3), ("info-disclosure", 2)],
        548 | 527 | 530 | 540 | 615 | 1230 => &[("osint", 3), ("info-disclosure", 2)],
        359 => &[("info-disclosure", 2), ("osint", 2)],
        497 => &[("info-disclosure", 2)],
        212 | 213 => &[("info-disclosure", 2)],
        312 => &[("info-disclosure", 2), ("forensics", 2)],
        313 => &[("info-disclosure", 2), ("forensics", 2)],
        314 | 315 | 316 | 317 | 318 => &[("info-disclosure", 1), ("forensics", 1)],
        522 => &[("info-disclosure", 2), ("hardcoded-creds", 1)],
        526 => &[("info-disclosure", 1)],
        598 => &[("info-disclosure", 2), ("web", 1)],
        // --- Hardcoded / default creds
        798 => &[("hardcoded-creds", 3), ("reverse", 2)],
        259 => &[("hardcoded-creds", 3)],
        256 | 257 | 258 | 260 => &[("hardcoded-creds", 2)],
        321 => &[("hardcoded-creds", 3), ("crypto", 2), ("reverse", 1)],
        1392 => &[("hardcoded-creds", 3)],
        1393 => &[("weak-crypto", 2), ("hardcoded-creds", 1)],
        // --- Weak crypto
        326 => &[("weak-crypto", 3), ("crypto", 2)],
        327 => &[("weak-crypto", 3), ("crypto", 2)],
        328 => &[("weak-crypto", 3), ("crypto", 2)],
        916 => &[("weak-crypto", 3), ("crypto", 2)],
        759 | 760 => &[("weak-crypto", 2), ("crypto", 1)],
        330 => &[("insecure-randomness", 3), ("weak-crypto", 2), ("crypto", 1)],
        331 => &[("insecure-randomness", 3), ("weak-crypto", 2), ("crypto", 1)],
        335 | 336 | 337 | 338 | 339 | 340 => &[("insecure-randomness", 3), ("weak-crypto", 1), ("crypto", 1)],
        323 => &[("weak-crypto", 2), ("crypto", 1)],
        347 => &[("weak-crypto", 3), ("crypto", 2), ("cert-validation", 1)],
        1240 => &[("weak-crypto", 2), ("crypto", 1)],
        780 => &[("weak-crypto", 1), ("crypto", 1)],
        // --- Certificate validation
        295 => &[("cert-validation", 3), ("crypto", 2)],
        296 | 297 | 298 => &[("cert-validation", 2), ("crypto", 1)],
        299 => &[("cert-validation", 2), ("crypto", 1)],
        599 => &[("cert-validation", 3), ("crypto", 2)],
        // --- Privilege escalation
        266 | 267 | 268 | 269 => &[("privesc", 3)],
        250 => &[("privesc", 3)],
        271 | 272 | 273 | 274 => &[("privesc", 2)],
        276 => &[("privesc", 2)],
        732 => &[("privesc", 2), ("info-disclosure", 1)],
        427 => &[("dll-hijacking", 3), ("privesc", 2), ("windows-privesc", 1)],
        428 | 426 | 114 => &[("dll-hijacking", 3), ("privesc", 2), ("windows-privesc", 1)],
        // --- LLM / AI
        1426 => &[("ai-ml", 3)],
        1427 => &[("ai-ml", 3)],
        // --- Other injection
        90 => &[("ldap-injection", 3), ("injection-other", 2), ("web", 1)],
        643 | 652 => &[("ldap-injection", 3), ("web", 1)],
        91 => &[("injection-other", 2), ("xxe", 1)],
        93 => &[("crlf-injection", 3), ("web", 1)],
        113 => &[("crlf-injection", 3), ("web", 1)],
        644 => &[("crlf-injection", 2), ("web", 1)],
        915 => &[("mass-assignment", 3), ("api-security", 2), ("web", 1)],
        840 | 841 => &[("mass-assignment", 3), ("web", 1)],
        1021 => &[("clickjacking-cors", 3), ("web", 2)],
        942 | 346 => &[("clickjacking-cors", 3), ("web", 2)],
        524 | 525 | 349 => &[("cache-poisoning", 2), ("web", 1)],
        59 | 61 | 62 | 64 => &[("symlink", 3), ("privesc", 2)],
        1236 => &[("injection-other", 2), ("web", 1)],
        208 | 385 | 1300 | 1303 | 1264 => &[("side-channel", 3), ("info-disclosure", 1)],
        203 => &[("osint", 2), ("side-channel", 2), ("info-disclosure", 1)],
        506 | 507 | 508 | 510 | 511 | 512 | 912 => &[("malware", 3), ("supply-chain", 1)],
        1191 | 1242 | 1244 | 1263 => &[("firmware", 2), ("hardware-iot", 2)],
        117 => &[("injection-other", 2), ("forensics", 1)],
        _ => &[],
    }
}

// --------------------------------------------------------------------------
// Keywords -> signals
// --------------------------------------------------------------------------

static KEYWORDS: &[(&str, &'static str, i32)] = &[
    // --- languages with few ecosystem signals
    ("typescript", "lang-typescript", 3), (".ts file", "lang-typescript", 2), ("deno", "lang-typescript", 2), ("angular", "lang-typescript", 2), ("nestjs", "lang-typescript", 3),
    ("kotlin", "lang-kotlin", 3), ("ktor", "lang-kotlin", 3), ("jetbrains", "lang-kotlin", 1),
    ("lua", "lang-lua", 3), ("luajit", "lang-lua", 3), ("openresty", "lang-lua", 2), ("lua script", "lang-lua", 3), ("eval script", "lang-lua", 1),
    ("powershell", "lang-powershell", 3), ("ps1", "lang-powershell", 2), ("cmdlet", "lang-powershell", 3),
    ("bash", "lang-shell", 2), ("shell script", "lang-shell", 3), ("shellshock", "lang-shell", 3), ("/bin/sh", "lang-shell", 2), ("busybox", "lang-shell", 2), ("zsh", "lang-shell", 3), ("environment variable", "lang-shell", 1),
    ("solidity", "lang-solidity", 3), ("smart contract", "lang-solidity", 2), ("erc-20", "lang-solidity", 3), ("erc20", "lang-solidity", 3), ("evm", "lang-solidity", 2), ("reentrancy", "lang-solidity", 3),
    ("vyper", "lang-vyper", 3),
    ("scala", "lang-scala", 3), ("akka", "lang-scala", 3), ("play framework", "lang-scala", 3), ("apache spark", "lang-scala", 2), ("finagle", "lang-scala", 3),
    ("webassembly", "lang-wasm", 3), ("wasm", "lang-wasm", 3), ("wasmtime", "lang-wasm", 3), ("wasmer", "lang-wasm", 3), ("wasm3", "lang-wasm", 3),
    ("zig", "lang-zig", 3), ("nim", "lang-nim", 2), ("nimble package", "lang-nim", 3), ("crystal", "lang-crystal", 2), ("kemal", "lang-crystal", 3),
    ("cobol", "lang-cobol", 3), ("mainframe", "lang-cobol", 2), ("z/os", "lang-cobol", 2), ("cics", "lang-cobol", 2),
    ("fortran", "lang-fortran", 3), ("gfortran", "lang-fortran", 3), ("delphi", "lang-delphi", 3), ("embarcadero", "lang-delphi", 3), ("rad studio", "lang-delphi", 3), ("free pascal", "lang-delphi", 3), ("pascal", "lang-delphi", 2),
    ("f#", "lang-fsharp", 3), ("fsharp", "lang-fsharp", 3), ("apex", "lang-apex", 1), ("salesforce", "lang-apex", 2), ("visualforce", "lang-apex", 3),
    ("assembly", "lang-assembly", 1), ("shellcode", "lang-assembly", 3), ("inline assembly", "lang-assembly", 3), ("x86 instruction", "lang-assembly", 3), ("arm64 instruction", "lang-assembly", 3), ("microcode", "lang-assembly", 3),
    ("clojure", "lang-clojure", 3), ("leiningen", "lang-clojure", 3),
    // --- osint (exposure an outsider can harvest)
    ("user enumeration", "osint", 3), ("username enumeration", "osint", 3), ("account enumeration", "osint", 3), ("email enumeration", "osint", 3), ("enumerate users", "osint", 3), ("enumerate valid", "osint", 3),
    ("directory listing", "osint", 3), ("directory indexing", "osint", 2), (".git directory", "osint", 3), ("exposed .git", "osint", 3), (".env file", "osint", 3), (".ds_store", "osint", 3),
    ("exif", "osint", 3), ("metadata", "osint", 1), ("geolocation", "osint", 2), ("gps coordinates", "osint", 3), ("publicly accessible", "osint", 2), ("unauthenticated access to", "osint", 1),
    ("search engine", "osint", 2), ("indexed by", "osint", 2), ("robots.txt", "osint", 2), ("sitemap", "osint", 1), ("backup file", "osint", 2), ("swagger ui", "osint", 1),
    ("leaks the email", "osint", 3), ("email addresses", "osint", 2), ("phone number", "osint", 2), ("personal information", "osint", 2), ("pii", "osint", 2), ("social media", "osint", 2),
    ("api key exposed", "osint", 3), ("exposes api key", "osint", 3), ("source map", "osint", 2), ("version disclosure", "osint", 2), ("banner", "osint", 1), ("internal ip address", "osint", 3),
    // --- cloud
    ("aws", "cloud", 2), ("amazon web services", "cloud", 3), ("azure", "cloud", 2), ("microsoft entra", "cloud", 2), ("google cloud", "cloud", 3), ("gcp", "cloud", 2),
    ("oracle cloud", "cloud", 3), ("alibaba cloud", "cloud", 3), ("ibm cloud", "cloud", 3), ("cloud foundry", "cloud", 3), ("openstack", "cloud", 3), ("cloudstack", "cloud", 3),
    ("s3 bucket", "cloud", 3), ("amazon s3", "cloud", 3), ("iam role", "cloud", 3), ("iam policy", "cloud", 3), ("instance metadata", "cloud", 3), ("imds", "cloud", 3), ("169.254.169.254", "cloud", 3),
    ("lambda function", "cloud", 3), ("serverless", "cloud", 2), ("cloud function", "cloud", 3), ("tenant isolation", "cloud", 3), ("cross-tenant", "cloud", 3), ("multi-tenant", "cloud", 2),
    ("sts token", "cloud", 2), ("service principal", "cloud", 2), ("managed identity", "cloud", 3), ("key vault", "cloud", 2), ("cloud storage", "cloud", 2), ("saas", "cloud", 1),
    ("aws sdk", "cloud", 2), ("boto3", "cloud", 3), ("azure sdk", "cloud", 2), ("cloudformation", "cloud", 3), ("pulumi", "cloud", 2), ("minio", "cloud", 2), ("ceph", "cloud", 2),
    // --- added CTF domains / classes
    ("nosql injection", "nosql-injection", 3), ("mongodb injection", "nosql-injection", 3), ("$where", "nosql-injection", 1), ("$ne", "nosql-injection", 1),
    ("ldap injection", "ldap-injection", 3), ("xpath injection", "ldap-injection", 3), ("ldap filter", "ldap-injection", 1),
    ("jwt", "jwt-oauth", 2), ("json web token", "jwt-oauth", 2), ("oauth", "jwt-oauth", 2), ("openid connect", "jwt-oauth", 2), ("saml", "jwt-oauth", 2),
    ("redirect_uri", "jwt-oauth", 2), ("alg none", "jwt-oauth", 2), ("algorithm confusion", "jwt-oauth", 2), ("single sign-on", "jwt-oauth", 1),
    ("cache poisoning", "cache-poisoning", 3), ("cache deception", "cache-poisoning", 3), ("unkeyed header", "cache-poisoning", 2),
    ("crlf injection", "crlf-injection", 3), ("http response splitting", "crlf-injection", 3), ("header injection", "crlf-injection", 2),
    ("cors", "clickjacking-cors", 2), ("cross-origin resource sharing", "clickjacking-cors", 3), ("clickjacking", "clickjacking-cors", 3), ("x-frame-options", "clickjacking-cors", 2),
    ("regular expression denial of service", "redos", 3), ("redos", "redos", 3), ("catastrophic backtracking", "redos", 3), ("inefficient regular expression", "redos", 3),
    ("mass assignment", "mass-assignment", 3), ("business logic", "mass-assignment", 2), ("negative quantity", "mass-assignment", 2),
    ("dll hijacking", "dll-hijacking", 3), ("dll search order", "dll-hijacking", 3), ("dll preloading", "dll-hijacking", 3), ("unquoted service path", "dll-hijacking", 3),
    ("uncontrolled search path", "dll-hijacking", 3), ("binary planting", "dll-hijacking", 3), ("dylib hijack", "dll-hijacking", 3), ("ld_preload", "dll-hijacking", 1),
    ("symlink", "symlink", 2), ("symbolic link", "symlink", 2), ("hard link", "symlink", 2), ("junction", "symlink", 1), ("link following", "symlink", 3), ("toctou", "symlink", 2),
    ("predictable", "insecure-randomness", 1), ("insufficient entropy", "insecure-randomness", 3), ("weak random", "insecure-randomness", 3), ("prng", "insecure-randomness", 2), ("math.random", "insecure-randomness", 3),
    ("malware", "malware", 2), ("malicious code", "malware", 3), ("backdoor", "malware", 2), ("trojan", "malware", 2), ("ransomware", "malware", 2), ("embedded malicious", "malware", 3), ("typosquat", "malware", 2),
    ("firmware", "firmware", 2), ("bootloader", "firmware", 2), ("u-boot", "firmware", 3), ("uefi", "firmware", 3), ("bios", "firmware", 2), ("baseboard management", "firmware", 3), ("bmc", "firmware", 2), ("secure boot", "firmware", 2), ("rtos", "firmware", 2), ("jtag", "firmware", 2), ("uart", "firmware", 1),
    ("vehicle", "automotive", 2), ("automotive", "automotive", 3), ("infotainment", "automotive", 3), ("can bus", "automotive", 3), ("telematics", "automotive", 3), ("ecu", "automotive", 2), ("head unit", "automotive", 3), ("tesla", "automotive", 2), ("key fob", "automotive", 3), ("ev charger", "automotive", 3), ("charging station", "automotive", 2), ("ocpp", "automotive", 3),
    ("anti-cheat", "game-hacking", 3), ("anticheat", "game-hacking", 3), ("game server", "game-hacking", 3), ("game client", "game-hacking", 3), ("unreal engine", "game-hacking", 3), ("unity engine", "game-hacking", 3), ("minecraft", "game-hacking", 3), ("steam", "game-hacking", 2), ("source engine", "game-hacking", 3), ("save file", "game-hacking", 1),
    ("macos", "macos", 2), ("mac os x", "macos", 2), ("tcc", "macos", 2), ("gatekeeper", "macos", 3), ("xnu", "macos", 3), ("xpc", "macos", 2), ("launchd", "macos", 2), ("notarization", "macos", 3),
    ("graphql", "api-security", 3), ("rest api", "api-security", 2), ("api endpoint", "api-security", 2), ("grpc", "api-security", 2), ("openapi", "api-security", 2), ("swagger", "api-security", 2), ("api key", "api-security", 1), ("rate limit", "api-security", 1),
    ("bluetooth", "radio-sdr", 2), ("bluetooth low energy", "radio-sdr", 3), ("ble", "radio-sdr", 1), ("zigbee", "radio-sdr", 3), ("z-wave", "radio-sdr", 3), ("lora", "radio-sdr", 3), ("rfid", "radio-sdr", 3), ("nfc", "radio-sdr", 2), ("sub-ghz", "radio-sdr", 3), ("rolling code", "radio-sdr", 3), ("gps spoofing", "radio-sdr", 3), ("software defined radio", "radio-sdr", 3), ("mifare", "radio-sdr", 3),
    ("side-channel", "side-channel", 3), ("side channel", "side-channel", 3), ("timing attack", "side-channel", 3), ("observable timing", "side-channel", 3), ("speculative execution", "side-channel", 3), ("transient execution", "side-channel", 3), ("spectre", "side-channel", 3), ("meltdown", "side-channel", 3), ("rowhammer", "side-channel", 3), ("fault injection", "side-channel", 2), ("power analysis", "side-channel", 3), ("cache timing", "side-channel", 3),
    ("satellite", "space", 3), ("ground station", "space", 3), ("cubesat", "space", 3), ("spacecraft", "space", 3), ("ccsds", "space", 3), ("flight software", "space", 3), ("core flight system", "space", 3), ("f prime", "space", 2), ("telecommand", "space", 3),
    // telecom
    ("5g core", "telecom", 2), ("lte", "telecom", 1), ("baseband", "telecom", 2), ("ss7", "telecom", 2),
    ("diameter protocol", "telecom", 2), ("gtp-u", "telecom", 2), ("gtp-c", "telecom", 2), ("ims ", "telecom", 1),
    ("voip", "telecom", 2), ("sip message", "telecom", 2), ("sip request", "telecom", 2), ("session initiation protocol", "telecom", 2),
    ("eNodeB", "telecom", 2), ("enodeb", "telecom", 2), ("gnodeb", "telecom", 2), ("modem firmware", "telecom", 2), ("sim card", "telecom", 2),
    ("esim", "telecom", 2), ("sms", "telecom", 1), ("asterisk", "telecom", 2), ("pbx", "telecom", 2),
    // devsecops
    ("ci/cd", "devsecops", 2), ("pipeline", "devsecops", 1), ("github actions", "devsecops", 2), ("workflow file", "devsecops", 2),
    ("gitlab ci", "devsecops", 2), ("runner", "devsecops", 1), ("terraform", "devsecops", 2), ("helm chart", "devsecops", 2),
    ("infrastructure as code", "devsecops", 2), ("secrets manager", "devsecops", 2), ("artifact", "devsecops", 1), ("build system", "devsecops", 2),
    // outcome / class
    ("sql injection", "sqli", 2),
    ("blind sql", "sqli", 2),
    ("cross-site scripting", "xss", 2),
    ("cross site scripting", "xss", 2),
    ("stored xss", "xss", 2),
    ("reflected xss", "xss", 2),
    ("cross-site request forgery", "csrf", 2),
    ("server-side request forgery", "ssrf", 2),
    ("server side request forgery", "ssrf", 2),
    ("xml external entity", "xxe", 2),
    ("external entity", "xxe", 1),
    ("server-side template", "ssti", 2),
    ("template injection", "ssti", 2),
    ("deserializ", "deserialization", 2),
    ("unserializ", "deserialization", 2),
    ("unsafe reflection", "code-injection", 1),
    ("command injection", "command-injection", 2),
    ("os command", "command-injection", 2),
    ("shell command", "command-injection", 1),
    ("code injection", "code-injection", 2),
    ("arbitrary code", "rce", 2),
    ("remote code execution", "rce", 2),
    ("execute arbitrary", "rce", 2),
    ("arbitrary command", "command-injection", 2),
    ("eval injection", "code-injection", 2),
    ("ognl", "code-injection", 2),
    ("expression language", "code-injection", 1),
    ("jndi", "code-injection", 2),
    ("path traversal", "path-traversal", 2),
    ("directory traversal", "path-traversal", 2),
    ("local file inclusion", "path-traversal", 2),
    ("remote file inclusion", "path-traversal", 2),
    ("arbitrary file read", "path-traversal", 1),
    ("arbitrary file upload", "file-upload", 2),
    ("unrestricted upload", "file-upload", 2),
    ("file upload", "file-upload", 1),
    ("authentication bypass", "auth-bypass", 2),
    ("auth bypass", "auth-bypass", 2),
    ("improper authentication", "auth-bypass", 2),
    ("bypass authentication", "auth-bypass", 2),
    ("missing authentication", "auth-bypass", 2),
    ("insecure direct object", "idor", 2),
    ("broken access control", "idor", 2),
    ("improper authorization", "idor", 2),
    ("improper access control", "idor", 2),
    ("open redirect", "open-redirect", 2),
    ("prototype pollution", "prototype-pollution", 2),
    ("request smuggling", "request-smuggling", 2),
    ("response splitting", "injection-other", 2),
    ("crlf injection", "injection-other", 2),
    ("ldap injection", "injection-other", 2),
    ("xpath injection", "injection-other", 2),
    ("header injection", "injection-other", 1),
    // memory classes
    ("buffer overflow", "buffer-overflow", 2),
    ("stack-based buffer overflow", "buffer-overflow", 2),
    ("stack buffer overflow", "buffer-overflow", 2),
    ("heap-based buffer overflow", "buffer-overflow", 2),
    ("heap overflow", "buffer-overflow", 2),
    ("heap corruption", "buffer-overflow", 1),
    ("use-after-free", "use-after-free", 2),
    ("use after free", "use-after-free", 2),
    ("double free", "double-free", 2),
    ("integer overflow", "integer-overflow", 2),
    ("format string", "format-string", 2),
    ("type confusion", "type-confusion", 2),
    ("out-of-bounds", "out-of-bounds", 2),
    ("out of bounds", "out-of-bounds", 2),
    ("oob read", "out-of-bounds", 1),
    ("oob write", "out-of-bounds", 1),
    ("race condition", "race-condition", 2),
    ("toctou", "race-condition", 2),
    ("time-of-check", "race-condition", 1),
    ("null pointer", "null-deref", 2),
    ("memory leak", "memory-leak", 2),
    ("denial of service", "dos", 2),
    ("denial-of-service", "dos", 2),
    ("infinite loop", "dos", 1),
    ("information disclosure", "info-disclosure", 2),
    ("information exposure", "info-disclosure", 2),
    ("sensitive information", "info-disclosure", 1),
    ("hardcoded", "hardcoded-creds", 2),
    ("hard-coded", "hardcoded-creds", 2),
    ("default credentials", "hardcoded-creds", 2),
    ("default password", "hardcoded-creds", 2),
    ("weak encryption", "weak-crypto", 2),
    ("weak cipher", "weak-crypto", 2),
    ("insufficient entropy", "weak-crypto", 2),
    ("predictable", "weak-crypto", 1),
    ("certificate validation", "cert-validation", 2),
    ("certificate verification", "cert-validation", 2),
    ("privilege escalation", "privesc", 2),
    ("elevation of privilege", "privesc", 2),
    ("gain root", "privesc", 2),
    ("gain privileges", "privesc", 1),
    ("sandbox escape", "sandbox-escape", 2),
    ("sandbox bypass", "sandbox-escape", 2),
    // domains
    ("kernel", "kernel", 2),
    ("privilege escalation", "privesc", 1),
    ("prompt injection", "ai-ml", 3),
    ("large language model", "ai-ml", 2),
    ("llm", "ai-ml", 2),
    ("machine learning", "ai-ml", 1),
    ("smart contract", "blockchain", 3),
    ("reentrancy", "blockchain", 2),
    ("kubernetes", "containers", 2),
    ("container escape", "containers", 3),
    ("docker", "containers", 2),
    ("bluetooth", "wireless", 2),
    ("wi-fi", "wireless", 2),
    ("wifi", "wireless", 2),
    ("wpa2", "wireless", 2),
    ("plc", "ics-scada", 2),
    ("scada", "ics-scada", 2),
    ("modbus", "ics-scada", 2),
    ("android", "mobile-android", 2),
    ("ios", "mobile-ios", 2),
    ("iphone", "mobile-ios", 2),
    ("ipados", "mobile-ios", 2),
    ("router", "hardware-iot", 2),
    ("firmware", "hardware-iot", 2),
    ("ip camera", "hardware-iot", 2),
    ("wordpress plugin", "cms", 2),
    ("wordpress", "cms", 2),
    ("drupal", "cms", 2),
    ("joomla", "cms", 2),
    ("active directory", "active-directory", 3),
    ("domain controller", "active-directory", 3),
    ("kerberos", "active-directory", 2),
    ("ntlm", "active-directory", 2),
    ("exchange server", "email", 2),
    ("jit", "browser", 1),
    ("v8", "browser", 2),
    ("webkit", "browser", 2),
    ("chromium", "browser", 2),
    ("spidermonkey", "browser", 2),
    ("javascriptcore", "browser", 2),
    ("hypervisor", "virtualization", 2),
    ("guest-to-host", "virtualization", 2),
    ("steganography", "stego", 2),
    // language hints
    ("in the linux kernel", "lang-c", 1),
];

// --------------------------------------------------------------------------
// CPE vendor/product -> signals
// --------------------------------------------------------------------------

/// (vendor_substr, product_substr, signals). Empty vendor matches any vendor.
/// Longer / more specific rules may add alongside general ones; all matches apply.
static PRODUCTS: &[(&str, &str, Sig)] = &[
    // --- language products
    ("microsoft", "typescript", &[("lang-typescript", 3)]), ("", "deno", &[("lang-typescript", 3), ("lang-rust", 1)]), ("angular", "", &[("lang-typescript", 3)]), ("", "nestjs", &[("lang-typescript", 3)]),
    ("jetbrains", "kotlin", &[("lang-kotlin", 3)]), ("jetbrains", "ktor", &[("lang-kotlin", 3)]), ("jetbrains", "", &[("lang-kotlin", 1)]),
    ("lua", "lua", &[("lang-lua", 3), ("lang-c", 1)]), ("", "luajit", &[("lang-lua", 3)]), ("openresty", "", &[("lang-lua", 2)]), ("", "lua-nginx-module", &[("lang-lua", 3)]),
    ("microsoft", "powershell", &[("lang-powershell", 3)]), ("", "powershell_core", &[("lang-powershell", 3)]),
    ("gnu", "bash", &[("lang-shell", 3)]), ("", "zsh", &[("lang-shell", 3)]), ("busybox", "busybox", &[("lang-shell", 2), ("hardware-iot", 1)]),
    ("ethereum", "solidity", &[("lang-solidity", 3), ("blockchain", 2)]), ("soliditylang", "solidity", &[("lang-solidity", 3)]), ("vyperlang", "vyper", &[("lang-vyper", 3), ("blockchain", 2)]),
    ("lightbend", "", &[("lang-scala", 3)]), ("", "akka", &[("lang-scala", 3)]), ("", "play_framework", &[("lang-scala", 3)]), ("scala-lang", "", &[("lang-scala", 3)]),
    ("bytecodealliance", "wasmtime", &[("lang-wasm", 3), ("lang-rust", 2)]), ("wasmerio", "", &[("lang-wasm", 3)]), ("", "wasm3", &[("lang-wasm", 3)]), ("", "binaryen", &[("lang-wasm", 3)]), ("", "wabt", &[("lang-wasm", 3)]),
    ("ziglang", "zig", &[("lang-zig", 3)]), ("nim-lang", "", &[("lang-nim", 3)]), ("crystal-lang", "", &[("lang-crystal", 3)]),
    ("embarcadero", "", &[("lang-delphi", 3)]), ("freepascal", "", &[("lang-delphi", 3)]), ("salesforce", "", &[("lang-apex", 2), ("cloud", 1)]),
    ("microfocus", "cobol", &[("lang-cobol", 3)]), ("", "gnucobol", &[("lang-cobol", 3)]), ("", "gfortran", &[("lang-fortran", 3)]), ("", "nasm", &[("lang-assembly", 3)]), ("", "yasm", &[("lang-assembly", 3)]),
    // --- cloud
    ("openstack", "", &[("cloud", 3)]), ("apache", "cloudstack", &[("cloud", 3)]), ("minio", "", &[("cloud", 3)]), ("", "minio", &[("cloud", 3)]),
    ("ceph", "", &[("cloud", 2)]), ("", "ceph", &[("cloud", 2)]), ("cloudfoundry", "", &[("cloud", 3)]), ("pivotal_software", "cloud_foundry", &[("cloud", 3)]),
    ("google", "cloud_sdk", &[("cloud", 3)]), ("", "google_cloud_platform", &[("cloud", 3)]), ("oracle", "cloud_infrastructure", &[("cloud", 3)]),
    ("", "aws_sdk", &[("cloud", 3)]), ("", "boto3", &[("cloud", 3)]), ("", "localstack", &[("cloud", 3)]), ("", "nextcloud_server", &[("cloud", 2)]), ("nextcloud", "", &[("cloud", 2)]),
    ("owncloud", "", &[("cloud", 2)]), ("", "seafile", &[("cloud", 2)]), ("", "openshift", &[("cloud", 3), ("containers", 2)]), ("", "rancher", &[("cloud", 2), ("containers", 2)]),
    ("", "cloud-init", &[("cloud", 3)]), ("canonical", "cloud-init", &[("cloud", 3)]), ("", "eucalyptus", &[("cloud", 3)]), ("", "proxmox_virtual_environment", &[("cloud", 1), ("virtualization", 2)]),
    // --- added domains
    ("tesla", "", &[("automotive", 3)]),
    ("", "openbmc", &[("firmware", 3)]), ("", "u-boot", &[("firmware", 3), ("lang-c", 2)]), ("denx", "", &[("firmware", 3)]),
    ("insyde", "", &[("firmware", 3)]), ("phoenix", "securecore", &[("firmware", 3)]), ("ami", "", &[("firmware", 3)]), ("", "edk2", &[("firmware", 3)]), ("tianocore", "", &[("firmware", 3)]),
    ("", "supermicro_bmc", &[("firmware", 3)]), ("", "integrated_dell_remote_access_controller", &[("firmware", 3)]), ("", "integrated_lights-out", &[("firmware", 3)]),
    ("", "zephyr", &[("firmware", 3), ("lang-c", 2)]), ("zephyrproject", "", &[("firmware", 3)]), ("", "freertos", &[("firmware", 3), ("lang-c", 2)]), ("", "threadx", &[("firmware", 3)]), ("", "contiki-ng", &[("firmware", 3), ("radio-sdr", 1)]),
    ("", "bluez", &[("radio-sdr", 3), ("lang-c", 2)]), ("", "nimble", &[("radio-sdr", 3)]), ("", "bluedroid", &[("radio-sdr", 3)]), ("", "esp-idf", &[("firmware", 2), ("radio-sdr", 2)]), ("espressif", "", &[("firmware", 2), ("radio-sdr", 2)]),
    ("", "minecraft", &[("game-hacking", 3)]), ("", "steam", &[("game-hacking", 3)]), ("valvesoftware", "", &[("game-hacking", 3)]), ("valve", "", &[("game-hacking", 3)]), ("epicgames", "", &[("game-hacking", 3)]), ("", "unreal_engine", &[("game-hacking", 3)]), ("", "godot", &[("game-hacking", 3)]), ("", "garrysmod", &[("game-hacking", 3)]),
    ("apple", "macos", &[("macos", 3)]), ("apple", "mac_os_x", &[("macos", 3)]), ("apple", "macos_server", &[("macos", 3)]),
    ("", "graphql", &[("api-security", 3)]), ("", "graphql-java", &[("api-security", 3)]), ("", "apollo_server", &[("api-security", 3)]), ("", "hasura", &[("api-security", 3)]), ("", "kong", &[("api-security", 2)]), ("", "tyk", &[("api-security", 2)]),
    ("nasa", "", &[("space", 3)]), ("", "cfs", &[("space", 2)]), ("", "fprime", &[("space", 3)]), ("", "yamcs", &[("space", 3)]), ("", "openc3", &[("space", 3)]), ("", "cosmos", &[("space", 1)]),
    // --- telecom
    ("digium", "asterisk", &[("telecom", 3), ("network", 2), ("lang-c", 2)]),
    ("sangoma", "", &[("telecom", 3), ("network", 1)]),
    ("", "freeswitch", &[("telecom", 3), ("lang-c", 2)]),
    ("", "kamailio", &[("telecom", 3), ("lang-c", 2)]),
    ("", "opensips", &[("telecom", 3), ("lang-c", 2)]),
    ("", "open5gs", &[("telecom", 3), ("lang-c", 2)]),
    ("", "free5gc", &[("telecom", 3), ("lang-go", 2)]),
    ("", "srsran", &[("telecom", 3), ("lang-cpp", 2)]),
    ("", "openairinterface", &[("telecom", 3), ("lang-c", 2)]),
    ("ericsson", "", &[("telecom", 2)]),
    ("nokia", "", &[("telecom", 2)]),
    ("huawei", "", &[("telecom", 1), ("hardware-iot", 1)]),
    ("zte", "", &[("telecom", 2), ("hardware-iot", 1)]),
    ("mitel", "", &[("telecom", 3)]),
    ("avaya", "", &[("telecom", 3)]),
    ("3cx", "", &[("telecom", 3)]),
    ("yealink", "", &[("telecom", 3), ("hardware-iot", 2)]),
    ("grandstream", "", &[("telecom", 3), ("hardware-iot", 2)]),
    ("qualcomm", "", &[("telecom", 1), ("mobile-android", 1), ("lang-c", 1)]),
    ("mediatek", "", &[("telecom", 1), ("mobile-android", 1)]),
    ("samsung", "exynos", &[("telecom", 2), ("mobile-android", 2)]),
    // --- devsecops
    ("hashicorp", "terraform", &[("devsecops", 3), ("lang-go", 2)]),
    ("hashicorp", "vault", &[("devsecops", 3), ("lang-go", 2)]),
    ("hashicorp", "", &[("devsecops", 2), ("lang-go", 1)]),
    ("", "argo_cd", &[("devsecops", 3), ("containers", 2), ("lang-go", 2)]),
    ("", "argo-cd", &[("devsecops", 3), ("containers", 2), ("lang-go", 2)]),
    ("jetbrains", "teamcity", &[("devsecops", 3), ("supply-chain", 2), ("lang-java", 2)]),
    ("", "teamcity", &[("devsecops", 3), ("lang-java", 2)]),
    ("", "jenkins", &[("devsecops", 3)]),
    ("jenkins", "", &[("devsecops", 3)]),
    ("gitlab", "", &[("devsecops", 3)]),
    ("", "gitea", &[("devsecops", 2)]),
    ("", "sonarqube", &[("devsecops", 3), ("lang-java", 1)]),
    ("", "nexus_repository_manager", &[("devsecops", 3), ("supply-chain", 2), ("lang-java", 2)]),
    ("jfrog", "", &[("devsecops", 3), ("supply-chain", 2)]),
    ("", "harbor", &[("devsecops", 2), ("containers", 2)]),
    ("", "drone", &[("devsecops", 2)]),
    ("", "concourse", &[("devsecops", 2)]),
    ("bamboo", "", &[("devsecops", 2)]),
    ("atlassian", "bamboo", &[("devsecops", 3), ("lang-java", 2)]),
    // --- OS / kernel
    ("linux", "linux_kernel", &[("kernel", 3), ("lang-c", 3), ("linux-privesc", 1)]),
    ("", "linux_kernel", &[("kernel", 3), ("lang-c", 3)]),
    ("microsoft", "windows", &[("windows-privesc", 2)]),
    ("microsoft", "windows_server", &[("windows-privesc", 2), ("active-directory", 1)]),
    ("microsoft", "windows_10", &[("windows-privesc", 2)]),
    ("microsoft", "windows_11", &[("windows-privesc", 2)]),
    ("apple", "macos", &[("lang-objective-c", 1)]),
    ("apple", "mac_os_x", &[("lang-objective-c", 1)]),
    ("apple", "iphone_os", &[("mobile-ios", 3)]),
    ("apple", "ipados", &[("mobile-ios", 3)]),
    ("apple", "ios", &[("mobile-ios", 3)]),
    ("apple", "watchos", &[("mobile-ios", 2)]),
    ("google", "android", &[("mobile-android", 3)]),
    ("linux", "", &[("lang-c", 1)]),
    ("redhat", "enterprise_linux", &[("linux-privesc", 1)]),
    ("canonical", "ubuntu_linux", &[("linux-privesc", 1)]),
    ("debian", "debian_linux", &[("linux-privesc", 1)]),
    // --- Windows AD stack
    ("microsoft", "exchange_server", &[("active-directory", 3), ("email", 2), ("web", 1)]),
    ("microsoft", "active_directory", &[("active-directory", 3)]),
    ("microsoft", "netlogon", &[("active-directory", 3)]),
    ("microsoft", "sharepoint", &[("active-directory", 1), ("web", 2), ("lang-csharp", 1)]),
    ("microsoft", ".net", &[("lang-csharp", 2)]),
    ("microsoft", "office", &[("lang-vb", 1)]),
    ("microsoft", "sql_server", &[("databases", 3), ("lang-sql", 1)]),
    // --- Browsers / engines
    ("google", "chrome", &[("browser", 3), ("lang-cpp", 2)]),
    ("google", "chromium", &[("browser", 3), ("lang-cpp", 2)]),
    ("google", "v8", &[("browser", 3), ("lang-cpp", 2), ("type-confusion", 1)]),
    ("mozilla", "firefox", &[("browser", 3), ("lang-cpp", 2), ("lang-rust", 1)]),
    ("mozilla", "thunderbird", &[("email", 2), ("browser", 1)]),
    ("apple", "safari", &[("browser", 3), ("lang-cpp", 1)]),
    ("apple", "webkit", &[("browser", 3), ("lang-cpp", 2)]),
    ("webkitgtk", "", &[("browser", 3), ("lang-cpp", 2)]),
    ("microsoft", "edge", &[("browser", 3), ("lang-cpp", 2)]),
    // --- Crypto libs
    ("openssl", "", &[("crypto", 3), ("lang-c", 2)]),
    ("", "openssl", &[("crypto", 3), ("lang-c", 2)]),
    ("openssh", "", &[("network", 2), ("lang-c", 2)]),
    ("gnupg", "", &[("crypto", 3), ("lang-c", 2)]),
    ("gnutls", "", &[("crypto", 3), ("lang-c", 2)]),
    ("libgcrypt", "", &[("crypto", 3), ("lang-c", 2)]),
    ("mozilla", "nss", &[("crypto", 2), ("lang-c", 2)]),
    ("wolfssl", "", &[("crypto", 3), ("lang-c", 2)]),
    ("mbed", "mbed_tls", &[("crypto", 3), ("lang-c", 2)]),
    ("bouncycastle", "", &[("crypto", 3), ("lang-java", 2)]),
    // --- Web app frameworks / servers
    ("apache", "struts", &[("web", 3), ("lang-java", 3), ("code-injection", 1)]),
    ("apache", "struts2", &[("web", 3), ("lang-java", 3), ("code-injection", 1)]),
    ("apache", "log4j", &[("lang-java", 3), ("code-injection", 2)]),
    ("apache", "http_server", &[("web", 3), ("lang-c", 2)]),
    ("apache", "tomcat", &[("web", 3), ("lang-java", 3)]),
    ("apache", "activemq", &[("network", 2), ("lang-java", 2), ("deserialization", 1)]),
    ("apache", "kafka", &[("lang-java", 2)]),
    ("apache", "commons", &[("lang-java", 2), ("deserialization", 1)]),
    ("vmware", "spring_framework", &[("web", 2), ("lang-java", 3)]),
    ("pivotal", "spring_framework", &[("web", 2), ("lang-java", 3)]),
    ("", "spring_boot", &[("web", 2), ("lang-java", 3)]),
    ("djangoproject", "django", &[("web", 3), ("lang-python", 3)]),
    ("", "django", &[("web", 3), ("lang-python", 3)]),
    ("", "flask", &[("web", 3), ("lang-python", 3)]),
    ("palletsprojects", "", &[("web", 2), ("lang-python", 2)]),
    ("rubyonrails", "rails", &[("web", 3), ("lang-ruby", 3)]),
    ("", "ruby_on_rails", &[("web", 3), ("lang-ruby", 3)]),
    ("nodejs", "node.js", &[("lang-nodejs", 3), ("lang-javascript", 1)]),
    ("", "node.js", &[("lang-nodejs", 3)]),
    ("expressjs", "", &[("web", 2), ("lang-nodejs", 2)]),
    ("php", "php", &[("lang-c", 2), ("web", 1)]),
    ("laravel", "", &[("web", 2), ("lang-php", 3)]),
    ("symfony", "", &[("web", 2), ("lang-php", 3)]),
    ("nginx", "", &[("web", 2), ("lang-c", 2)]),
    ("f5", "nginx", &[("web", 2), ("lang-c", 2)]),
    ("haproxy", "", &[("web", 2), ("lang-c", 2)]),
    ("", "jenkins", &[("supply-chain", 3), ("web", 2), ("lang-java", 2), ("lang-groovy", 1)]),
    ("jenkins", "", &[("supply-chain", 3), ("web", 2), ("lang-java", 2), ("lang-groovy", 1)]),
    ("gitlab", "", &[("supply-chain", 3), ("web", 2), ("lang-ruby", 1)]),
    ("", "gitea", &[("supply-chain", 2), ("web", 2), ("lang-go", 2)]),
    ("atlassian", "confluence", &[("web", 3), ("lang-java", 2)]),
    ("atlassian", "jira", &[("web", 3), ("lang-java", 2)]),
    ("atlassian", "bitbucket", &[("supply-chain", 2), ("web", 2), ("lang-java", 1)]),
    // --- CMS
    ("wordpress", "wordpress", &[("cms", 3), ("web", 2), ("lang-php", 2)]),
    ("", "wordpress", &[("cms", 3), ("web", 2), ("lang-php", 2)]),
    ("drupal", "drupal", &[("cms", 3), ("web", 2), ("lang-php", 2)]),
    ("", "drupal", &[("cms", 3), ("web", 2), ("lang-php", 2)]),
    ("joomla", "joomla", &[("cms", 3), ("web", 2), ("lang-php", 2)]),
    ("", "joomla", &[("cms", 3), ("web", 2), ("lang-php", 2)]),
    ("magento", "", &[("cms", 2), ("web", 2), ("lang-php", 2)]),
    ("typo3", "", &[("cms", 2), ("web", 2), ("lang-php", 2)]),
    ("", "moodle", &[("web", 2), ("lang-php", 2)]),
    ("phpmyadmin", "", &[("web", 2), ("lang-php", 2), ("databases", 1)]),
    // --- VPN / edge appliances
    ("fortinet", "", &[("vpn-edge", 3), ("network", 2)]),
    ("", "fortios", &[("vpn-edge", 3), ("network", 2)]),
    ("", "fortigate", &[("vpn-edge", 3), ("network", 2)]),
    ("ivanti", "", &[("vpn-edge", 3), ("network", 2)]),
    ("", "pulse_connect_secure", &[("vpn-edge", 3), ("network", 2)]),
    ("citrix", "", &[("vpn-edge", 3), ("network", 2)]),
    ("", "netscaler", &[("vpn-edge", 3), ("network", 2)]),
    ("", "gateway", &[("vpn-edge", 1)]),
    ("paloaltonetworks", "", &[("vpn-edge", 3), ("network", 2)]),
    ("", "pan-os", &[("vpn-edge", 3), ("network", 2)]),
    ("", "globalprotect", &[("vpn-edge", 3), ("network", 2)]),
    ("f5", "big-ip", &[("vpn-edge", 3), ("network", 2)]),
    ("sonicwall", "", &[("vpn-edge", 3), ("network", 2)]),
    ("cisco", "adaptive_security_appliance", &[("vpn-edge", 3), ("network", 2)]),
    ("cisco", "asa", &[("vpn-edge", 3), ("network", 2)]),
    ("cisco", "ios", &[("network", 3), ("hardware-iot", 1)]),
    ("cisco", "", &[("network", 2)]),
    ("juniper", "", &[("network", 2), ("vpn-edge", 1)]),
    ("checkpoint", "", &[("vpn-edge", 2), ("network", 2)]),
    ("zyxel", "", &[("hardware-iot", 2), ("vpn-edge", 1), ("network", 1)]),
    // --- Virtualization
    ("vmware", "esxi", &[("virtualization", 3), ("lang-c", 1)]),
    ("vmware", "vcenter_server", &[("virtualization", 3), ("web", 1)]),
    ("vmware", "workstation", &[("virtualization", 3)]),
    ("vmware", "fusion", &[("virtualization", 3)]),
    ("vmware", "", &[("virtualization", 2)]),
    ("microsoft", "hyper-v", &[("virtualization", 3)]),
    ("oracle", "vm_virtualbox", &[("virtualization", 3)]),
    ("", "virtualbox", &[("virtualization", 3)]),
    ("qemu", "", &[("virtualization", 3), ("lang-c", 2)]),
    ("", "qemu", &[("virtualization", 3), ("lang-c", 2)]),
    ("xen", "", &[("virtualization", 3), ("lang-c", 2)]),
    // --- Containers
    ("docker", "", &[("containers", 3)]),
    ("", "docker", &[("containers", 3)]),
    ("", "containerd", &[("containers", 3), ("lang-go", 2)]),
    ("", "runc", &[("containers", 3), ("lang-go", 2)]),
    ("kubernetes", "", &[("containers", 3), ("lang-go", 2)]),
    ("", "kubernetes", &[("containers", 3), ("lang-go", 2)]),
    ("", "moby", &[("containers", 2), ("lang-go", 2)]),
    ("hashicorp", "", &[("cloud", 1), ("lang-go", 2)]),
    // --- Cloud / infra
    ("amazon", "", &[("cloud", 2)]),
    ("", "aws", &[("cloud", 2)]),
    ("microsoft", "azure", &[("cloud", 2)]),
    ("", "terraform", &[("cloud", 1), ("lang-go", 1)]),
    ("", "kibana", &[("web", 2), ("lang-javascript", 1)]),
    ("elastic", "elasticsearch", &[("databases", 2), ("lang-java", 2)]),
    ("elasticsearch", "", &[("databases", 2), ("lang-java", 2)]),
    // --- Databases
    ("oracle", "mysql", &[("databases", 3), ("lang-cpp", 1)]),
    ("", "mysql", &[("databases", 3)]),
    ("", "mariadb", &[("databases", 3)]),
    ("postgresql", "", &[("databases", 3), ("lang-c", 2)]),
    ("", "postgresql", &[("databases", 3), ("lang-c", 2)]),
    ("mongodb", "", &[("databases", 3), ("lang-cpp", 1)]),
    ("", "mongodb", &[("databases", 3)]),
    ("redis", "", &[("databases", 3), ("lang-c", 2)]),
    ("", "redis", &[("databases", 3), ("lang-c", 2)]),
    ("", "sqlite", &[("databases", 2), ("lang-c", 2)]),
    ("oracle", "database", &[("databases", 3), ("lang-sql", 1)]),
    ("", "influxdb", &[("databases", 2), ("lang-go", 1)]),
    ("", "couchdb", &[("databases", 2), ("lang-erlang", 1)]),
    // --- Email
    ("exim", "", &[("email", 3), ("lang-c", 2)]),
    ("", "exim", &[("email", 3), ("lang-c", 2)]),
    ("postfix", "", &[("email", 3), ("lang-c", 2)]),
    ("", "sendmail", &[("email", 3), ("lang-c", 2)]),
    ("", "dovecot", &[("email", 2), ("lang-c", 2)]),
    ("zimbra", "", &[("email", 3), ("web", 2), ("lang-java", 1)]),
    ("", "zimbra_collaboration", &[("email", 3), ("web", 2)]),
    ("", "roundcube", &[("email", 3), ("web", 2), ("lang-php", 2)]),
    ("roundcube", "", &[("email", 3), ("web", 2), ("lang-php", 2)]),
    ("", "horde", &[("email", 2), ("web", 2), ("lang-php", 2)]),
    // --- ICS / SCADA
    ("siemens", "", &[("ics-scada", 3), ("hardware-iot", 1)]),
    ("schneider-electric", "", &[("ics-scada", 3)]),
    ("schneider_electric", "", &[("ics-scada", 3)]),
    ("rockwellautomation", "", &[("ics-scada", 3)]),
    ("rockwell", "", &[("ics-scada", 3)]),
    ("moxa", "", &[("ics-scada", 2), ("hardware-iot", 2)]),
    ("mitsubishielectric", "", &[("ics-scada", 3)]),
    ("", "scada", &[("ics-scada", 3)]),
    // --- Hardware / IoT
    ("hikvision", "", &[("hardware-iot", 3), ("network", 1)]),
    ("dahua", "", &[("hardware-iot", 3), ("network", 1)]),
    ("tp-link", "", &[("hardware-iot", 3), ("network", 1)]),
    ("tplink", "", &[("hardware-iot", 3)]),
    ("d-link", "", &[("hardware-iot", 3), ("network", 1)]),
    ("dlink", "", &[("hardware-iot", 3)]),
    ("netgear", "", &[("hardware-iot", 3), ("network", 1)]),
    ("mikrotik", "", &[("hardware-iot", 2), ("network", 2)]),
    ("", "routeros", &[("hardware-iot", 2), ("network", 2)]),
    ("qnap", "", &[("hardware-iot", 2), ("network", 1)]),
    ("synology", "", &[("hardware-iot", 2), ("network", 1)]),
    ("asus", "", &[("hardware-iot", 2)]),
    ("tenda", "", &[("hardware-iot", 3)]),
    ("totolink", "", &[("hardware-iot", 3)]),
    ("ubiquiti", "", &[("hardware-iot", 2), ("network", 1)]),
    // --- AI / ML
    ("", "tensorflow", &[("ai-ml", 3), ("lang-python", 2), ("lang-cpp", 1)]),
    ("tensorflow", "", &[("ai-ml", 3), ("lang-python", 2)]),
    ("", "pytorch", &[("ai-ml", 3), ("lang-python", 2)]),
    ("pytorch", "", &[("ai-ml", 3), ("lang-python", 2)]),
    ("", "langchain", &[("ai-ml", 3), ("lang-python", 2)]),
    ("langchain", "", &[("ai-ml", 3), ("lang-python", 2)]),
    ("", "llama_index", &[("ai-ml", 3), ("lang-python", 2)]),
    ("", "ollama", &[("ai-ml", 3), ("lang-go", 2)]),
    ("huggingface", "", &[("ai-ml", 3), ("lang-python", 2)]),
    ("", "transformers", &[("ai-ml", 2), ("lang-python", 2)]),
    ("", "mlflow", &[("ai-ml", 3), ("lang-python", 2), ("web", 1)]),
    ("", "gradio", &[("ai-ml", 2), ("lang-python", 2), ("web", 1)]),
    ("", "ray", &[("ai-ml", 2), ("lang-python", 2)]),
    // --- Media parsers (stego overlap)
    ("", "imagemagick", &[("stego", 2), ("lang-c", 2)]),
    ("imagemagick", "", &[("stego", 2), ("lang-c", 2)]),
    ("", "libpng", &[("stego", 2), ("lang-c", 2)]),
    ("", "libjpeg", &[("stego", 2), ("lang-c", 2)]),
    ("", "libtiff", &[("stego", 2), ("lang-c", 2)]),
    ("", "ffmpeg", &[("stego", 2), ("lang-c", 2)]),
    ("", "exiftool", &[("stego", 2), ("forensics", 1), ("lang-perl", 2)]),
    ("", "poppler", &[("stego", 1), ("lang-cpp", 2)]),
    ("", "ghostscript", &[("stego", 1), ("lang-c", 2), ("code-injection", 1)]),
    ("artifex", "ghostscript", &[("lang-c", 2), ("code-injection", 1)]),
    // --- Blockchain
    ("", "go-ethereum", &[("blockchain", 3), ("lang-go", 2)]),
    ("ethereum", "", &[("blockchain", 3)]),
    ("", "bitcoin", &[("blockchain", 3), ("lang-cpp", 1)]),
    // --- Network / misc daemons
    ("isc", "bind", &[("network", 3), ("lang-c", 2)]),
    ("isc", "dhcp", &[("network", 2), ("lang-c", 2)]),
    ("samba", "", &[("network", 3), ("active-directory", 1), ("lang-c", 2)]),
    ("", "samba", &[("network", 3), ("lang-c", 2)]),
    ("", "openvpn", &[("vpn-edge", 2), ("network", 2), ("lang-c", 1)]),
    ("", "strongswan", &[("vpn-edge", 1), ("network", 2)]),
    ("", "squid", &[("web", 2), ("network", 1), ("lang-cpp", 2)]),
    ("", "curl", &[("network", 2), ("lang-c", 2)]),
    ("haxx", "curl", &[("network", 2), ("lang-c", 2)]),
    ("", "wireshark", &[("network", 2), ("forensics", 1), ("lang-c", 2)]),
    ("gnu", "", &[("lang-c", 1)]),
    ("", "sudo", &[("linux-privesc", 3), ("privesc", 1), ("lang-c", 2)]),
    ("", "polkit", &[("linux-privesc", 3), ("privesc", 1), ("lang-c", 2)]),
    ("", "glibc", &[("linux-privesc", 1), ("lang-c", 3)]),
    ("", "systemd", &[("linux-privesc", 1), ("lang-c", 2)]),
    ("", "busybox", &[("hardware-iot", 1), ("lang-c", 2)]),
    ("", "grafana", &[("web", 2), ("lang-go", 2)]),
    ("", "prometheus", &[("cloud", 1), ("lang-go", 2)]),
];

fn product_signals(vendor: &str, product: &str) -> Vec<(&'static str, i32)> {
    let mut out: Vec<(&'static str, i32)> = Vec::new();
    for (vreq, preq, sig) in PRODUCTS {
        let v_ok = vreq.is_empty() || (!vendor.is_empty() && vendor.contains(vreq));
        let p_ok = preq.is_empty() || (!product.is_empty() && product.contains(preq));
        // Require at least one non-empty matched field so empty/empty never fires.
        let fired = match (vreq.is_empty(), preq.is_empty()) {
            (false, false) => v_ok && p_ok,
            (false, true) => v_ok,
            (true, false) => p_ok,
            (true, true) => false,
        };
        if fired {
            for s in *sig {
                out.push(*s);
            }
        }
    }
    out
}

fn target_sw_signals(target_sw: &str) -> Vec<(&'static str, i32)> {
    if target_sw.is_empty() {
        return Vec::new();
    }
    let t = target_sw;
    let mut out: Vec<(&'static str, i32)> = Vec::new();
    let mut push = |s: &'static str, n: i32| out.push((s, n));
    match t {
        "wordpress" => {
            push("cms", 3);
            push("web", 2);
            push("lang-php", 2);
        }
        "drupal" | "joomla" => {
            push("cms", 3);
            push("web", 2);
            push("lang-php", 2);
        }
        "node.js" | "nodejs" => {
            push("lang-nodejs", 3);
            push("web", 1);
        }
        "python" => push("lang-python", 3),
        "ruby" => push("lang-ruby", 3),
        "php" => {
            push("lang-php", 3);
            push("web", 1);
        }
        ".net" | "asp.net" => push("lang-csharp", 3),
        "java" => push("lang-java", 3),
        "android" => push("mobile-android", 3),
        "iphone_os" | "ios" | "ipados" => push("mobile-ios", 3),
        "jenkins" => {
            push("supply-chain", 2);
            push("lang-java", 1);
        }
        _ => {}
    }
    out
}

// --------------------------------------------------------------------------
// OSV ecosystem -> language
// --------------------------------------------------------------------------

fn ecosystem_signals(eco: &str) -> Vec<(&'static str, i32)> {
    // eco already lowercased; OSV uses forms like "pypi", "npm", "maven".
    let base = eco.split(':').next().unwrap_or(eco).trim();
    let mut out: Vec<(&'static str, i32)> = Vec::new();
    match base {
        "pypi" => out.push(("lang-python", 3)),
        "npm" => {
            out.push(("lang-javascript", 3));
            out.push(("lang-nodejs", 2));
        }
        "maven" => out.push(("lang-java", 3)),
        "go" => out.push(("lang-go", 3)),
        "crates.io" => out.push(("lang-rust", 3)),
        "nuget" => out.push(("lang-csharp", 3)),
        "packagist" => {
            out.push(("lang-php", 3));
            out.push(("web", 1));
        }
        "rubygems" => out.push(("lang-ruby", 3)),
        "pub" => out.push(("lang-dart", 3)),
        "hex" => out.push(("lang-elixir", 3)),
        "hackage" => out.push(("lang-haskell", 3)),
        "cran" => out.push(("lang-r", 3)),
        "swifturl" => out.push(("lang-swift", 3)),
        "julia" => out.push(("lang-julia", 3)),
        "opam" => out.push(("lang-ocaml", 3)),
        "github actions" => out.push(("supply-chain", 3)),
        "vscode" => {
            out.push(("supply-chain", 2));
            out.push(("lang-typescript", 2));
        }
        "conan" => out.push(("lang-cpp", 2)),
        "pub.dev" => out.push(("lang-dart", 3)),
        _ => {}
    }
    out
}

// --------------------------------------------------------------------------
// Exploit-DB platform -> signals
// --------------------------------------------------------------------------

fn edb_signals(plat: &str) -> Vec<(&'static str, i32)> {
    let mut out: Vec<(&'static str, i32)> = Vec::new();
    match plat {
        "php" => {
            out.push(("web", 2));
            out.push(("lang-php", 2));
        }
        "asp" | "aspx" => {
            out.push(("web", 2));
            out.push(("lang-csharp", 1));
        }
        "jsp" | "java" => {
            out.push(("web", 2));
            out.push(("lang-java", 2));
        }
        "cgi" | "perl" => {
            out.push(("web", 1));
            out.push(("lang-perl", 2));
        }
        "python" => out.push(("lang-python", 2)),
        "ruby" => out.push(("lang-ruby", 2)),
        "nodejs" => {
            out.push(("lang-nodejs", 2));
            out.push(("web", 1));
        }
        "hardware" => out.push(("hardware-iot", 2)),
        "android" => out.push(("mobile-android", 2)),
        "ios" => out.push(("mobile-ios", 2)),
        _ => {
            if plat.starts_with("windows") {
                out.push(("windows-privesc", 1));
            } else if plat.starts_with("linux") {
                out.push(("linux-privesc", 1));
            }
        }
    }
    out
}

// --------------------------------------------------------------------------
// Metasploit path -> signals
// --------------------------------------------------------------------------

fn msf_signals(path: &str) -> Vec<(&'static str, i32)> {
    let mut out: Vec<(&'static str, i32)> = Vec::new();
    if path.starts_with("exploit/windows/local/") {
        out.push(("windows-privesc", 2));
    }
    if path.starts_with("exploit/linux/local/") {
        out.push(("linux-privesc", 2));
    }
    if path.contains("/http/") || path.contains("/webapp/") {
        out.push(("web", 2));
    }
    if path.contains("/browser/") || path.contains("multi/browser") {
        out.push(("browser", 2));
    }
    if path.contains("/smb/") || path.contains("/ssh/") || path.contains("/ftp/")
        || path.contains("/telnet/") || path.contains("/snmp/")
    {
        out.push(("network", 2));
    }
    if path.starts_with("exploit/android/") {
        out.push(("mobile-android", 2));
    }
    if path.starts_with("exploit/apple_ios/") || path.contains("/ios/") {
        out.push(("mobile-ios", 2));
    }
    if path.contains("/scada/") {
        out.push(("ics-scada", 2));
    }
    if path.contains("kerberos") || path.contains("/ldap/") {
        out.push(("active-directory", 2));
    }
    out
}
