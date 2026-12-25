# CTF Write-ups

Write-ups of the machines I solve while practising offensive security (eJPT certified).

Each one covers recon, exploitation, privilege escalation, root causes with fixes, and what I learned. That includes the dead ends and the shortcuts I took. Flags and passwords are redacted.

| Machine | Platform | Difficulty | Key techniques |
|---|---|---|---|
| [Simple CTF](tryhackme-simple-ctf.md) | TryHackMe | Easy | Anonymous FTP, CMS Made Simple SQLi (CVE-2019-9053), hash cracking, `sudo vim` |
| [RootMe](tryhackme-rootme.md) | TryHackMe | Easy | Upload filter bypass (`.phtml`), PHP reverse shell, SUID python |
| [Vulnversity](tryhackme-vulnversity.md) | TryHackMe | Easy | Full port scan (web on a non-standard port), upload filter bypass (`.phtml`), PHP reverse shell, SUID `systemctl` privilege escalation |
| [Tomghost](tryhackme-tomghost.md) | TryHackMe | Easy | Apache Tomcat AJP file read (Ghostcat, CVE-2020-1938), creds in `web.xml`, PGP private-key cracking (`gpg2john`) and decryption, `sudo zip` shell escape |
| [Cyborg](tryhackme-cyborg.md) | TryHackMe | Easy | Web-exposed Squid `htpasswd` (apr1) cracking, BorgBackup repository extraction, credentials in a backup, sudo on a custom script → command injection |
| [Kenobi](tryhackme-kenobi.md) | TryHackMe | Easy | SMB enumeration, ProFTPd `mod_copy` unauthenticated file copy (CVE-2015-3306), SSH private-key theft, SUID binary PATH hijacking |
| [Overpass](tryhackme-overpass.md) | TryHackMe | Easy | Client-side authentication bypass (cookie), SSH key passphrase cracking (`ssh2john`), root cron `curl \| bash` + writable `/etc/hosts` → RCE |
| [Pickle Rick](tryhackme-pickle-rick.md) | TryHackMe | Easy | Creds in HTML source and robots.txt, command panel filter bypass, `sudo` NOPASSWD ALL |
| [Startup](tryhackme-startup.md) | TryHackMe | Easy | Writable anonymous FTP → web shell, PCAP analysis (Wireshark), cron + writable script |
| [Bounty Hacker](tryhackme-bounty-hacker.md) | TryHackMe | Easy | Anonymous FTP, SSH brute force with a found wordlist, `sudo tar` |
| [Agent Sudo](tryhackme-agent-sudo.md) | TryHackMe | Easy | User-Agent fuzzing, FTP brute force, steganography (binwalk, steghide), ZIP cracking, sudo `!root` bypass (CVE-2019-14287) |
| [Ignite](tryhackme-ignite.md) | TryHackMe | Easy | Fuel CMS unauthenticated RCE (CVE-2018-16763), reverse shell through PHP `system()`, DB creds in config file, password reuse |
| [Wgel CTF](tryhackme-wgel-ctf.md) | TryHackMe | Easy | HTML comment leak, nested directory enumeration, exposed SSH private key, `sudo wget` file read |
| [Brooklyn Nine Nine](tryhackme-brooklyn-nine-nine.md) | TryHackMe | Easy | Two paths: anonymous FTP + SSH brute force → `sudo less`; steganography cracking (stegseek) → `sudo nano` |
| [Mr Robot CTF](tryhackme-mr-robot.md) | TryHackMe | Medium | robots.txt leak, WordPress username enumeration + hydra `http-post-form`, wordlist dedup, theme editor RCE, MD5 cracking, SUID `nmap --interactive` |
| [Wonderland](tryhackme-wonderland.md) | TryHackMe | Medium | steghide, creds in HTML source, Python library hijacking, PATH hijacking in a custom SUID binary, `cap_setuid` on perl |
| [Anonymous](tryhackme-anonymous.md) | TryHackMe | Medium | Anonymous writable FTP, cron script overwrite → Bash reverse shell, SUID `env` |
| [Relevant](tryhackme-relevant.md) | TryHackMe | Medium | **Windows.** SMB share enumeration, base64-encoded credentials, IIS on a non-standard port, ASPX reverse shell, `SeImpersonatePrivilege` → PrintSpoofer |
| [Ice](tryhackme-ice.md) | TryHackMe | Easy | **Windows.** Icecast RCE (CVE-2004-1561), Metasploit local exploit suggester, UAC bypass, token privileges, process migration, credential dumping with Kiwi/Mimikatz |
| [Blaster](tryhackme-blaster.md) | TryHackMe | Easy | **Windows.** Wordlist escalation, credentials in a blog comment, RDP access, `whoami /priv` and `/groups`, file transfer over `impacket-smbserver`, wesng, CVE-2019-1388 UAC certificate dialog |
| [Blue](tryhackme-blue.md) | TryHackMe | Easy | **Windows.** `nmap --script vuln`, EternalBlue / MS17-010 (CVE-2017-0143), shell-to-meterpreter upgrade, `hashdump`, NTLM cracking with John |
| [Anthem](tryhackme-anthem.md) | TryHackMe | Easy | **Windows.** Web enumeration, creds in `robots.txt`, username from a poem, Umbraco authenticated RCE, AMSI, password reuse, `icacls` permission abuse |
| [Attacktive Directory](tryhackme-attacktive-directory.md) | TryHackMe | Medium | **Windows / Active Directory.** DC fingerprinting, Kerberos user enumeration (kerbrute), AS-REP Roasting, DCSync (secretsdump), Pass-the-Hash (evil-winrm) |
| [VulnNet: Roasted](tryhackme-vulnnet-roasted.md) | TryHackMe | Easy | **Windows / Active Directory.** Anonymous SMB name harvesting, `initial-surname` username format, AS-REP Roasting, Kerberoasting, authenticated SMB re-enumeration, cleartext creds in a NETLOGON logon script, ACL enumeration (bloodyAD), RBCD decoy, `SeBackupPrivilege` abuse (`robocopy /b`) |
| [VulnNet: Active](tryhackme-vulnnet-active.md) | TryHackMe | Medium | **Windows / Active Directory.** Careful port re-scanning (fast scan hid the port), unauthenticated Redis abuse, NetNTLMv2 capture via UNC `CONFIG SET dir` (Responder) + cracking, authenticated SMB re-enumeration, writable scheduled-task script → reverse shell, `SeImpersonatePrivilege` → SYSTEM, AV evasion by tool swap (PrintSpoofer → GodPotato) |
