<div align="center">

# 🔓 UNWINDING THE ONION: FROM A PCAP TO CHROME'S SAVED PASSWORDS

### An SMB exfiltration, a hard-coded AES key, a weak Windows password and five layers of Windows and Chrome encryption

![type](https://img.shields.io/badge/type-network%20%2B%20browser%20forensics-0f9d58?style=flat-square&labelColor=1b1b1b)
![capture](https://img.shields.io/badge/capture-traffic.pcapng%20(76%20MB)-0f9d58?style=flat-square&labelColor=1b1b1b)
![crypto](https://img.shields.io/badge/crypto-AES--CBC%20%C2%B7%20DPAPI%20%C2%B7%20AES--GCM-0f9d58?style=flat-square&labelColor=1b1b1b)
![answers](https://img.shields.io/badge/answers-5%2F5-0f9d58?style=flat-square&labelColor=1b1b1b)

</div>

---

> Nothing is hidden in this write-up. Every key, hash, password and answer is shown in full, and every step has the exact command or script that produces it.

## 1. Summary

The only evidence is one file, `traffic.pcapng` (about 76 MB), captured on a Windows host that exfiltrated data over SMB. The data is protected by **five layers**, and each layer is opened by the secret found in the layer before it.

| Layer | Protection | Opened with | Found in |
|-------|-----------|-------------|----------|
| 1 | Data in SMB traffic | Reassembling the TCP stream | `traffic.pcapng` |
| 2 | `encrypted_files` (AES-256-CBC) | Key and IV hard-coded in `transfer.exe` | the binary, in clear text |
| 3 | Windows DPAPI masterkey file | The Windows password of the user | cracked with John the Ripper |
| 4 | Chrome key in `Local State` (DPAPI blob) | The decrypted masterkey | Impacket |
| 5 | Saved passwords in `Login Data` (AES-256-GCM) | The Chrome key | `blobdec.py` |

```mermaid
flowchart TD
    A["traffic.pcapng"] -->|"smb_extract.py"| B["transfer.exe<br/>(READ from server)"]
    A -->|"smb_extract.py"| C["encrypted_files<br/>(WRITTEN to server, 72 MB)"]
    B -->|"strings + ILSpy"| D["AES-256 key + IV<br/>stored as plain strings"]
    C -->|"decrypt_files.py"| E["ZIP: AppData of user hadri<br/>(404 entries)"]
    D --> E
    E --> F["Protect\\SID\\masterkey file"]
    E --> G["Local State<br/>encrypted_key"]
    E --> H["Login Data<br/>2 saved logins"]
    F -->|"dpapimk2hash.py + John"| I["Windows password: bubbles"]
    I -->|"impacket-dpapi"| J["Decrypted masterkey"]
    J -->|"blobdec.py"| K["Chrome AES key"]
    G --> K
    K -->|"AES-GCM"| L["Saved passwords"]
    H --> L
```

## 2. Answers

| # | Question | Answer |
|---|----------|--------|
| 1 | The first password that we find | `bubbles` |
| 2 | URL found in the first index, fully defanged | `hxxps[://]mysecuresite[.]thm/` |
| 3 | Password found in the first index | `Sup3rPaS$w0rd1` |
| 4 | URL found in the second index, fully defanged | `hxxps[://]worksite[.]thm/` |
| 5 | Password found in the second index | `Sup3rSecuR3!` |

## 3. Contents

1. [Layer 1: the capture and the SMB files](#layer-1-the-capture-and-the-smb-files)
2. [Layer 2: reversing transfer.exe and decrypting the data](#layer-2-reversing-transferexe-and-decrypting-the-data)
3. [Finding the Chrome and DPAPI files](#finding-the-chrome-and-dpapi-files)
4. [Why the passwords are still locked](#why-the-passwords-are-still-locked)
5. [Layer 3: cracking the Windows password](#layer-3-cracking-the-windows-password)
6. [Layer 4: the masterkey and the Chrome key](#layer-4-the-masterkey-and-the-chrome-key)
7. [Layer 5: the saved passwords](#layer-5-the-saved-passwords)
8. [Timeline, IOCs and MITRE mapping](#timeline-iocs-and-mitre-mapping)
9. [Verification notes](#verification-notes)
10. [Lessons learned](#lessons-learned)

---

## Layer 1: the capture and the SMB files

The capture holds only four TCP streams with data. One is huge: `10.0.2.19:50166 <-> 10.0.2.36:445`, an SMB2 session of 75.9 MB. The other three are small TLS sessions to Azure addresses on port 443 and are not relevant.

Wireshark can find the same files with **File > Export Objects > SMB**. Here a script does it instead, `scripts/smb_extract.py` (with the parser `scripts/pcap_lib.py`). It reassembles the TCP stream, walks the SMB2 messages (CREATE gives the file name and file id, WRITE and READ carry the data) and writes the files to disk. Nothing from the capture is ever executed.

```bash
python3 smb_extract.py traffic.pcapng smb
```

![SMB extraction](images/01_smb_extract.png)

| Stream | Packets | Bytes |
|--------|---------|-------|
| `10.0.2.19:50166 <-> 10.0.2.36:445` (SMB2) | 3719 | 75,896,710 |
| `10.0.2.19:50117 <-> 20.44.229.112:443` | 8 | 10,662 |
| `10.0.2.19:50168 <-> 20.62.149.92:443` | 9 | 9,879 |
| `10.0.2.19:50156 <-> 20.44.229.112:443` | 4 | 4,188 |

The session connects three shares (`\\10.0.2.36\IPC$`, `\\10.0.2.36\share`, `\\10.0.2.36\SystemResources`) and moves two interesting files:

- `transfer.exe` (5,632 bytes) is **read** by the client from the server. This is the tool.
- `encrypted_files` (75,361,952 bytes) is **written** by the client to the server. This is the exfiltrated data.

```bash
ls -lh smb/ && md5sum smb/server_transfer.exe && file smb/server_transfer.exe
```

![Carved files](images/02_files_and_hashes.png)

`transfer.exe` has the MD5 `8bf5be25b69b4fcbd5fa65411fedf367` and is a 32-bit .NET assembly (`Mono/.Net assembly`), so it can be decompiled easily. The script saves the read file with the prefix `server_`, so the name on disk is `server_transfer.exe`.

## Layer 2: reversing transfer.exe and decrypting the data

The binary is **not** run. Its strings already tell the story: two strings of 32 and 16 characters, two Windows paths and a success message. The option `-el` selects 16-bit little-endian strings, which is how .NET stores them.

```bash
strings -el -n 8 smb/server_transfer.exe | head -5
```

![Strings](images/03_strings.png)

The first string has 32 characters (an AES-256 key) and the second has 16 (an IV). To confirm how they are used, the assembly was opened in **VS Code with the ILSpy extension** (`ILSpy: Pick assembly from file system`, then the `Main()` function):

![ILSpy in VS Code](images/04_vscode_ilspy_main.png)

What `Main()` does, line by line:

| Code | Meaning |
|------|---------|
| `Encoding.UTF8.GetBytes("PjoM95MpBdz85Kk7ewcXSLWCoAr7mRj1")` | the key, 32 bytes |
| `Encoding.UTF8.GetBytes("lR3soZqkaWZ9ojTX")` | the IV, 16 bytes |
| `File.ReadAllBytes("C:\\Users\\hadri\\Downloads\\files.zip")` | reads the ZIP to steal |
| `aes.Key = bytes; aes.IV = bytes2;` | no mode is set but an IV is, so this is **AES-CBC** with PKCS7 padding (the .NET default) |
| `File.WriteAllBytes("C:\\Users\\hadri\\Downloads\\encrypted_files", ...)` | writes the result, the file seen on the wire |

| Value | Content |
|-------|---------|
| Key (32 bytes, AES-256) | `PjoM95MpBdz85Kk7ewcXSLWCoAr7mRj1` |
| IV (16 bytes) | `lR3soZqkaWZ9ojTX` |

`scripts/decrypt_files.py` reverses the operation with the same key and IV (AES-256-CBC, then removal of the PKCS7 padding):

```bash
python3 decrypt_files.py smb/encrypted_files decrypted_files.zip
file decrypted_files.zip && unzip -l decrypted_files.zip | tail -1
```

![Decrypted ZIP](images/05_decrypt_zip.png)

The result is a valid ZIP: `file` reports `Zip archive data`, the decrypted file is 75,361,948 bytes, and `unzip -l` lists 404 files with 111,274,500 bytes in total once unpacked. It holds the `AppData` folder of the user `hadri`. The later screenshots use the folder name `files`, so it is unpacked like this:

```bash
unzip -q decrypted_files.zip -d files
```

## Finding the Chrome and DPAPI files

```bash
find files -type f \( -name "Login Data" -o -name "Local State" -o -path "*Protect*" \) | sort
```

![Interesting files](images/06_chrome_files.png)

| File | What it is |
|------|-----------|
| `Default/Login Data` | SQLite database with the saved logins |
| `Local State` | holds `os_crypt.encrypted_key`, the key that encrypts the saved passwords |
| `Protect/S-1-5-21-3854677062-280096443-3674533662-1001/8c6b6187-8eaa-48bd-be16-98212a441580` | the DPAPI **masterkey file** of the user. The folder name is the user's SID |
| `Protect/CREDHIST` | the credential history file (not needed) |

### The two saved logins (answers 2 and 4)

`Login Data` has a `logins` table with two rows. User names and URLs are plain text. The passwords are encrypted, and the `v10` prefix means AES-256-GCM:

```bash
python3 list_logins.py "files/AppData/Local/Google/Chrome/User Data/Default/Login Data"
```

![Logins table](images/07_logins_table.png)

| Index | URL | User name | Encrypted value |
|-------|-----|-----------|-----------------|
| 1 | `https://mysecuresite.thm/` | `Administrator` | 45 bytes |
| 2 | `https://worksite.thm/` | `chrome` | 43 bytes |

The question wants both URLs fully defanged. In CyberChef the **Defang URL** operation with *Escape dots*, *Escape http* and *Escape ://* all enabled gives exactly the format of the answer boxes:

![CyberChef defang](images/14_cyberchef_defang.png)

- **Answer 2:** `hxxps[://]mysecuresite[.]thm/`
- **Answer 4:** `hxxps[://]worksite[.]thm/`

## Why the passwords are still locked

Chrome on Windows protects saved passwords in three nested layers:

1. Every password in `Login Data` is encrypted with **AES-256-GCM** using one random key.
2. That key is stored in `Local State` (`os_crypt.encrypted_key`), encrypted with **Windows DPAPI**.
3. DPAPI encrypts it with a **masterkey** (the file in `Protect\<SID>\`), and the masterkey is itself encrypted with the **user's Windows password**.

So everything depends on one thing, the Windows password. A password manager is only as strong as the password that protects it.

## Layer 3: cracking the Windows password

First the masterkey file is turned into a hash that John the Ripper understands. This is the same output that `DPAPImk2john.py --context=local` makes (masterkey version 2, AES-256, SHA-512, 8000 rounds). `scripts/dpapimk2hash.py` builds it from the masterkey file and the SID:

```bash
python3 dpapimk2hash.py files/AppData/Roaming/Microsoft/Protect/S-1-5-21-3854677062-280096443-3674533662-1001/8c6b6187-8eaa-48bd-be16-98212a441580 S-1-5-21-3854677062-280096443-3674533662-1001 | tee dpapi.hash
```

![DPAPI hash](images/08_dpapi_hash.png)

The hash (also saved as [`data/dpapi.hash`](data/dpapi.hash)):

```text
$DPAPImk$2*1*S-1-5-21-3854677062-280096443-3674533662-1001*aes256*sha512*8000*46bc22dbffb7cfe4cfc5895acf364a94*288*a332e98ce791b7416157137e7193596d4594dc599acc321f6ed9e94a818879461639b958099ab61361c7fd4d6668ca2d8995488ffba78758b945dcbfc60498c84b14c8021fbee8d90cf4165637222c8a6cd1eb3c5a85acf85177b1ec86240c7e077eb5e427e27832f3481664baf54c06cb3bb47bcfc253620958f02f69bc98ece8e51b6ef3c498047efb4a2b57bf804b
```

| Field | Meaning |
|-------|---------|
| `$DPAPImk$2` | DPAPI masterkey, version 2 |
| `1` | local context (the password hash is SHA-1, not NTLM) |
| `S-1-5-21-...-1001` | the user's SID, part of the key derivation |
| `aes256` / `sha512` / `8000` | cipher, hash and number of PBKDF2 rounds |
| `46bc22db...` | the 16-byte salt |
| `288` | length of the encrypted data in hex characters (144 bytes) |
| `a332e98c...` | the encrypted masterkey data |

Then John the Ripper with rockyou on Kali:

```bash
john --wordlist=/usr/share/wordlists/rockyou.txt dpapi.hash
```

![John cracks the hash](images/09_john_bubbles.png)

John loads the hash as `DPAPImk` (cost 8000) and finds the Windows password in a fraction of a second: **`bubbles`**. This is **answer 1**.

## Layer 4: the masterkey and the Chrome key

### Decrypting the masterkey

With the password and the SID, Impacket's `dpapi.py` decrypts the masterkey file:

```bash
impacket-dpapi masterkey -file 8c6b6187-8eaa-48bd-be16-98212a441580 -sid S-1-5-21-3854677062-280096443-3674533662-1001 -password bubbles
```

![Impacket masterkey](images/10_impacket_masterkey.png)

The output reports `Decrypted key with User Key (SHA1)`, and the 64-byte decrypted masterkey is:

```text
0xca4387eb0a71fc0eea23e27f54b9ae240379c9e82a05d6fca73ecee13ca2e0e4d98390844697d8ed10715415c56152653edf460a47b70ddb868a03ee6a3f9840
```

### Reading encrypted_key from Local State

`encrypted_key` is Base64. After decoding, the first five bytes are the ASCII marker `DPAPI`, which must be removed. What remains (262 bytes) is a DPAPI blob:

```bash
python3 decode_key.py "files/AppData/Local/Google/Chrome/User Data/Local State" enc_key.dat
```

![Decoding encrypted_key](images/11_decode_key.png)

### Decrypting the blob

The blob is decrypted with the masterkey, using `scripts/blobdec.py`. The steps are the standard DPAPI ones:

1. The session key is `HMAC-SHA512(SHA1(masterkey), blob_salt)`.
2. The first 32 bytes of it are the AES-256 key.
3. The data is decrypted with AES-CBC (all-zero IV) and the padding is removed.

```bash
python3 blobdec.py 0xca4387eb0a71fc0eea23e27f54b9ae240379c9e82a05d6fca73ecee13ca2e0e4d98390844697d8ed10715415c56152653edf460a47b70ddb868a03ee6a3f9840 enc_key.dat
```

![Local State key](images/12_local_state_key.png)

The Chrome AES key is:

```text
0x9a3094f1bfe3e19d5d039fb569d35d49ad083ac34dbcd5d9e42a506b8d4a192c
```

It ends in `192c`.

## Layer 5: the saved passwords

Every `v10` value in `Login Data` has this layout:

| Bytes | Content |
|-------|---------|
| 3 | version, the text `v10` |
| 12 | nonce |
| rest | ciphertext followed by a 16-byte GCM tag |

With the key from Layer 4, the passwords decrypt with AES-256-GCM. The tag check also proves that the key is correct. The same script prints the key and then the logins when it is given the database as a third argument:

```bash
python3 blobdec.py 0xca4387eb0a71fc0eea23e27f54b9ae240379c9e82a05d6fca73ecee13ca2e0e4d98390844697d8ed10715415c56152653edf460a47b70ddb868a03ee6a3f9840 enc_key.dat "files/AppData/Local/Google/Chrome/User Data/Default/Login Data"
```

![Saved logins](images/13_saved_logins.png)

| Index | URL | User name | Password |
|-------|-----|-----------|----------|
| 1 | `https://mysecuresite.thm/` | `Administrator` | `Sup3rPaS$w0rd1` |
| 2 | `https://worksite.thm/` | `chrome` | `Sup3rSecuR3!` |

The password lengths (14 and 12 characters) match the length of the encrypted values (45 and 43 bytes, minus 3 + 12 + 16 bytes of overhead = 14 and 12).

---

## Timeline, IOCs and MITRE mapping

### Attack flow

| Step | What happened |
|------|---------------|
| 1 | `10.0.2.19` opens an SMB2 session to `10.0.2.36` and connects `IPC$`, `share` and `SystemResources` |
| 2 | The client reads `transfer.exe` from the server |
| 3 | `transfer.exe` encrypts `C:\Users\hadri\Downloads\files.zip` (the `AppData` of the user) into `encrypted_files` |
| 4 | The client writes the 72 MB `encrypted_files` back to the server |
| 5 | In the lab, the analyst reverses the tool, decrypts the ZIP, cracks the Windows password and recovers the Chrome passwords |

### Indicators

| Type | Value |
|------|-------|
| Victim host | `10.0.2.19` |
| Staging server | `10.0.2.36` (SMB, port 445) |
| Tool | `transfer.exe`, 5,632 bytes, MD5 `8bf5be25b69b4fcbd5fa65411fedf367` |
| Exfiltrated file | `encrypted_files`, 75,361,952 bytes |
| Hard-coded key | `PjoM95MpBdz85Kk7ewcXSLWCoAr7mRj1` |
| Hard-coded IV | `lR3soZqkaWZ9ojTX` |
| Source path | `C:\Users\hadri\Downloads\files.zip` |
| User SID | `S-1-5-21-3854677062-280096443-3674533662-1001` |

### MITRE ATT&CK

| Technique | ID | Where |
|-----------|----|-------|
| Lateral Tool Transfer | T1570 | `transfer.exe` read over SMB |
| Archive Collected Data | T1560 | `files.zip` of `AppData` |
| Data Staged: Local Data Staging | T1074.001 | the ZIP in `Downloads` |
| Exfiltration Over Alternative Protocol | T1048 | 72 MB written over SMB |
| Credentials from Web Browsers | T1555.003 | Chrome `Login Data` and `Local State` |
| Brute Force: Password Cracking | T1110.002 | rockyou against the DPAPI masterkey hash |

## Verification notes

- The answers come from the screenshots of the real runs (`images/09`, `10`, `12` and `13`) and from the scripts in `scripts/`. The two passwords were decrypted with AES-GCM, and a wrong key would fail the tag check, so a correct output proves the whole chain.
- The ciphertext is not part of this repository (the capture is 76 MB). The Windows-password step can be re-checked from [`data/dpapi.hash`](data/dpapi.hash) alone with `john --wordlist=rockyou.txt dpapi.hash`.
- While preparing this write-up, an independent re-derivation of the masterkey from `bubbles` in plain Python did not reproduce the Impacket output on the first attempt, so this step rests on the John and Impacket screenshots and not on that re-check.

## Lessons learned

- **Exfiltration over SMB leaves the full files in the capture.** Wireshark can export them, or they can be rebuilt by parsing SMB2 CREATE, WRITE and READ messages.
- **Never store an encryption key and IV as plain strings inside a binary.** A .NET assembly is easy to decompile, and even `strings` shows them.
- **Browser password managers are only as strong as the Windows account password.** A weak password like `bubbles` is cracked instantly, and then every saved password falls with it.
- **Defence:** use a strong Windows password, use a dedicated password manager with its own master password and MFA, and monitor for large SMB uploads of `AppData` folders.

## Tools

Python 3 (`cryptography`), Wireshark (Export Objects), `strings`, VS Code with the ILSpy extension, CyberChef, John the Ripper, Impacket (`dpapi.py`), rockyou.txt.

## Repository layout

```text
images/    14 screenshots used in this write-up
scripts/   smb_extract.py, pcap_lib.py, decrypt_files.py, dpapimk2hash.py,
           list_logins.py, decode_key.py, blobdec.py
data/      dpapi.hash (the John the Ripper hash of the masterkey)
```

---

<div align="center">

**exploitcartel ⚡ the strongest vault falls to the weakest key**

</div>
