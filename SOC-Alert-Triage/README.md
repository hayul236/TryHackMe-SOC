# SOC Alert Triage

Personal notes from the TryHackMe *SOC Level 1* path. Lab-specific details (flags, IPs, network names, timestamps, exact values) have been removed or replaced with placeholders such as `<source_IP>`.

## What it is

Alert triage is how an L1 analyst reviews an alert and decides whether it is a real threat. It is also called alert handling, processing, investigation or analysis.

## Triage workflow

The exact flow varies between teams.

| Stage | What to do |
|-------|------------|
| **1. Initial actions** | Assign the alert to yourself, move it to *In Progress*, then read its name, description and key indicators |
| **2. Investigation** | Follow the team's workbook if there is one, and check the activity in the SIEM or EDR logs |
| **3. Final actions** | Decide the verdict, write a comment explaining it, then move the alert to *Closed* |

Taking ownership first stops two analysts from working on the same alert.

### Investigating without a workbook

A workbook (also called a playbook or runbook) is a set of instructions for investigating one type of alert. Without one:

1. **Who is affected?** User, host, cloud, network or website.
2. **What happened?** For example a suspicious login, malware or phishing.
3. **What happened around it?** Look for suspicious events just before and after the alert.
4. **Does other evidence agree?** Check threat intelligence or other sources.

### Verdicts

| Verdict | Meaning |
|---------|---------|
| True Positive | The alert caught real malicious activity |
| False Positive | The alert fired, but the activity was not malicious |

## Alert reporting

A verdict alone isn't enough. L1 analysts also write a short report explaining what they found.

### Why write a report

| Reason | In short |
|--------|----------|
| Helps L2 | If the alert is escalated, L2 can understand it quickly without starting over |
| Keeps a record | Raw SIEM logs are usually deleted after 3 to 12 months, but alerts are kept, so the key details should be in the alert itself |
| Builds skill | Explaining an alert simply shows whether you really understood it |

### The Five Ws

Write for someone who has never seen the alert. Example based on lab alert 2 below:

| W | Question to answer | Example |
|---|--------------------|---------|
| **Who** | Which user was involved? | `<username>` |
| **What** | What did they do, or what happened? | Downloaded `<filename>.mp4.exe` through Chrome |
| **When** | When did it start and end? | `<timestamp>` |
| **Where** | Which device, IP or website? | `<hostname>`, from `<malicious_domain>` |
| **Why** | Why did you choose this verdict? | A program disguised as a video, from an untrusted site, so True Positive |

**Why** matters most, because it is the reasoning behind the verdict.

## Escalation to L2

Escalating means passing an alert to a more senior analyst (L2) who can investigate further or respond to the threat.

### When to escalate

| Situation | Example |
|-----------|---------|
| It looks like a real attack that needs deeper investigation | Malware may have run on a laptop |
| Action is needed to stop or clean up the threat | Isolating a host, resetting a password, removing malware |
| Other people must be contacted | The user, management, Compliance or a customer |
| You don't fully understand the alert | Asking for help is better than closing it wrongly |

Not every True Positive needs escalating. It depends on the team's rules and whether further action is needed.

### How to escalate

1. Finish your triage and decide on a verdict.
2. Write the report using the Five Ws, and say what you want L2 to do.
3. Reassign the alert to the L2 on shift and keep it *In Progress*, because the work isn't finished.
4. Tell L2 directly, by chat or phone if it is urgent.

### What L2 does next

L2 reads the report, asks for anything missing, investigates further, and starts containment or the formal incident response process if needed.

## Lab alerts

### 1. Potential Data Exfiltration

| Field | Value |
|-------|-------|
| Severity | Critical |
| Rule logic | A large amount of data sent from one device to one destination within a day |
| Source | `<source_IP>`, in a meeting room network |
| Destination | Zoom (video conferencing) |
| Traffic | Several GB sent, and a similar amount received |
| **Verdict** | **False Positive** |
| Flag | `<redacted>` |

**Reasoning**

- **Destination:** Zoom is a well-known video conferencing service, not an unknown server.
- **Source:** heavy video call traffic is expected from a meeting room.
- **Traffic pattern:** sent and received data were almost equal, which fits a two-way video call. Exfiltration usually sends far more than it receives.

**Example closing comment**

> False Positive. The rule fired on high outbound volume from `<source_IP>` (meeting room network) to Zoom. Sent and received volumes were similar, which is consistent with video calls. No sign of exfiltration found in the alert details. Closing.

**Takeaway:** severity is not a verdict. A Critical alert can still be harmless once you look at the source, destination and traffic direction together.

### 2. Double-Extension File Creation

| Field | Value |
|-------|-------|
| Severity | High |
| Rule logic | A file was created with two extensions, such as `.pdf.exe` |
| Host | `<hostname>`, an HR laptop |
| User | `<username>` |
| Process | `chrome.exe` |
| File | `<filename>.mp4.exe`, in the user's Downloads folder |
| Downloaded from (MotW) | `hxxps://<malicious_domain>/<filename>.mp4.exe` |
| File hash (MD5) | `<file_hash>` |
| **Verdict** | **True Positive** |
| Flag | `<redacted>` |

**Reasoning**

- **File name:** the real extension is the last one, so this is a program (`.exe`) pretending to be a video (`.mp4`). Windows hides known extensions by default, so the user may only see `<filename>.mp4`.
- **Source:** the file came from an untrusted "free videos" site with an unusual top-level domain, a common type of lure.
- **Process:** `chrome.exe` created the file, so the user downloaded it through the browser. Chrome itself is not the threat.

**Example closing comment**

> True Positive. `<username>` on `<hostname>` downloaded `<filename>.mp4.exe` through Chrome from an untrusted site. The file is an executable disguised as a video. The alert shows the file was created, but not whether it was run. Recommend checking for execution, isolating the host if it ran, removing the file, and blocking the domain and hash.

**Takeaway:** file created does not mean file executed. The next question is always whether the user opened it.

**Terms**

| Term | Meaning |
|------|---------|
| MotW (Mark of the Web) | A tag Windows adds to files from the internet, which can record the download URL |
| MD5 hash | A fingerprint of a file, which can be looked up on sites like VirusTotal |
| Defanging | Writing a URL as `hxxps://` so nobody clicks a malicious link by accident |

### 3. Download from GitHub Repository

| Field | Value |
|-------|-------|
| Severity | Low |
| Rule logic | Any download from GitHub |
| Host | `<hostname>`, an IT laptop |
| User | `<username>` |
| Source network | Developers' VPN |
| Accessed URL | The official React repository (`facebook/react`) |
| **Verdict** | **False Positive** |
| Flag | `<redacted>` |

**Reasoning**

- **Repository:** React is a popular, legitimate web development library, and this is its official repository, not a lookalike.
- **User and network:** an IT laptop on the developers' VPN is expected to download coding tools.
- **Rule:** it fires on every GitHub download, good or bad, so false positives are expected.

**Example closing comment**

> False Positive. `<username>` on `<hostname>` (developers' VPN) accessed the official React repository on GitHub. This is a legitimate development library and fits the user's role. No sign of malicious activity in the alert details. Closing.

**Takeaway:** a trusted site can still host malicious files, so check the exact repository and its owner, not just the domain. The same download from an HR laptop, or from an unknown repository, would need a closer look.

### 4. Sensitive Document Share to External

This alert had already been escalated to L2, so it is a good example of a finished report.

| Field | Value |
|-------|-------|
| Severity | Medium |
| Rule logic | A document from an important Google Drive folder was shared with a personal email outside the company |
| Source user | `<user_email>`, HR department |
| Shared with | `<external_email>`, a personal Proton Mail address |
| File | A spreadsheet of employee records, from an internal HR folder |
| **Verdict** | **True Positive** (escalated to L2) |

**What happened**

1. The user logged in from a trusted company laptop.
2. About a minute later, they tried to download the whole HR folder, but DLP blocked it.
3. About a minute after that, they shared the employee records with the external address.

**Reasoning**

- **Data:** employee records are sensitive, and sharing them outside the company breaks policy.
- **Recipient:** an unidentified personal address, not a known business partner.
- **Sequence:** sharing the file straight after a blocked download looks like a way around the block.

**Why escalate:** someone has to contact the user and report the incident to the Compliance team, which goes beyond L1 triage.

**Takeaway:** a trusted device and a valid login don't make the activity safe. It could be an insider or a stolen account, and the events before the alert tell the real story.

### 5. Email Marked as Phishing after Delivery

| Field | Value |
|-------|-------|
| Severity | Medium |
| Rule logic | An email was classified as phishing after it had already been delivered |
| Sender | Shown as Microsoft Support, using a `microsoft.com` address |
| Recipient | `<recipient_email>`, an IT manager |
| Theme | Urgent notice about a huge Microsoft Teams price increase |
| Security checks | SPF failed, DKIM failed |
| Links | None |
| Attachment | `<filename>.rar` |
| **Verdict** | **True Positive** |

**Reasoning**

- **Failed checks:** SPF and DKIM both failed, so the sender address was most likely spoofed, even though the domain looks real.
- **Pressure:** a shocking price increase and urgent wording push the reader to act without thinking.
- **Attachment:** a real price notice is unlikely to come as a `.rar` archive. Attackers use archives to hide malicious files from email scanners.

**Example report (Five Ws)**

> **Who:** `<recipient_email>` (IT manager) received an email claiming to be from Microsoft Support.\
> **What:** The email used an urgent Teams price increase to get the user to open the attachment `<filename>.rar`.\
> **When:** Alert raised at `<timestamp>`, after the email was delivered.\
> **Where:** The user's company mailbox.\
> **Why:** True Positive. SPF and DKIM both failed, which suggests a spoofed sender, and the email combines urgent wording with a suspicious archive. The alert does not show whether the attachment was opened.
>
> **Escalating to L2 to:** check whether the user opened the file, remove the email from all mailboxes, and analyse the attachment in a sandbox.

**Takeaway:** the sender address can be faked, so check SPF and DKIM instead of trusting the name. The email was already delivered, so the next question is whether the user opened the attachment.

**Terms**

| Term | Meaning |
|------|---------|
| DLP (Data Loss Prevention) | Tools that detect and block sensitive data leaving the company |
| SPF | Checks whether the sending server is allowed to send email for that domain |
| DKIM | A digital signature that shows the email really came from the domain and wasn't changed |
| Spoofing | Faking the sender address so an email looks trusted |

### 6. Spike of Domain Discovery Commands

| Field | Value |
|-------|-------|
| Severity | Medium |
| Rule logic | A burst of commands often used to explore an Active Directory domain |
| Host | `<hostname>`, an internet-facing (DMZ) Microsoft Exchange server on Windows Server 2012 R2 |
| User | `NT AUTHORITY\SYSTEM` |
| **Verdict** | **True Positive** (escalated to L2) |

**Process tree**

```text
w3wp.exe                      IIS web server process (grandparent)
└── <reverse_shell>.exe       unknown program in C:\Users\Public (parent)
    └── cmd.exe               ran the discovery commands
```

**Commands**

| Command | What the attacker learns |
|---------|--------------------------|
| `dir` | Files in the current folder |
| `hostname` | Name of the machine |
| `whoami /priv` | Privileges of the current account |
| `net group "Domain Admins" /domain` | Who the domain admins are |
| `nltest /dclist:<domain>` | Which servers are domain controllers |

**Reasoning**

- **Process tree:** a web server process should not start an unknown program that opens a command prompt. This suggests the attacker got in through the web service.
- **File location:** `C:\Users\Public` is writable by normal users, so attackers often drop files there. The file name also points to a reverse shell.
- **Account:** `SYSTEM` is the highest local privilege on Windows, so the attacker likely has full control of the server.
- **Commands:** each is a normal Windows tool, but together they show someone looking for admins and domain controllers to target next.

**Example report (Five Ws)**

> **Who:** `NT AUTHORITY\SYSTEM` on `<hostname>`.\
> **What:** Discovery commands were run through `cmd.exe`, which was started by `<reverse_shell>.exe`, which was started by the IIS process `w3wp.exe`.\
> **When:** Alert raised at `<timestamp>`.\
> **Where:** `<hostname>`, a DMZ Exchange server on Windows Server 2012 R2.\
> **Why:** True Positive. The process tree suggests the web service was exploited to run a reverse shell as SYSTEM, and the commands show the attacker exploring the domain.
>
> **Escalating to L2 to:** isolate the host immediately, analyse the suspicious file, find out how the attacker got in, and check for movement to other machines, especially domain controllers.

**Takeaway:** the commands alone could be an admin at work. The parent and grandparent processes are what prove this is an attack, so always check the process tree.

**Terms**

| Term | Meaning |
|------|---------|
| Discovery | The stage where an attacker explores the network to decide what to do next |
| Reverse shell | A program that connects from the victim back to the attacker, giving them remote command access |
| DMZ | A network zone for servers that must be reachable from the internet |
| Domain controller | The server that manages logins and accounts for the whole domain |
| `w3wp.exe` | The process that runs websites on Microsoft's IIS web server, which Exchange uses |
