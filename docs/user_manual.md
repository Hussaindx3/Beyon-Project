# User manual

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Author** | Husain Abdulla (202204456), Bahrain Polytechnic · CLP at Beyon (Batelco), RAN Radio Back-office |
| **Version** | 1.9 draft, 16 November 2026 (an empty sheet is refused; the *Blocks publication* column; findings to review chosen from a list) · 1.8, 8 November 2026 (*Check a sheet* asks for the department; *Data quality* lists each department's file with its own score) · 1.7, 5 November 2026 (each tab keeps its own sign-in: two accounts can be tested at once) · 1.6, 4 November 2026 (*Check a file*: every file is also scanned by the ClamAV antivirus) · 1.5, 3 November 2026 (RAN Guard: *Open anyway* for a file that could not be fully checked) · 1.4, 1 November 2026 (*Check a file* for every role, section 5a; RAN Guard 1.5.0) · 1.3, 31 October 2026 (RAN Guard 1.4.0 on a tester's own computer) · 1.2, 30 October 2026 (RAN Guard in Chrome and Edge, section 10) · 1.1, 25 October 2026 (screenshots; RAN Guard 1.3.1; the browser's *Not secure* in the lab) · 1.0, 25 October 2026 |
| **For** | Everyone who uses the system: RAN engineers, data analysts, auditors, administrators and interns, and every staff member with RAN Guard on their computer |
| **Related** | `docs/reference.md` (every feature, for the people who run the lab), `docs/handover/runbook.md` (operations) |

This manual says how to use the system, page by page and role by role. It does not explain how the system is
built or run; for that, see the README and the runbook. The lab holds **synthetic data only**.

## 1. Before you start

* **Address:** `https://127.0.0.1:8443/dashboard/` in Chrome or Edge, on the computer where the lab runs.
  `http://127.0.0.1:8080` only sends you to the HTTPS address. In the lab the browser shows **Not secure**:
  the connection is encrypted (TLS 1.3), but the certificate is the lab's own, which the browser does not know.
  A server in the company gets a certificate from the company's authority, and the warning goes.
* **From the web, if you were invited:** `https://lab.ranguard.tech/dashboard/`. Cloudflare first asks for your
  e-mail and sends you a code (only invited e-mails receive one), then the lab's own sign-in appears. It works
  only while the lab owner has the web access switched on; company and Polytechnic networks may block the address.
* **Account:** your administrator gives you an account with one role (section 3) and a temporary password.
* **Your password is yours:** never share it, never write it in a sheet, a chat or an e-mail, and never send
  a screenshot that shows it. Nobody from the project or IT will ever ask you for it.
* **What is recorded:** every sign-in, refusal, upload, correction, approval, publication, export and triage
  goes into a tamper-evident audit log with your username and the time. Passwords and data values never do.

## 2. Signing in and out

![The sign-in page](img/manual/01-sign-in.png)

1. Enter your **username** and **password** and press **Sign in**.
2. **First sign-in:** the system asks you to choose your own password before anything else (15 to 128
   characters, not a common password, and without your username). Then sign in again with the new one.
   A temporary password stops working after 24 hours.
3. **A sign-in lasts one hour, in its own tab.** Refreshing the page keeps that tab signed in, as the same
   account; a new tab asks you to sign in (a duplicated tab keeps its account); closing the browser forgets them
   all. To try two accounts at once (an Admin and an engineer, say), sign in to each in its own tab.
4. **Sign out** (left menu) when you finish: it ends that tab's sign-in at once (and a duplicate of that tab).
   Accounts signed in other tabs stay signed in until you sign them out too.
5. **Forgot your password?** Open it under the sign-in form, type your username and press **Tell an Admin**. The
   Admins are told; an Admin checks it is really you and gives you a temporary password **in person**, and you
   choose your own when you sign in with it. Nothing changes on your account until then. The page shows the same
   sentence whatever name you type, and nobody will ever ask for your password by e-mail, chat or phone (DC-68).

| Message | What it means | What to do |
|---|---|---|
| Wrong username or password, or the account is locked | Five wrong passwords lock the account for 15 minutes | Wait 15 minutes, or ask the administrator to unlock it |
| Too many attempts. Wait a minute and try again | The sign-in limit (10 a minute) was reached | Wait one minute |
| Your session has ended (a sign-in lasts one hour) | Sessions end on purpose, and at once after Sign out | Sign in again |

If you did not try to sign in and your account is locked, tell the auditor: someone may be guessing your password.

## 3. What each role sees

| Page | RAN Engineer | Data Analyst | Auditor | Admin | Intern |
|---|---|---|---|---|---|
| Home (the first page after sign-in) | ✓ | ✓ | ✓ | ✓ | ✓ (counts only) |
| Data quality | ✓ | ✓ | ✓ | ✓ | ✓ (counts only) |
| Site profile | ✓ | ✓ | ✓ | ✓ (no history) | ✓ (masked, no history) |
| Site map | ✓ (exact positions) | ✓ (about 1 km) | ✓ (about 1 km) | ✓ (about 1 km) | ✓ (about 1 km) |
| Monthly data | ✓ | ✓ | ✓ (reads only) | | |
| Check a sheet | ✓ | ✓ | | | |
| Check a file | ✓ | ✓ | ✓ | ✓ | ✓ |
| Anomalies and site risk | ✓ | ✓ | ✓ | | |
| Security | | | ✓ | ✓ | |
| Blocked files | | | ✓ | ✓ | |
| Audit log | | | ✓ | ✓ | |
| Accounts and devices | | | | ✓ | |
| Exports (CSV) | ✓ | ✓ | ✓ | | |

The menu shows only the pages your role may open, but the menu is not the protection: the system checks your
role on every request. An Admin manages accounts and does not work on the data (separation of duties).

## 4. Home, Data quality, Site profile and Site map (everyone)

**Home** is the first page after you sign in. It shows the state of the lab at a glance, and only what your role
may read:

* **Groups:** *Official site data* (everyone): the sites in the official data, when it was last updated, the
  required fields filled and the records kept out at the last update; *Latest upload* (Engineers, Analysts and
  Auditors): the newest upload, whatever its kind. For the month's six files: its next step, a bar of the six
  steps, and the serious, moderate and minor problems of its latest check. For a sheet of new sites (one file, on
  *Add sites*): its approval step, a bar of its two steps, the new sites and the rows kept out. Every upload takes
  the next number, whatever its kind; *Department sheets* (the same roles): the sheets checked today and the latest one's
  score; *Risk and security*: unusual changes and sites at high risk (the same roles), security alerts to review,
  whether the official data is intact, and the files RAN Guard blocked today and this week (Auditors and Admins).
* **Every number says what it is:** a sentence under it in plain words, and its **?** says where it comes from.
  Before the newest upload's first check, its problems read *Not checked yet*. *Sites* shows how many new sites the
  last update added (*+3 new*); a site already in the official data is updated and not counted again.
* **In short:** the sentence on top says how many sites the official data holds, when it was last updated, where
  the latest upload stands and how many things wait for you. An upload, a check or a sheet changes the figures at
  once; the official data changes only when an upload is published. **Refresh**, on the right of the title, reads
  every figure again.
* **Latest activity** (Engineers, Analysts and Auditors): the ten newest things done in the lab that your role may
  read: who uploaded the month's files, checked a department sheet, published, or proposed, approved or rejected a
  correction, and when.
* **Your tasks:** one sentence per thing that waits for you, each a link to the page that does it:
  * the next step of the newest upload, if your role does that step (Monthly data);
  * RAN Engineers: corrections proposed by someone else that wait for your approval; your own never appear
    here, because another engineer must approve them (four-eyes rule) (Monthly data);
  * Data Analysts: your own corrections still waiting for an engineer, and those rejected for the newest upload
    (Monthly data);
  * RAN Engineers and Data Analysts: findings of the latest anomaly run still open (Anomalies and site risk);
  * Auditors: open security findings waiting for your review, never one about yourself (Security);
  * Auditors and Admins: an integrity check that found records not matching their seal (Security), and files
    RAN Guard blocked today (Blocked files).

  When nothing waits, it says **Nothing waits for you.**

![The Data quality page](img/manual/02-data-quality.png)

* **Published sites:** how many sites are in the trusted data, by status and by region.
* **Latest publication:** completeness, duplicate sites and issues before and after cleaning, and how many
  records were held back because of a blocking issue.
* **Quality of a check** (not for interns): choose a validation run (the newest first).
  * **Quality score** out of 100 with its grade: **Good** is 90 or more, **Fair** 75 or more, **Poor** below; never
    Good while a High issue is left (a yellow message says why). Under it, one bar per quality dimension
    (completeness, validity, consistency, uniqueness, referential integrity, currentness, standardisation): the share
    of records with no issue of that kind, how many records have one, and how much the dimension counts.
  * **Records checked, Issues, Records with no issue, High issues.**
  * **Quality over time:** the score of each check up to the chosen one; hover a point for its upload, its kind
    (as uploaded or with corrections) and grade.
  * **Issues by region:** each issue placed at its site (a cell, sector, piece of equipment or link through its
    site); hover for how many sites have an issue. *Other or missing* is a region written wrongly in the upload.
  * **Clean records by table:** records, issues and the share of clean records in each of the six tables.
* **Department files** (not for interns or admins): every sheet checked on *Check a sheet*, under the department it came from, with **that file's own score**, not the monthly upload's. The table shows the department, when, who, rows, problems, High problems, score and grade; filter by department, then choose a file to see its score ring and its four parts. Only the counts and the score are kept, in the audit log: never the file, its name or a value from it.
* **Latest validation runs:** each upload's run and how many issues it found (not for interns).
* **Exports (CSV):** see section 8.

**Site profile** shows one published site. Choose a region (or every region), then the site: type part of its ID or
name to find it.

* **Figures:** status, region, type, how many sectors, cells, links and pieces of equipment it has, and its **Seal**:
  *Verified* when every record shown matches the seal it got at publication. If one does not, a red message says so:
  tell the auditor.
* **The trusted record**, field by field, as published (sensitive values masked for your role, as everywhere).
* **Network:** its sectors with their cells, and its transmission links; **Equipment:** every unit with its serial
  number masked for your role.
* **History** (RAN Engineers, Data Analysts and Auditors): the issues found on the site or its parts in every upload,
  the corrections proposed for them (an analyst sees only their own) and the anomaly findings on the site, newest
  first. Together they show how a problem was found, corrected, approved by another engineer and published.

**Site map** shows the published sites on a street map of Bahrain. Choose a region (or every region) and the
statuses to show.

* **Figures:** how many sites are on the map, how many of each status, and how many were *Changed outside
  publication* (their record does not match its seal: a red message says so; tell the auditor).
* **The map:** each site is a point coloured by its status (Active teal, Planned violet, Decommissioned grey; the
  colours are written above the map). Point to a site to read its ID, name, status, type, region and seal. Choose
  it, and a link opens its **Site profile**. Zoom with the mouse wheel or the + and − buttons.
* **Find a site:** type part of a site's ID or name in the box above the map and choose it from the list (only the sites on the map, with the filters above). The map moves to it and puts a dark ring around it; the line under the box says its status, type, region and seal, and the link under the map opens its profile.
* **Positions:** RAN Engineers see them exactly. Every other role sees them rounded to about 1 km, as in every
  export, so sites close together can share one point; the table under the map lists every site.
* **The street map** comes from OpenStreetMap (© OpenStreetMap contributors). Your browser asks OpenStreetMap for
  the map pictures of the area on screen, so OpenStreetMap sees your address and that area, and the dashboard's
  address, never the page or a site. The sites are drawn by your browser and never go to OpenStreetMap. If the
  street map stays blank (no internet, or OpenStreetMap refuses), the points, the labels and the table still work.

## 5. Check a sheet (RAN Engineers and Data Analysts)

Check any site sheet as it is, in any layout, before it is shared or uploaded. **The file is not stored**: it
goes to the system, is checked in memory and is forgotten. Only its counts and score are kept, under the
department you choose, so that department's file is listed with its own score on *Data quality*.

![A checked sheet with link problems](img/manual/03-check-a-sheet.png)

1. Open **Check a sheet**, choose the **department** the sheet comes from (from the list; *Check the sheet*
   waits for it), then choose one `.xlsx` or `.csv` file (at most 20 MB, no macros).
2. Read the result: the **quality score**, the count of problems by severity, every rule with its count and
   what to do, and the list of problems with the **row number Excel shows**.
3. Fix the problems in your own copy of the sheet, or send the list to the person who owns the data.

| Severity | Meaning |
|---|---|
| High | An error that must be fixed (a missing mandatory field, a duplicate ID, a formula hidden in a cell, a dangerous link) |
| Medium | Probably wrong, check it (a value outside the agreed list, a link to check before opening) |
| Low | Tidy it (spaces at the start or end of a value) |
| Review | Two fields disagree; ask the data owner which one is right |

**Links.** Every link in the sheet is checked **without being opened**: links written in a cell, in a
`HYPERLINK` formula, or attached to a cell. **SG-04** means a link that must not be opened (it can run
something, open a network share or is on the block list): remove it and tell IT security. **SG-05** means a
link to check before anyone opens it (not encrypted, an IP address, a look-alike name, a shortener, or a name
hidden before `@`). Never click a link to "see if it is safe".

The page refuses a file that is not really a sheet, holds macros, or is too large, and says which. A sheet with
headings but no data rows (or only blank rows) is refused too: there is nothing to check, so no score is kept for it.

## 5a. Check a file (everyone)

Check **any file before you open it**: an e-mail attachment, a download, a file from a USB stick. The system
checks it the way RAN Guard does on a computer, **without opening it**, scans it with the **ClamAV
antivirus**, then deletes it. Its name is never sent: only its type (for example `.pdf`).

1. Open **Check a file**, choose the file (any type, at most 20 MB) and press **Check the file**.
2. Read the verdict at the top and do what it says:

| Verdict | What to do |
|---|---|
| **BLOCKED** | Do not open it. Delete it; if you need what it holds, ask IT security to look at it. Do not forward it |
| **WARNING** | Open it only if you expected it: check each point marked *Warning* with the person who sent it |
| **CLEAN** | No risk found by these checks, and the antivirus found no known virus. Still, open it only if you expected it. If the page says *No antivirus scanned it this time*, the antivirus was not reachable: check the file again in a minute |

3. The table lists every check, the reasons first: what the file really is (a program under another name is
   blocked; scripts, installers, shortcuts and disk images are warned about), macros, risky parts of Office
   files, what a ZIP holds, scripts and launch actions in a PDF, every link inside, judged without being
   opened, and the **Antivirus** row: known viruses, worms and trojans (ClamAV; its signatures are updated four
   times a day, and their date is shown under the table). A link shown there comes from the file: do not open
   or copy it.

Not checked here: what a script would do, a virus too new to have a signature yet, files protected by a
password, and in archives other than ZIP (RAR, 7-Zip, which are warned about) anything but known viruses. Ten files a minute; if others are being checked, wait a
minute and try again. To check a sheet's **data** (problems by row, quality score), use *Check a sheet*.

## 6. Anomalies and site risk (RAN Engineers, Data Analysts and Auditors)

After an upload, an engineer or analyst starts an **anomaly run**: it compares the upload with the trusted data
and lists valid-looking but suspicious changes (a site that moved, equipment that changed with no reason).

1. Choose a **run** (the newest is first).
2. **Site risk:** sites ranked from 0 to 100 by their findings. A run with no open or confirmed finding has no
   site at risk, and the tab says so.
3. **Findings:** each change, its detector, its score and the record.
4. **Review an anomaly** (engineers and analysts): choose the finding from the list (its number, detector, site
   and status, as in the table), choose *confirmed*, *false positive* or *open* again, and write what you
   checked. The note is required and recorded. A run with no finding has nothing to review, so the form is not
   shown.

A finding is a **lead to check, not proof** of a mistake or of misconduct.

## 7. Security, Blocked files, Accounts and devices (Auditors and Admins)

![The Security page](img/manual/04-security.png)

**Security** shows patterns in the audit log (detectors SB-01 to SB-10) next to the alerts of the network
sensor (SB-11, source *Network (Suricata)*):

* **Open findings**, **Open network alerts**, and users at high risk.
* **Findings:** filter by status and by **Source** (*Audit log* or *Network (Suricata)*).
* **Recent warnings:** the latest warning events of the audit log.
* **Live: show new warnings as they arrive:** while it is on, a panel shows the 10 newest warnings and reads them
  again every 15 seconds, with how many arrived since you switched it on. Only that panel changes; switch it off
  when you are done.
* **Analyse the audit log now:** looks for the patterns at once (the system also does it every hour).
* **Verify the audit chain now:** recomputes every link of the chain. It must say *Chain intact*; anything else
  is an incident (runbook, section 11).
* **Review a security finding** (Auditors only): choose the finding from the list, then *confirmed*, *false
  positive* or *open* again, with a note. You can never review a finding about yourself, so the list leaves those
  out: another Auditor reviews them.

![The Blocked files page](img/manual/05-blocked-files.png)

**Blocked files** lists what RAN Guard blocked or warned about on the company's computers: the computer, the
verdict, the real file type, the reasons and the file's fingerprint (SHA-256). It never shows the file's name
or content. For a blocked file, ask the user where it came from and report the sender to IT security.

**Audit log** (Auditors and Admins) is every security and data event, in a chain where each event seals the one
before it:

* **Live: show the newest events as they arrive:** the 10 newest events, read again every 15 seconds while it is
  on, with how many arrived since you switched it on (for watching a demo or a test as it happens).
* Choose a **period** (24 hours to 90 days), and narrow it by **severity**, **event type**, **user** (for example
  `eng1` or `guard:BTC-LT-0412`) or **words in the message**.
* **Figures:** events, warnings and errors, users, event types, and **Chain**: the newest check of the whole chain
  (*Intact*, *Broken*, or *Not checked yet*; run one on the Security page). *Broken* is an incident (runbook,
  section 11).
* **Events per day** and **Most frequent events**, then the events themselves, newest first.
* Select an event to see its **link**: *Intact* when its own seal and its link to the event before still match;
  *Broken* when it was changed after it was written. The two hashes are shown shortened.

**Accounts and devices** (Admins only):

* **Figures:** accounts, active, disabled, locked, with a temporary password still to change, and deleted.
* **Accounts:** select one to **change its role**, **disable** it (tick the box first: every session of the
  account ends at once) or **enable** it again, or **unlock** it. You can never change your own account (another
  Admin must).
* **Ask to delete** (DC-63): tick the box, then *Ask to delete*. The account is disabled at once and shows
  *Deletion waits for approval*; two RAN Engineers decide on **Account deletions**. When both approve, the account
  is deleted for good and leaves the list (it is counted under *Deleted*); its name stays in the history and can
  be given to a new account later, which has its own ID (DC-66). If an engineer refuses, the account stays
  disabled and you may enable it again.
* **Forgot password requests** (DC-68): people who pressed *Forgot your password?* on the sign-in page, the waiting
  ones first (*Home* also tells you how many wait). Check it is really the person, face to face or on a phone number
  you already know. Select the request: it shows the reset command for that account; type it on the lab server and
  give the temporary password in person, and the request closes by itself (*Password given*). If the person did not
  ask, tick the box and **Dismiss**. Your own request is answered by another Admin.
* **A new account or a new password is never made on this page**, so no password is ever on a screen. On the lab
  laptop, put a generated password in the clipboard, then type one of these and paste the password (right-click)
  when asked; it is temporary, so the person chooses their own at first sign-in, within 24 hours:

  ```
  docker compose exec api python -m app.users create --username <name> --role "<role>" --temporary
  docker compose exec api python -m app.users reset --username <name>
  ```

  Give the password in person, never by e-mail or chat. Both are written to the audit chain.
* **RAN Guard computers:** every computer enrolled (from the audit chain): *Active*, *Revoked* or *Expired*, when,
  by whom, and its token ID. Select an active one to **revoke** its token (tick the box first): its reports are
  refused at once. A computer is enrolled on the lab laptop only (`python -m tools.enrol_device`), and its token
  travels on a USB stick, never through a browser.

**Account deletions** (Admins and Auditors read every request; RAN Engineers decide), DC-63 and DC-64:

* **Admins and Auditors:** the figures (requests waiting, deleted and refused) and every request, newest first: the
  account, who asked and when, the status, the approvals (*1 of 2*), who approved or refused, and when it ended.
* **RAN Engineers** see only **Waiting for you**: the requests they may still decide, without figures and without
  the accounts already deleted or refused.
* **To decide** (RAN Engineers): select a request, tick *I checked with my team that … is no longer
  needed*, then **Approve** or **Refuse**. You cannot decide a request you asked for, your own account's, or one you
  approved already, and an account made less than 7 days ago cannot decide (an Admin creates accounts). The second
  approval, by another engineer, deletes the account; one refusal ends the request. Home lists each request that
  waits for you.

## 8. Exports (RAN Engineers, Data Analysts and Auditors)

On the Data quality page, **Prepare** an export of the published sites, the equipment or the issues of the latest
run, then **Download** it.

* Exports are **always masked**, for every role: coordinates to two decimals, serial numbers as `****1234`.
* Text that a spreadsheet would run as a formula is neutralised with a leading `'`.
* Every export is recorded with your name and the number of rows. Five exports within 30 minutes are reported
  to the auditor (SB-10).
* A file you save is outside the system's control: keep it only as long as you need it, and never send it
  outside the company.

## 9. The monthly data workflow (RAN Engineers)

The six RAN files of the month go through these steps on the dashboard's **Monthly data** page. Every step is
done by the API, as you, and logged; the page offers only what your role may do (an Auditor reads every step).

| Step | Who | What happens |
|---|---|---|
| 1. Upload | Engineer or analyst | The six files go into `staging`, untouched; wrong files are refused |
| 2. Check | Engineer or analyst | 14 rules (VR-01 to VR-14) list every issue with its record |
| 3. Anomalies | Engineer or analyst | Suspicious changes against the trusted data (section 6) |
| 4. Correct | An engineer or analyst proposes, **another** engineer approves | Every change has a source and a reason; nobody approves their own |
| 5. Check again | Engineer or analyst | The same rules, with the approved corrections applied |
| 6. Publish | Engineer | Records without blocking issues go into the trusted data and are sealed; the others are held back |

Then an Auditor verifies: the integrity check of every sealed record, and the audit chain (section 7). Once an
upload is published, its workflow is over: a step that was not done before is shown as **Skipped**.

**Quick check or deep check** (engineers and analysts, *Check* tab):

| Button | Takes | What it does |
|---|---|---|
| **Quick check** | Seconds | Only the rules that block publication, with the approved corrections applied: how many records would be published and held back **if you published now**, by table and why. Nothing is stored |
| **Deep check** | Longer | Every rule (a stored run, with the approved corrections if there are any, the same for an engineer and an analyst), then anomalies against the trusted data, then the quality score; the steps are shown as they run, then one summary, and the run list below opens on the new run |

The single steps (check, check again with the corrections, look for anomalies) are under *One step at a time*.
Publishing still needs a corrected run that is up to date: a quick check is only an answer, never a run.

**Severity and blocking are two different things.** Severity (High, Medium, Low) says how serious an issue is;
its **rule** decides whether the record is held back at publication. The *Blocks publication* column of the issue
list says which: every High rule blocks, and so do VR-03 (Medium) and VR-08 (Low); VR-05 and VR-09 to VR-14 do
not. *Unknown* means the issue's rule is no longer in the catalogue.

**One issue in full:** on the *Check* tab, select an issue in the table. You see its severity, its quality
dimension, whether it **blocks publication** (the record, and every record that depends on it, is held back until
it is corrected) and its status; what is wrong and what to do; **the record** field by field, as uploaded beside
the trusted data now (*this issue* marks the fields it names, *changed* the values that differ); the other issues on
the same record; and the corrections already proposed for it. Sensitive values are masked for your role, as
everywhere. If the trusted record does not match its seal, a red message says so: tell the auditor. Under it, an
engineer or analyst can propose a correction.

**Adding files** (*Add files: the month's data, or one file to check*): choose any file on your computer, at most
20 MB each.

| You choose | What happens |
|---|---|
| The month's six RAN tables as CSV files, under any names | **Upload as the month's data**: the system recognises each table by its first row (its column names) and stores all six or none |
| One Excel (.xlsx) or CSV file on its own, for example a department's site sheet | Choose its **department**, then **Check this file**: its problems, quality score and columns are shown, as on *Check a sheet*, and its score is listed under that department on *Data quality*; the file is not stored and goes no further |
| Any other file on its own: a PDF, a Word or PowerPoint file, a text file, a program | **Check this file for safety**: the same checks and verdict as *Check a file* (section 5a); only its type is sent, never its name, and it is not stored |
| Other files together with CSV or Excel files | Listed with the reason; nothing is sent. Choose such a file on its own to check it for safety |

## 9a. Add sites from one sheet (RAN Engineers and Data Analysts; the Admin decides as the manager; Auditors read)

New sites can come in one file instead of the month's six (**Add sites**, menu *Data*):

1. **Empty sheet with the columns** gives a CSV file with the site columns; fill one row per new site (Excel or
   CSV, at most 20 MB). Only the file's type is sent, never its name.
2. **Check and upload**: every rule checks the sites at once. Each row says **To add** or **Kept out**, and
   why: already in the official data (a sheet adds new sites only; changes come with the monthly upload),
   probably the same site as an official one, or the rule it breaks.
3. **Another engineer** opens the sheet and chooses **Approve and add the new sites** (the new sites join the
   official data and are sealed; *Sites* on Home rises, with *+N new*) or **Refuse** with a note. Nobody
   approves or refuses their own sheet; Home shows the other engineers the sheet that waits for them. When no
   engineer can, the **Admin** (the manager) decides it, except for a sheet from an account made in the last
   7 days; every Admin decision is a high-risk event the Auditor sees.

A new site has no sectors, cells or equipment yet: they come with the monthly upload, and the row says so.

## 10. RAN Guard on your computer

RAN Guard checks a file **before it opens**: what it really is, macros, risky content, what a ZIP holds, the
scripts and links inside a PDF, the links inside it and Windows Defender. It also checks every file that
finishes downloading. Without RAN Guard, use *Check a file* on the dashboard (section 5a).

**Install or update:** run `RAN-Guard-Setup-1.5.0.exe` and follow the steps; no administrator rights are needed.
An update installs over the older version and stops it first. To scan
on every double-click, open **Settings > Apps > Default apps > RAN Guard** and choose it for Office, PDF and ZIP
files (Windows lets only you change this).

**Scan a file:** right-click it and choose **Scan with RAN Guard**, or double-click it once RAN Guard is your
default. A new download is scanned by itself; a clean download stays quiet.

![RAN Guard blocking a file](img/manual/06-ran-guard.png)

| Verdict | What to do |
|---|---|
| ✓ **Clean** | Open it with **Open** (RAN Guard checks again that the file was not changed since the scan) |
| ! **Be careful** | Open it only if you trust where it came from (**Open anyway**); otherwise close it and ask the sender |
| ✕ **Blocked** | It is not opened. If you expected the file, ask the sender for a clean copy. Never try to open it another way |
| ✕ **Blocked**, *could not be fully checked* only | Nothing harmful was found, but the file is too large to unpack, damaged or locked with a password. Ask the sender for a smaller or unlocked copy; if you know the file, **Open anyway…**, read the warning and type **OPEN**. The administrator sees that you opened it (never its name). Any other reason to block has no *Open anyway* |

**Check a link:** open the Start menu, type **Check a link**, paste the link you were sent and press **Check**.
RAN Guard judges it from its text and **never opens it**: red *Do not open it*, yellow *Check it before
opening*, green *Nothing risky found*. A green link is still only one you expected.

![The Check a link window](img/manual/07-check-a-link.png)

**What RAN Guard sends:** for a blocked or suspicious file, the computer's name, the file's fingerprint, its type,
the verdict and the reason codes, never the file's name or content. Clean files are never reported.

**Remove it:** Settings > Apps > RAN Guard > Uninstall. Nothing is left behind.

**On your own computer, as a tester:** the administrator brings RAN Guard, the browser extension and two small files on a USB stick, and connects RAN Guard with you; then deletes the files. RAN Guard works on its own from then on; what it blocks also reaches the administrator while the lab is on line, with no file name and no content, as above.

### RAN Guard in Chrome and Edge

RAN Guard also checks **every site before it opens** in Chrome and Edge, with the same link rules. A safe site opens as usual and you see nothing. Otherwise a RAN Guard page appears instead of the site, **before the site is contacted**:

| You see | What to do |
|---|---|
| ! **WARNING** (amber) and the reason, such as *not encrypted* or *a link shortener hides the real address* | **Go back**, unless you know and trust the site. **Continue to …** opens it, and that site is not asked again in that tab until you close the browser |
| ✕ **BLOCKED** (red) | The site cannot be opened from here. **Go back**. If you expected it, tell Information Security |

Your own computer (the lab's dashboard at `https://127.0.0.1:8443`) is never stopped. RAN Guard judges the address on your computer only: it does not read the pages, keep your history or send any address anywhere.

**Install it (lab laptop):** in Chrome open `chrome://extensions` (in Edge `edge://extensions`), turn on **Developer mode**, choose **Load unpacked** and pick the project's `extension` folder. On company computers IT installs it for you.

## 11. Getting help

| Problem | Ask |
|---|---|
| Account locked, forgotten password, wrong role | The administrator (a forgotten password is replaced by a temporary one) |
| A file or a link you think is malicious | IT security, with the RAN Guard verdict; do not forward the file |
| A finding you do not understand | The auditor |
| A page that answers *Service unavailable* | Wait 30 seconds and try again; if it stays, the administrator |

---

*AI assistance: this manual was drafted with Claude from the system as built; the screenshots were taken and the
manual checked against the live lab by the author.*
