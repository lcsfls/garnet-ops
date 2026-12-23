# Changelog

All notable changes to this product are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Security-relevant changes are listed under **Security** in every release.

## [Unreleased]

## [0.1.16] - 2026-12-23
<!-- title: Signing in with Forgejo and Gitea works -->

### Fixed

- **Signing in with Forgejo or Gitea failed with "bad-response"** (ADR 0031). They issue a signed JWT as the token, about 900
  characters long with their default key, and GarnetOps took at most 500. Tokens up to 4096 characters are accepted now. Sign
  in again after the update.

- **A forge set up for signing in looked connected** (ADR 0031): registering Forgejo, Gitea or GitHub under Sign-in with a
  forge connects nobody's account, the admin's included, but nothing said so, and the repository list stayed out of reach.
  Connected accounts and **Add repository** now name every forge set up for signing in where your own account is not
  connected yet, with **Sign in with …** for it.

## [0.1.15] - 2026-12-23
<!-- title: Connected forges behind a reverse proxy list their repositories -->

### Fixed

- **Connected Forgejo and Gitea accounts behind a reverse proxy listed no repositories** (ADR 0030 addendum). GarnetOps kept
  only repositories whose clone address, as the forge reported it, was https on the connected host. A forge that knows itself
  by an internal address (`ROOT_URL` such as `http://localhost:3000/`) reported that one, and the list stayed empty without a
  word. The clone address is now built from the address you connected and the repository's name. Press **Refresh** on the
  connection after the update to load the list again.
- **Add repository** names a connected account that is still being checked or whose check failed, instead of offering to
  connect one, and shows the account's list as soon as the check is done.

## [0.1.14] - 2026-12-23
<!-- title: Add repository offers your connected accounts -->

### Changed

- **Add repository offers your connected accounts** ([docs/connected-accounts.md](docs/connected-accounts.md)): the dialog
  now starts with **Choose from** for each of your connected accounts, which opens the account's list of repositories. An
  address typed for a repository on the forge of a connected account points to that list as well, so the account's token is
  used instead of a separate token or deploy key. Before, the list was only reachable through Settings → Connected accounts.

## [0.1.13] - 2026-12-18
<!-- title: Security fixes in GarnetOps's own dependencies -->

### Security

- **Own dependencies raised to their fixed versions** (13 open findings GarnetOps reported for its own repository):
  - **Hono 4.13.27 and @hono/node-server 2.1.13** (API and update sidecar; were 4.13.12 to 4.13.13 and 2.1.3 to 2.1.5). These
    run in the images. The advisory that matters most here is GHSA-h7mg-cq63-vhpq: the router could skip middleware registered
    for all paths for some sets of routes and for paths with an encoded line terminator, and GarnetOps registers its sign-in
    check that way. Whether GarnetOps's routes were affected was not reproduced; update. The other advisories concern features
    GarnetOps does not use (`mount()`, `csrf()`, `validator('form')`, the `css` helper, WebSocket upgrades) or path rules in a
    reverse proxy in front of it.
  - **Vite 8.3.8** (was 8.3.4; GHSA-p4f5-76q4-ffq7, critical, remote code execution through a development server reachable on
    the network). Build tool only: not in any image. The development server of this repository listens on `localhost`; anyone
    who started it with `--host` on a shared network should update their checkout.
  - **SvelteKit 3.1.1 and @sveltejs/adapter-static 4.0.1** (were 3.1.0 and 4.0.0). The web app is built as static files with no
    SvelteKit server at run time, so the server-side advisories do not apply to the images; the build-time one
    (GHSA-m9j8-jcmv-hp69) needs server-only modules with secrets, which the web app has none of.

## [0.1.12] - 2026-12-09
<!-- title: Hetzner Inference, and AI triage on the overview -->

### Added

- **Hetzner Inference as a model for AI triage** ([docs/ai.md](docs/ai.md), ADR 0055): in Settings → AI, choose Hetzner
  Inference instead of typing an address, paste your Inference Token, load the models and choose one. It is a hosted service
  outside your network, so the confirmation that finding data may be sent there is asked for at once and the warning stays
  visible. GarnetOps asks its reasoning models for the least thinking and proposes a longer answer, and names two cases that
  read as errors before: an answer length used up before anything was written, and a used-up spending cap.
- **AI triage on the overview and in the findings list** (ADR 0055): a card on the overview shows whether a model is connected,
  how many open critical and high findings have a suggestion, what the suggestions say and the newest of them, and asks about
  the next findings in one click (at most 10, one at a time, while the page is open). Each finding in the list carries its
  suggestion in words, with a filter by suggestion. A suggestion changes no finding, grade or gate.

### Fixed

- AI settings: an API key pasted with a space, a line break or quotes around it was sent as typed, and the model server
  refused it as a wrong key. GarnetOps now removes them (and a copied "Bearer ") before storing the key, and refuses a key
  with a space inside with a clear message. A failed test now also names the HTTP status.

### Changed

- AI settings: an address outside your network that this server cannot resolve was stored as "not checked yet". For a hosted
  service known by name the confirmation is now required before it is stored.

## [0.1.11] - 2026-11-18
<!-- title: The situation per vulnerability, an inventory, and what is in the image -->

### Added

- **Situation** ([docs/situation.md](docs/situation.md), ADR 0052): a page under Daily that lists each open vulnerability once,
  across repositories, running containers and hosts, known exploited first. A vulnerability's page shows every system that has
  it and what fixes it: an update on the server, a newer image, a commit in a repository (a dependency, or the base image of an
  image you build), or nobody yet. What could not be checked is listed on its own and never counted as fine.
- **Inventory** ([docs/inventory.md](docs/inventory.md), ADR 0053): a page under Infrastructure for systems and the software on
  them, entered by hand or reported by a script, for everything no scan reaches. Scripts use inventory tokens with one scope
  each: write (report and remove systems, read nothing) or read (read the inventory, change nothing). **Where does it run?**
  searches a software name across the inventory, hosts, running containers and repositories. Nothing is connected to, so no
  proof of control is asked for; inventory software is not checked against the vulnerability database, and the page says so.
  With filters and an export (CSV, Excel, PDF, text).
- **In the image, or only in the repository** ([docs/hosts.md](docs/hosts.md), ADR 0054): a finding now says whether its package
  is in a running image built from its repository, as the agent read the image: in a running image, not in the image, or no
  answer. Two filters on Findings, **In a running image** and **Not in the image**, one click each; the finding lists the
  containers, hosts and versions the answer rests on. It is a fact, not a decision: findings, grades and gates stay as they are,
  and a package not found in the image is never shown as good news (front-end code can be compiled into script files).

## [0.1.10] - 2026-11-16
<!-- title: Vulnerabilities by email, and update tests with data -->

### Added

- **Vulnerabilities by email** ([docs/reports.md](docs/reports.md), ADR 0047 addendum): on Account → Notifications, a daily or
  weekly mail with the vulnerabilities found since the last one, from a minimum severity (critical, high or medium), in every
  repository you see or the ones you choose, through the mail channel you choose (SMTP or Microsoft Graph). Per repository it
  names each vulnerability, its package and version and the versions that fix it; known exploited ones (such as Log4Shell)
  first. Nothing new, no mail. It goes only to your own address and only lists what you can see.

### Changed

- Every release is now tested as an update from the release before with data in it: example rows are put in before the update
  and checked after it (nothing lost, every migration run, API and worker running). A release that fails is not published.

## [0.1.9] - 2026-11-16
<!-- title: Packages open on the packages with vulnerabilities -->

### Changed

- **Packages opens on the packages with vulnerabilities** ([docs/packages.md](docs/packages.md)): one row per package over all
  the repositories that have it, what to fix first at the top, with the version that fixes all its open findings (and whether
  that is a major upgrade). The full list of every package stays one click away under **Inventory**. The rarer filters (grade,
  type, set aside, deprecated) moved behind **More filters**, and the export follows the view.
- The number next to **Packages** in the menu counts each package once, as the page lists them.

## [0.1.8] - 2026-11-15
<!-- title: The repositories filters on packages, gate runs and pull requests -->

### Added

- **Packages: the filters of the Repositories page, and an export** ([docs/packages.md](docs/packages.md)): **All**,
  **Critical**, **High** and **No critical or high** by the worst open finding, each with its number; the grade each package
  gives by the repository grade rules (a column, a sort and a filter); packages of repositories set aside on request; a
  filter by package type. **Export** downloads the list as filtered as CSV, Excel, PDF or text.
- **Counts in the menu for Repositories and Packages**: how many have an open critical or high finding, the same numbers as
  the pages' **Critical** and **High**.
- **Pull requests**: each gate filter says how many pull requests it shows.
- **Quality gates → Recent runs**: filter by result (with the number of each) and by repository.

## [0.1.7] - 2026-11-15
<!-- title: Deprecated and yanked packages, as a module -->

### Added

- **Deprecated and yanked packages, as a module** ([docs/deprecated-packages.md](docs/deprecated-packages.md), ADR 0051): off by
  default. Once an admin switches it on, GarnetOps asks the npm registry, PyPI and crates.io (or your own registries, also in
  your own network) which of your packages their maintainers deprecated or yanked, and shows the maintainers' message on the
  Packages page (filter **Deprecated or yanked**) and on each repository. Only package names are sent; npm scopes and name
  patterns you exclude never are. Not findings: no severity, no change to grades. The organisation report (PDF and the
  scheduled mail) and each repository's report count them.
- Quality gate rule **Deprecated or yanked package**, off by default.

## [0.1.6] - 2026-11-12
<!-- title: The code of a finding, and the repository's own gitleaks configuration on request -->

### Added

- **The code of a finding** ([docs/code-viewer.md](docs/code-viewer.md), ADR 0048): **Show code** on a finding reads the
  repository on request and shows where the vulnerable package is declared (manifests and the lockfile, the lines marked) and
  where the code imports it, with syntax highlighting. Read by the worker from a short-lived clone at the scanned commit,
  handed over once, never stored or cached, audited; members and above who see the repository.
- **The repository's own gitleaks configuration, on request** ([docs/secrets.md](docs/secrets.md), ADR 0049 addendum): an admin
  can let a repository's `.gitleaks.toml`, `.gitleaksignore` and `gitleaks:allow` comments count, per repository, with a recent
  sign-in. Its rules add findings; what its exceptions hide is never dropped but listed under **Ignored** as set aside by the
  repository, not counted, not in the gate and not notified. Off by default; switching it off counts them again at once. The
  repository's file cannot pull in other files, and a file GarnetOps refuses sets nothing aside.

## [0.1.5] - 2026-11-12
<!-- title: Security fix for the secret history check, and secrets that are quicker to work through -->

### Security

- **A repository's `.gitleaksignore` could hide secrets from the history check** (ADR 0049; 0.1.3 and 0.1.4). gitleaks also reads
  that file from the scanned directory, besides the empty one GarnetOps names, and in history mode its entries match. Anyone who
  could commit to a repository with the history check on could hide a secret in its history from GarnetOps. The file is now
  removed from the clone before gitleaks runs, and a run refuses to start while it is there. The check of the current files was
  not affected in practice (an entry there has to name the clone's random directory). Run a history check again on
  repositories where this matters (Repository → Secrets → **Check history now**).

### Added

- **Export of the Secrets page** ([docs/secrets.md](docs/secrets.md#export)): CSV, Excel, PDF or text, as on the Findings page,
  with the filters that are set. It lists where each secret was found, never a value, and is audited.
- **Several secrets at once**: tick secrets (or all shown) and mark them as revoked, not a secret or reopen them with one
  reason; each one is audited on its own. Common reasons are one click away in the reason field.
- **Search** the secrets by rule or path.

### Changed

- The Secrets page is quicker to work through: the whole row opens a secret, closing the shown one moves on to the next, the
  detail and the bar of ticked secrets stay in view while the list scrolls, and on smaller screens the detail comes first.

## [0.1.4] - 2026-11-11
<!-- title: Ignore rules for secrets, and a check of proved websites for files that must not be public -->

### Added

- **Ignore rules for secrets** ([docs/secrets.md](docs/secrets.md), ADR 0049 addendum): admins set aside test fixtures and
  examples by path pattern, rule or both, for one repository or all, with a reason, a recent sign-in and an audit entry; or
  with **Ignore similar** on a secret. A secret is set aside only when every place it is known at matches; set aside means not
  counted, not in the gate or notifications, but listed under **Ignored**. Rules live in GarnetOps, never in the repository.
- The audit log names the secret actions (revoked, not a secret, reopened, ignore rules, history check on or off).
- **Files that must not be public on websites** ([docs/websites.md](docs/websites.md#files-that-must-not-be-public), ADR 0050):
  switched on per website by an admin, only for names whose control is proved. The daily look then asks for 24 fixed paths
  (`.env`, `.git`, credentials, configuration backups, SQL dumps and archives, `phpinfo`, server status, `.DS_Store`) and reports
  only what its content proves, so pages that answer every path do not count. Nothing of a file is kept. Findings appear in the
  website's report (area **Files that must not be public**), the websites at a glance and the organisation report; a new
  critical or high one tells admins once. Off by default: until switched on, only `/` is requested, as before.
- API (additive): `PUT /api/v1/exposure/{id}/exposed-files` with `{ "enabled" }`; `exposedFiles` on `GET /api/v1/exposure/{id}`.

## [0.1.3] - 2026-11-11
<!-- title: Secrets in repositories: keys, tokens and files that do not belong there, without storing a value -->

### Added

- **Secrets in repositories** ([docs/secrets.md](docs/secrets.md), ADR 0049): every scan checks the scanned files for keys,
  tokens, passwords and files that do not belong in a repository, with gitleaks (MIT) and GarnetOps' own rules for `.env` files
  with values, private key files and key stores, stored Git, npm, PyPI and registry credentials, kubeconfig with credentials,
  Terraform state, database dumps, `.htpasswd`, `wp-config.php` with a password and personal AI agent settings
  (`.claude/settings.local.json`). The Git history is checked on request (**Check history now**, at most once an hour) or on
  every scan, switched on per repository. A repository's own `.gitleaks.toml`, `.gitleaksignore` and `gitleaks:allow` comments
  are ignored, so nobody can hide a secret from the check.
- **Secrets** page beside Findings: severity per rule, where it is (file and line, or the commit in the history), what to do
  (rotate first), and closing it as revoked or "not a secret" with a reason, audited. A scan never closes one: a secret no
  longer in the files stays open with "Only in the history now". The menu counts open critical and high secrets; the
  repository page has a **Secrets** card with the history setting.
- Gate rule **Secret in the code** (open critical or high secrets in the checked commit), **off** until an admin switches it on,
  so no gate result changes by the update. Pull request checks check the files of their commit for it.
- Notification **New secrets** for channels (once ticked) and in the app: counts by severity, never a path.
- API (additive): `/api/v1/secrets`, `/api/v1/repositories/{id}/secrets`; the scanner service's `POST /v1/secrets` (ADR 0028).

### Security

- The value of a found secret never leaves the scanner container: it is replaced by its SHA-256 there, and GarnetOps stores only
  an HMAC of that with the organisation's own random key, sealed in the vault. No matched line, no commit author is kept, and
  secret findings are never sent to the AI.
- The repository's own `.gitignore` now also excludes personal AI agent settings (`.claude/settings.local.json`,
  `CLAUDE.local.md`), which can hold commands with credentials.

## [0.1.2] - 2026-11-05
<!-- title: Host agent on Alpine and OpenRC, and an SSH server check that finds sshole -->

### Added

- **Host agent on Alpine and other hosts with OpenRC** (`docs/hosts.md`, ADR 0037): the install script now installs the agent as an
  OpenRC service where OpenRC runs, under `supervise-daemon` as the unprivileged user `garnetops-agent` with `umask 077`,
  `no_new_privs` and memory and CPU limits where OpenRC applies them. It creates the user with BusyBox's tools and downloads with
  curl, GNU wget or BusyBox wget (HTTPS address only, checksum checked as before). OpenRC has no sandbox like systemd's; the docs
  list exactly what is missing and why the agent stays read-only and unprivileged. Hosts with neither systemd nor OpenRC get a
  clear next step. The host list and page say **OpenRC service**.
- **SSH server check**: the agent without Docker reads the SSH server (OpenSSH, Dropbear or none), the OpenSSH package version, the
  C library (musl or glibc, from sshd's program interpreter), which program runs (on Alpine `sshd.pam` with `openssh-server-pam`
  and `UsePAM yes`), whether it uses PAM, and the global values of six authentication
  settings from `/etc/ssh/sshd_config` and its includes, from files only and never `/etc/shadow`. The host page shows them in the
  new **SSH server** card with report-only findings: password logins (medium), root login with a password (high), empty
  passwords (high). They never change vulnerability findings, counts, grades or gates; only *sshole* counts in the menu's
  "needs attention" while the vulnerability database does not list it yet.
- API (additive): `serviceManager` on `GET /api/v1/hosts` and `GET /api/v1/hosts/{id}`, `ssh` and `configurationNote` on
  `GET /api/v1/hosts/{id}`; the optional inventory fields `sshd` and `serviceManager` for the agent. Older agents are accepted as
  before.

### Security

- ***sshole* (CVE-2026-123158, fixed in OpenSSH 10.6p2)**: on musl systems such as Alpine, OpenSSH without PAM and with password
  logins accepts any password of 257 to 1024 bytes for accounts without a password hash, such as a locked root. The SSH server
  card reports this combination as critical with the action "Set PasswordAuthentication no in /etc/ssh/sshd_config (check key
  login first) and update openssh". Whether OpenSSH is affected follows the vulnerability database's finding (a distribution's
  backported fix counts) and, until the database knows the CVE, the upstream version. Where the host has the CVE finding but its
  configuration does not allow the attack, the finding shows "not exploitable with this configuration" and why; its severity
  stays as it is.
- The agent sets its own file creation mask to 077 under any service manager, and never opens SSH host keys even where an
  `Include` glob matches them.

## [0.1.1] - 2026-11-05
<!-- title: A calmer interface: colours with one meaning, a clear overview and findings, getting started in the sidebar -->

### Added

- **Severity pill**: every severity badge shows its word and a level of four small bars (critical four, high three, medium two,
  low one), so severity reads without colour. The bars are decorative for screen readers; the word is the name.
- **Found and resolved** (Statistics) labels its axis **Found ↑** and **Resolved ↓**, so the resolved counts below the baseline
  no longer read as negative numbers.
- Every text colour pair of both themes is checked against WCAG AA in CI, as are the focus ring and the lightness steps between
  the severities in charts; a lint step refuses hard-coded and faded colours in the web app.
- **Overview: one top statement from your data**, for example "2 critical findings in 2 repositories. Both come from minimist
  1.2.0. One upgrade, to 1.2.6, fixes both. None is known to be exploited." with **Review the fix**, which leads to the fix
  proposal. It takes the colour of the worst open severity (critical, else high); with neither open it says so plainly.
- **Fix first by upgrade**: the overview groups open findings by package and installed version across your repositories and
  names the upgrade that closes them (`from → to`), what it closes (severity pills with counts), in which repositories, and
  leads to the fix proposals or the findings. The target is always one of the advisories' own fixed versions (nothing is
  looked up online) within the installed major version; when that cannot close everything the row says **No single fix**,
  what the upgrade closes and which later major version would close the rest. Known exploited first. Below it: "3 upgrades
  close 12 of 40 open findings."
- **Finding detail**: **Open the fix proposal** leads to the exact proposal; **Also in** lists the same finding in your other
  repositories; EPSS says what it means ("exploit chance, 30 days") next to its value.
- API (additive): `headline`, `remedies`, `remedySummary` and `repositories.last_scan_at` on `GET /api/v1/overview`, scan and
  gate items in its `activity`; `severities` on `GET /api/v1/findings/counts`; `alsoIn` and `fixProposal` on
  `GET /api/v1/findings/{id}`. The overview's `fixFirst` and `recentScans` stay as they were and will be removed in a major
  version.

### Changed

- **Getting started moved to the foot of the sidebar** (owners and admins): one closed line with a rocket and the
  progress ("2 of 6 done"); opened it lists the six steps, each a link to where it is done. Open or closed is kept in
  this browser, it can still be hidden, and the overview starts with what needs attention instead.
- **New colours for light and dark** (AGENTS.md rule 6): calmer warm-grey surfaces, fixed severity colours with their own
  background, text and border, and a steel-blue information colour. Charts, heat tables, badges, banners and the PDF report take
  them from one place, so the app and the PDF cannot drift; the four severities, and the three gate results, also differ in
  lightness.
- **Burgundy only for the logo and the one primary button.** Active navigation, selected table rows and the active tab are neutral:
  a grey surface, the full text colour and a heavier weight. Links are the text colour, underlined. The focus ring, checked
  checkboxes and radio buttons, the current wizard step and the severity filters are neutral as well.
- Banners and notices take the colour of what they talk about: the overview's "critical findings are open" banner is now
  critical (vermilion) instead of amber; errors, information, warnings and the update banner use fixed colours, no tints.
- The counts in the menu (findings, hosts, websites) and the "update available" dot are neutral; the number and its label say it.
- No coloured edges any more: website findings, the website report and the websites report show severity with the pill alone, and
  an unread notification is bold on a neutral surface instead of carrying a coloured bar.
- A certificate that has ended is shown as critical (it was shown like one that ends within a week).
- **One primary button per page.** Buttons are secondary by default; only the main action of a page (for example **Scan all**,
  **Scan now**, **Add repository**, the save of a settings section) is burgundy, and a dialog has its own. **Accept risk**,
  **Decline**, **Unshare**, **Set aside** and **Dismiss** are real buttons; **Remove**, **Revoke** and **Delete** are marked as
  destructive. Page titles no longer repeat the menu icon.
- Text fields, selects, checkboxes and radio buttons have a darker border that stands out 3:1 against every surface in both
  themes (WCAG 1.4.11).
- **Overview**: four key figures (Critical open, High open, Fix available, Known exploited), with the critical and high numbers
  in their colour, their trend and their change against last week, and a muted zero. **Repositories with critical findings** and
  **Accepted risks** left the overview (the top statement and **Findings → Accepted** have them). **Recent scans** and **Recent
  gate runs** left as well: the activity shows them. The header says "Last scan 2 hours ago" instead of "Updated" and a refresh
  button (the page reloads every 30 seconds). Cards keep their own height, in two columns from 1450 px content width.
- **Findings**: the state (Open, Accepted, Resolved, All, with counts) and the search in the first row; severity, repository,
  **Known exploited** and **Fix available** as toggles in the second. A severity toggle shows how many findings it has and is
  off when it has none. Existing links and bookmarks keep working. The table shows Severity, Vulnerability (with
  `package version → fixed in`), Repository, CVSS, EPSS, Published and Detected ("Oct 20 · last week"), with lower rows; a
  column that is empty on the whole page is left out (exports keep it). The detail shows its title once and ends with **Accept
  risk** and **Ask AI**.
- The **Findings** count in the menu is every open finding, not only the critical ones.
- **System status** reloads every minute by itself, so its **Refresh now** button is gone. Fix proposals, pull requests,
  connected accounts and the release check keep theirs: they ask the worker or the forge to look again.
- The website page shows verification, stage 1 and stage 2 as three cards, each as tall as its content; the repository and
  host pages no longer stretch a card to its neighbour's height. Early warnings leave out empty columns.

### Fixed

- The overview's activity showed only seven kinds of audit entries, so an organisation that scanned every day still read
  "Nothing has happened yet". It now lists finished and failed scans, gate checks from pipelines and the audit entries, only
  for repositories you see and that are in use.
- The overview's list of recent scans (API `recentScans`) included repositories that were set aside.

## [0.1.0] - 2026-11-05
<!-- title: Beta: backup and restore, reports, what can be patched now, and certificates at a glance -->

### Added

- **Backup of the whole installation** ([ADR 0046](docs/adr/0046-backup-and-restore.md), `docs/backup.md`): under **Settings → Backup** an owner makes one encrypted file with everything, including every stored access secret, protected by a passphrase of their choice (age format, so it also opens without GarnetOps). The worker builds it; the owner who asked can download it for an hour.
- **Restore in the setup**: the first start of a new installation asks whether to set up a new installation or restore from a backup. The restore runs in one step or not at all, and moves every secret, second factor and webhook secret to the new installation's keys. Backups of older versions are brought up to date on the way. New setting `GARNETOPS_MAX_RESTORE_MB` (default 4096).
- A notification for owners when a backup is downloaded.
- **Websites → Certificates**: every certificate your websites serve, once per certificate, with its names (wildcards marked),
  issuer, expiry with the days left, key, and the websites that serve it. A wildcard certificate on twelve names is one row. The
  TLS section of a website says on how many other names its certificate is served, and where a wildcard does not cover a name
  (the domain itself, or two levels below) it says why (`docs/websites.md`).
- **Add a list of names**: **Add asset → A list of names** takes up to 200 host names or addresses, one per line, for the
  subdomains behind a wildcard certificate that Certificate Transparency cannot show. Every line is checked first and refused
  lines are listed with the reason; the rest are added in one go, each audited and looked at like a single add. API:
  `POST /api/v1/exposure/list`, `GET /api/v1/exposure/certificates`, and `sharedCertificates` in a website's detail.
- **Proxmox VE and LXC containers** (`docs/hosts.md`): the systemd agent tells GarnetOps when the host is itself a container
  (for example an LXC container on Proxmox VE). Its kernel belongs to the machine it runs on, so the host page says so instead of
  checking it. Older agents keep working unchanged.
- The install script checks, in a container, that systemd can set up the agent's sandbox before it installs anything, and if not
  says what to do (in Proxmox VE: enable **Nesting** for the container, or use a VM). Without systemd (Alpine with OpenRC) it names
  the alternatives.
- **Website verification says what to do next.** When the verification file's address redirects, the dialog names where it
  points: another host ("redirects to www.example.com: verify www.example.com instead, or use the DNS record") or another page
  on the same site (often WordPress answering because the file is not there). Redirects are still never followed; only the
  target's host name is kept. Every other verification result also comes with a short next step (`docs/websites.md`).
- **What can be patched now** on Debian and Ubuntu hosts (`docs/hosts.md`): the systemd agent reads what the host's own apt
  sources offer (nothing is fetched), and the packages card says per finding whether it is patchable now (with the command), waiting
  for the mirror, waiting for `apt update`, only fixed in Ubuntu Pro, or without a fix, with a summary such as "12 patchable now, 3
  waiting for the mirror, apt lists 9 days old". When a mirror serves the security pocket and lags, the card shows the sources line
  for the distribution's security server.
- Packages from third-party sources (for example PHP from the ondrej/php PPA or packages.sury.org) are shown as not covered by the
  distribution's security data; PHP from them is judged against its end-of-life data, like on websites.
- **Reports** ([ADR 0047](docs/adr/0047-reports.md), `docs/reports.md`). A **Report** card on every repository and host page: what
  was checked and when (last scan, last successful scan, the vulnerability database it used, the agent's last report), open findings
  by severity with the worst first, grade and quality gate (repositories), kernel, host packages and running images (hosts), early
  warnings, what to do next, and the ten worst open findings. **Download PDF** on the card.
- **Security report (PDF)** on the statistics page: the organisation for the last 7 or 30 days in your own calendar days, with open
  findings and what was found and fixed, the repositories and hosts with the most open findings, the websites, quality gates, early
  warnings, accepted risks, coverage (repositories not scanned successfully yet, hosts not reporting, the vulnerability database) and
  what to do next.
- **Websites at a glance**: a second view on the websites page with every site's availability, certificate days left, worst open
  finding, software behind or without fixes, verification and last look, worst first and sortable; each row opens the site's report.
  The same table is part of the organisation report.
- **Security report by email**, off unless you choose it under Account → Notifications: daily (the day before), weekly (Monday to
  Sunday) or monthly, at 07:00 in your time zone, with the PDF attached if you want. It needs the organisation's mail channel.
- API: `GET /api/v1/reports/organization`, `/reports/repositories/{id}`, `/reports/hosts/{id}`, `/reports/websites`, and
  `GET`/`PUT /api/v1/me/report-mail`.

### Changed

- **GarnetOps is now a beta.** From 0.1.0 on the label beside the logo and the version says **Beta** instead of Alpha:
  feature-complete for everyday use and tested; details can still change before 1.0.
- Websites: a PHP build from deb.sury.org that a site names (`PHP/8.3.14-1+ubuntu24.04.1+deb.sury.org+1`) is judged by its
  upstream version; it was skipped as a distribution build before, although these builds follow upstream releases.

- **Certificate expiry notifications go out once per certificate**: when several websites serve the same certificate, one
  message names the first of them and their number, with a link to the certificate, instead of one message per name. A
  certificate on a single name is told as before. The findings stay per website, so reports and gates do not change.

### Fixed

- A Proxmox VE kernel (`-pve`), or any kernel that does not belong to the reported distribution, is no longer named as that
  distribution's package; the host page could show "no known vulnerability" for a kernel that was never really checked. Kernel
  findings and early warnings that such a report produced are cleared with the next report.
- Debian kernels: the package version is read from the kernel's own version, no longer from the compiler version that
  `/proc/version` also names.

### Security

- Backups are for owners only, after a recent sign-in, at most three an hour; asking and every download are audited and every owner is told. The vault's private key never reaches the API: the worker builds the file, and the passphrase reaches it sealed and is deleted at once. A restore is only possible before the first account exists and with the setup token.
- Every report, PDF and report mail is built with the access of the one person it is for: another member's private repository is in
  nobody else's report. The report mail goes to the person's own address only, contains counts and links but no names of findings,
  packages, paths or code, and is sent at most once per period (the period is recorded before sending, also across a clock change).
  PDF downloads are audited and limited per person.

## [0.0.18] - 2026-11-02
<!-- title: Getting started, a gate wizard, webhooks registered for you, and new statistics -->

### Added

- **Getting started** on the overview, for owners and admins: six steps (connect a forge account, pick repositories, scan on
  push, a notification channel, current vulnerability data, a quality gate in CI) with a progress bar. Each step ticks itself
  off from what is really set up and leads to where it is done; the list can be hidden.
- **Quality gate in CI, step by step**: a wizard on the gates page picks the repository, creates its token with a link to the
  forge's secrets page, and shows the whole workflow file to commit (with a link that fills it in on GitHub).
- **Statistics**: where the open findings are, as a table of repositories against severities shaded by count (each number
  opens that list), and how long the open findings have been open, by severity (up to 7 days, 8 to 30, 31 to 90, over 90).
  Each severity is shaded against itself, and every cell writes its number.
- **Scan on push, registered for you** ([ADR 0045](docs/adr/0045-scan-on-push.md), `docs/scan-on-push.md`): with your own
  connected account on the repository's forge, **Switch on and register in *forge*** creates the webhook in the forge, after a
  dialog that says what will be created and with which account; nothing has to be copied. The card shows whether it is being
  registered, done (by whom) or failed (and why). **Scan on push for all of them** does the same when adding repositories from
  a connected account. Switching off or replacing removes the webhook GarnetOps created. GitHub Apps need the repository
  permission **Webhooks: Read and write** for this (`docs/connected-accounts.md`).

### Security

- Registering a webhook uses only the caller's own connection, checked again by the worker before the token is opened; the
  webhook secret reaches the worker sealed in the vault for that one job and is deleted afterwards in every outcome (a sweep
  removes leftovers after 30 minutes). Jobs carry ids only; failures are stored and audited as short codes.

## [0.0.17] - 2026-11-01
<!-- title: Scan on push -->

### Added

- **Scan on push** ([ADR 0045](docs/adr/0045-scan-on-push.md), `docs/scan-on-push.md`): a webhook per repository for GitHub,
  Gitea and Forgejo. A push to the scanned branch starts a scan at once; other branches, tags and events are ignored, and a push
  while a scan waits starts no second one. Owners and admins, or the owner of a private repository, switch it on with a recent
  sign-in; address and secret are shown once. The repository page lists the last deliveries with their result.

### Security

- Webhook deliveries are read only after their HMAC-SHA256 signature matches; the address is random, the secret is stored
  encrypted with a key outside the database, deliveries are limited per webhook and per address, and at most 5 MB is read.

## [0.0.16] - 2026-11-01
<!-- title: A calmer website page, severities told apart without colour -->

### Changed

- Website page: the sections are tabs at every screen width, the report first and the findings beside it on wide screens,
  instead of every section at once on very wide screens. Each tab shows the worst severity of its area. Verification and
  both stages share one compact card.
- Severities have their own icon everywhere (critical a flame, high a triangle, medium a circle with a mark, low an "i"),
  so they are told apart without colour. In the website report and findings, what needs a look comes first, worst first,
  with a strip in its severity's colour; areas without problems and areas not checked have their own icons.

### Accessibility

- The website sections are a proper tab list (WAI-ARIA tabs): one tab stop, arrow keys, Home and End; each tab's name says
  the severity or the count it shows ("Ports, Critical", "Report, 4 need a look").

## [0.0.15] - 2026-10-31
<!-- title: Our own vulnerability database, and a hint when an update is ready -->

### Added

- A dot at Settings in the sidebar, and the new version next to Updates, when the update service's daily check found a
  newer release. Owners and admins only, who can install it.
- The banner after an update can be closed; this browser keeps it closed for that update, and the next update's banner
  shows again.
- **Our own vulnerability database** ([ADR 0044](docs/adr/0044-own-vulnerability-database-build.md),
  `docs/vulnerability-database.md`): a new, optional builder (`ghcr.io/lcsfls/garnetops-vulndb`, Compose profile `vulndb`)
  builds the grype database daily from the public feeds with vunnel and grype-db, instead of downloading Anchore's. Switch it
  on with `GARNETOPS_GRYPE_DB_UPDATE=build`. The worker checks the archive and imports it; a failed build keeps the current
  database. The System status page shows every provider with its result, records and duration. The same image exports an
  archive on a connected machine for air-gapped installations.
- Settings → External services: an optional GitHub token (GitHub Advisory Database) and NVD API key for the own build, sealed
  and never shown again.

### Changed

- System status: the "Local database build" card says how to switch the build on instead of "planned"; reasons with an
  underscore (such as "grype could not be started") now show their text instead of the code.

### Security

- The database builder parses the feeds in a container of its own: outbound network only, no database, no vault key, a
  read-only file system, no capabilities, limits. It receives the two optional keys for one build over a socket only it and
  the worker share, gives each only to the one feed it is for, and never stores or logs them. The worker accepts only an
  archive of the announced name, size and SHA-256.

## [0.0.14] - 2026-10-31
<!-- title: WordPress plugins and themes, website availability and early warnings -->

### Added

- **Inactive repositories** ([ADR 0043](docs/adr/0043-inactive-repositories.md)): a repository that is not used or maintained
  at the moment can be set aside on its page, with an optional reason. It is no longer scanned at night, gets no early warnings
  or pull request refresh and is left out of the overview, findings, packages and statistics; its history is kept, a scan by
  hand and its quality gate still work, and it can be taken back into use at any time. The repository list shows them under
  **Inactive**.
- API: `PUT /api/v1/repositories/{id}/activity`; `inactive` on repositories, `activity` on the repository list and `inactive`
  in its counts.
- Running containers say whether they run the repository's latest scanned commit, an older one (with the date it was scanned) or
  one GarnetOps never scanned, on the host, image and repository pages (from the `org.opencontainers.image.revision` label).
- **Availability of websites** ([ADR 0040](docs/adr/0040-website-availability.md)): a check every 1, 5, 15 or 60 minutes per
  website, off until an owner or admin switches it on. A website is down after three failed checks in a row; members are told
  once when it goes down and once when it is back. The new **Availability** tab shows the shares for 24 hours, 7 and 30 days,
  the answer time, the last 24 hours hour by hour and the outages, and notes a slow site (over 3 seconds on average).
- A website opens on its **Report**: every checked area (availability, certificate, HTTPS, headers, software, mail, DNS, DNSSEC,
  ports) in one list with its state and one sentence, each leading to its details.
- **Early warnings for hosts, containers and websites** ([ADR 0041](docs/adr/0041-early-warnings-for-what-runs-and-websites.md)):
  the page switches between Repositories, Hosts and containers, and Websites. It lists advisories a newer vulnerability database
  brought for running images, kernels and host packages; hosts and images whose distribution (Debian, Ubuntu, Alpine, RHEL and
  others) no longer gets regular security updates or stops within 90 days; and website software whose release line ends within
  90 days. Members can be told about new advisories for what runs.
- **WordPress themes and plugins** of a website, as the home page's asset addresses name them, with their versions, on the
  HTTP tab ([ADR 0042](docs/adr/0042-wordpress-plugins-and-themes.md)). The daily look now reads up to 256 KiB of the home
  page (was 64 KiB) to see them; the page is still never stored.
- **GarnetOps WordPress plugin** (GPL-2.0-or-later, served by your installation): connect it on a verified website and
  GarnetOps reads the exact WordPress, PHP, plugin and theme versions at its daily look, including plugins that load nothing on
  the home page. Read-only, over HTTPS, with a token only for that site that is shown once; the plugin keeps only its fingerprint.
- API: `POST` and `DELETE /api/v1/exposure/{id}/wordpress-plugin`, `GET /api/v1/exposure/wordpress-plugin.zip`.
- **Known WordPress vulnerabilities from Wordfence** with your own API key (Settings → External services): the Wordfence
  Intelligence feed is downloaded once a day and the WordPress versions, plugins and themes your websites show are checked against
  it. The key is encrypted at once and never shown again; only the key is sent.
- **Settings → External services**: one place that lists everything GarnetOps may send outside your network (public DNS,
  Certificate Transparency, wordpress.org, Wordfence, registry checks), what each sends where, and its switch. Modules keeps the
  module switches.
- API: `PUT` and `DELETE /api/v1/exposure/settings/wordfence`, `wordfence` in `GET /api/v1/exposure/settings`.
- **Latest versions from wordpress.org** (opt-in, Settings → External services): GarnetOps asks api.wordpress.org once a day for the latest
  version of each plugin and theme slug (only the slug is sent) and reports one that is behind as a low finding.
- API: `wordpressOrg` in `GET` and `PUT /api/v1/exposure/settings` (`ct` is optional there now) and in
  `GET /api/v1/exposure/{id}`.
- API: `GET /api/v1/early-warnings/hosts` and `GET /api/v1/early-warnings/websites`.
- API: `PUT /api/v1/exposure/{id}/uptime`, `uptime` on every website and `availability` on one website.
- An empty **Early warnings** page says when the last check ran, with which database, how many of the organisation's packages it
  covered, and how many warnings scans confirmed or cleared lately.
- **Fix pull requests in your own name** ([ADR 0039](docs/adr/0039-fix-pull-requests-through-connected-accounts.md),
  [docs](docs/fix-prs.md)): with **Pull requests** switched on for one of your connected accounts (Settings → Connected
  accounts), a fix proposal offers **Create PR as *your account*** on repositories of that forge. The pull request is opened by
  your account, without a write token on the repository; the repository's write token stays available. For Gitea and Forgejo
  sign-ins, **Sign in with write access** asks the forge for `write:repository` first; a GitHub App needs Contents and Pull
  requests set to Read and write.
- API: `PUT /api/v1/forge-connections/{id}/pull-requests`; `write` on `POST /api/v1/forge-sign-in`; `via` on
  `POST /api/v1/fixes/prs`; `pullRequests`, `pullRequestsAt`, `writeScope` and `needsWriteSignIn` on connections;
  `connection` and `creatableViaConnection` on fix proposals; `via` on fix pull requests.

### Security

- Connected accounts stay read-only until their owner switches pull requests on, with a recent sign-in and an explicit
  confirmation; only the owner can, and both directions are audited. A connection's token is only ever used for its owner's own
  requests, only on its own forge, and checked again by the worker when the request runs. Replacing the token, or signing in again
  to Gitea or Forgejo without write access, switches it off again. A request made through a connection never falls back to the
  repository's write token.

## [0.0.13] - 2026-10-30
<!-- title: Agents without Docker, DNSSEC and software versions of websites -->

### Added

- The menu counts what needs a look under **Infrastructure**: hosts that stopped reporting or run an image or kernel with an open
  critical or high vulnerability, and websites of the **Needs attention** filter, coloured by the worst severity. A **+** next to
  **Agents** and **Websites** opens their add dialogs.
- API: `GET /api/v1/hosts/attention` and `GET /api/v1/exposure/attention`.
- **Public DNS for public names** (Settings → Modules, [ADR 0035](docs/adr/0035-public-dns-for-public-names.md)): an owner or admin
  can add Cloudflare (1.1.1.1), Google (8.8.8.8) or Quad9 (9.9.9.9) next to the local resolver for website checks, the proof of
  control, registry checks and Certificate Transparency. Both are asked at once and the first clear answer counts, so a slow local
  resolver no longer makes checks fail. Off by default.
- API: `GET` and `PUT /api/v1/organization/dns`.
- **Host agent without Docker** ([ADR 0037](docs/adr/0037-systemd-host-agent.md), [docs](docs/hosts.md)): a small Go program
  (about 6 MB) that runs as a hardened systemd service and reports the host's kernel and its installed packages (dpkg, rpm, apk).
  GarnetOps matches them against the local vulnerability database; the host page shows **Packages on the host**. Add agent offers
  "systemd service, without Docker" with three commands; the install script and the binaries come from the GarnetOps installation
  itself, so it works without internet access.
- API: `GET /api/v1/agent/install.sh`, `GET /api/v1/agent/download/{target}`, `POST /api/v1/agent/host-packages`; `runtime` and
  `hostPackages` in `GET /api/v1/hosts` and `GET /api/v1/hosts/{id}`.
- **Software versions of websites** ([ADR 0038](docs/adr/0038-website-software-versions.md)): PHP, nginx and Apache from the headers,
  WordPress, Drupal, Joomla, TYPO3, MediaWiki and Astro from the home page's generator tag, judged against the end-of-life data of
  endoflife.date that ships with GarnetOps. New findings for software without security fixes and software behind the latest version
  of its line; distribution builds (Debian, Ubuntu, Red Hat) are shown but not judged, because they fix without changing the number.
- **DNSSEC monitoring** for websites ([ADR 0036](docs/adr/0036-dnssec-monitoring.md)): the DS records at the parent, the zone's
  keys and the signatures over keys and SOA, asked of the name servers and checked by GarnetOps itself. Findings for a broken chain
  (high), signatures that run out within a day, a zone without DS at the parent, outdated algorithms, SHA-1-only DS records and
  zones without DNSSEC. The DNS section shows state, keys, DS records and how long the signatures hold.

### Changed

- The menu group **Monitoring** is now **Infrastructure**, and **Hosts** is now **Agents**. Owners and admins see both entries while
  their module is off; the page says what the module does and switches it on directly
  ([ADR 0033 amendment](docs/adr/0033-website-monitoring-as-a-module.md)).
- Adding a website opens its page with the verification dialog, so the TXT record to set up is shown at once.

### Security

- The systemd agent runs as an unprivileged user under a strict systemd sandbox, holds no Docker socket and only reads. The install
  script checks the binary's SHA-256 and takes the one-time code from the environment, never from a URL.
- Choosing a public DNS provider sends the names these checks look up to it: off by default, an owner or admin with a recent
  sign-in and an acknowledgement, audited. Internal names are never asked there, and every answer still passes the address policy.

### Fixed

- The TXT record of a website's proof was reported as "not found" for hours after it was published when a resolver still held the
  answer of the first check, or when the installation's resolver answers for its own domain internally. The worker now also asks
  the domain's own name servers (public addresses only).
- Findings, counts and histories reload when a scan finishes on the repository pages; the findings list refreshes every minute.
- Checking a website's proof more than twelve times an hour now says so instead of "That did not work".

## [0.0.12] - 2026-10-30
<!-- title: Hosts and containers, website monitoring and pull requests -->

### Added

- **Sign in with GitHub, Gitea or Forgejo** to connect an account, instead of pasting a token
  ([ADR 0031](docs/adr/0031-sign-in-to-forges.md)). Admins register GarnetOps once per forge under **Settings → Connected
  accounts → Sign-in with a forge**: a GitHub App with read permissions (device flow, no callback address needed) or a
  Gitea/Forgejo OAuth2 application (authorization code with PKCE). The worker renews the tokens before they expire.
  Pasted tokens keep working.
- API: `/api/v1/forge-apps` and `/api/v1/forge-sign-in`; connections carry `authMethod`.
- **Code → Pull requests** ([ADR 0032](docs/adr/0032-pull-request-overview.md), [docs](docs/pull-requests.md)): the open pull
  requests of your repositories with the quality gate result of their latest commit, read every 15 minutes with each
  repository's read credential. **Check now** checks a pull request's head exactly as a CI pipeline would.
- API: `/api/v1/pull-requests`, `/api/v1/pull-requests/sources`, `POST /api/v1/pull-requests/refresh` and
  `POST /api/v1/pull-requests/{id}/check`.
- **Website monitoring** is back as a module, off by default ([ADR 0033](docs/adr/0033-website-monitoring-as-a-module.md),
  [docs](docs/websites.md)). Owners and admins switch it on under **Settings → Modules**; then **Monitoring → Websites** watches
  your own domains, host names and addresses from the outside (certificates and their expiry, DNS, SPF and DMARC, security
  headers). Port checks run only for names whose control you proved with a DNS TXT record or a file, and only after you confirm
  them per name. The checks are those of 0.0.3 (ADR 0023), without location data. Old `/exposure` links lead to the new page.
- **Hosts and containers** with a host agent, a module that is off by default
  ([ADR 0034](docs/adr/0034-host-agent-for-running-containers.md), [docs](docs/hosts.md)). An admin adds a host and gets a Compose
  file with a one-time code; the signed agent image (`ghcr.io/lcsfls/garnetops-agent`) reports the running containers and the
  packages of their images over HTTPS only. GarnetOps matches them against the local vulnerability database, links each image to
  the repository it was built from (OCI source label), and the repository page shows where it runs. The agent reaches Docker only
  through a read-only proxy and signs every report with its own key.
- Optional check for newer images in public registries (a newer build of the tag, a newer version tag), off by default.
- The host agent also reports the **running kernel**. GarnetOps names it as the distribution's package (Ubuntu, Debian, the RHEL
  family, Amazon Linux, Alpine) and shows when the host is **affected** by a known kernel flaw: the running version is one the
  distribution lists as not fixed. Whether the flaw can be exploited on the host is not claimed; "no fix yet" and differing ratings
  (distribution and CVSS) are shown as they are.
- API: `GET /api/v1/organization/modules`, `PUT /api/v1/organization/modules/{name}`, `organization.modules` in
  `GET /api/v1/me`, `websites` in `GET /api/v1/search`, and `/api/v1/exposure` again (answers 409 `module-off` while the module is
  off).
- API: `/api/v1/hosts` (hosts, images, enrolment codes, settings), `/api/v1/agent/*` for the agent (signed requests), and the
  module `hosts` under `/api/v1/organization/modules`.

### Security

- Website monitoring makes outbound connections to public hosts only after an owner or admin switches the module on (audited).
  While it is off, no check runs and its API refuses every request; switching it off also switches stage 2 off for every website
  and voids the confirmations. The worker checks the switch again before each run and each proof check.
- The host agent never holds the Docker socket: a separate proxy without network forwards only read requests on seven paths. Hosts
  enrol with a one-time code (hashed at rest, 24 hours, one host) and sign every request with an Ed25519 key (five-minute window,
  nonce, removed hosts refused at once). Everything a host sends is treated as hostile input.

## [0.0.11] - 2026-10-29
<!-- title: Connected accounts, private repositories and interactive statistics -->

### Added

- Statistics: interactive charts. Open findings as stacked areas, found and resolved above and below a baseline, gate results as
  stacked columns. A crosshair names every number of a day or week and moves across the three charts together; the charts work with
  the arrow keys and read their numbers to screen readers. Found, Resolved and Gates passed show their course as a sparkline, time to
  fix and the rankings get bars.
- A click on a day or week of **Found and resolved** (or a number in its table) opens exactly the findings first seen or resolved in
  it. The findings list shows that period as a filter you can remove.
- API: `firstSeenFrom`, `firstSeenTo`, `resolvedFrom`, `resolvedTo` and `tz` on `GET /api/v1/findings`, its counts and its export
  (calendar days in the given time zone, both ends included).
- **Settings → Connected accounts** ([ADR 0030](docs/adr/0030-personal-forge-connections.md)): each person connects their own
  GitHub, Gitea or Forgejo account with a read token and adds repositories by ticking them in a list. The token is sealed
  in the vault, only the worker opens it, and nobody else can use it.
- Private repositories: repositories added from a connected account are visible only to the person who added it, until it is
  shared with the organisation (owners and admins at once, members on request). They never reach notification channels.
  Every repository that exists today stays visible to everyone.
- API: `/api/v1/forge-connections`, `/api/v1/share-requests`, `POST /api/v1/repositories/{id}/share` and `/unshare`;
  repositories carry `visibility`, `mine` and `shareRequested`.

### Security

- Removing a person from the organisation deletes their connected accounts with the sealed tokens, and their private
  repositories.

### Changed

- Every dropdown opens a list in the look of the app, in light and dark mode, where the browser supports customisable selects
  (Chrome and Edge 135 and later); other browsers keep their own list. The chevron turns while the list is open.
- Collapsible sections such as **How grades work** or **Show as table** open and close smoothly, with a turning chevron. Reduced
  motion switches the animation off.

## [0.0.10] - 2026-10-29
<!-- title: Early warnings and channel filters -->

### Security

- zod 4.6.7 instead of 3.25.76 in the API, the worker and the web app (GHSA-mrhx-c7xc-m3w5, high: memory exhaustion while
  validating oversized collections). Validation behaves as before; one zod version remains in the product.
- The update sidecar's build and test tooling: vite 8.3.5 (GHSA-587h-7wmj-h5pm and five more), fast-uri 3.1.9 (four advisories), zod
  4.6.7. None of them is part of the sidecar image except zod. esbuild 0.27.7 stays for the sidecar's bundler (GHSA-g7r4-m6w7-qqqr,
  low): it only affects esbuild's development server, which the build does not start.

### Added

- Notification channels: the new event **New findings** with a minimum severity per channel (high and above unless chosen
  otherwise), and a choice of repositories per channel. **Edit** on a channel changes its events and filters. Existing channels
  keep exactly what they were sent before.
- Discord channels get an embed: a title that links to GarnetOps, a colour per kind of event and the organisation in the footer.
- **Daily → Early warnings** ([ADR 0029](docs/adr/0029-early-warnings.md)): after each update of the vulnerability database,
  the stored package lists of all repositories are matched again, without a clone and without network. New advisories for
  packages a repository uses are listed until the next scan confirms or clears them. They never change findings, grades or
  quality gates. Channels can subscribe to the new event *Early warnings*. API: `GET /api/v1/early-warnings`.

### Changed

- The release workflow sets the title and text of the GitHub release from this changelog; releases are no longer edited by hand.

## [0.0.9] - 2026-10-29
<!-- title: Isolated scanner service -->

### Security

- syft and grype run in a scanner service of their own ([ADR 0028](docs/adr/0028-scanner-isolation.md)): no network at all, no
  vault key, no database address, the clones and the vulnerability database read-only, its own CPU, memory and process limits. A
  repository crafted to exploit a scanner can no longer reach stored tokens and deploy keys or send anything away. Deploy keys,
  git's home directory and the reports stay in the worker; only the clone is shared, in memory, and removed after each scan.

### Added

- **System → Scanners → Isolation** shows where syft and grype run, whether the scanner service answers and whether it runs the
  worker's release. `GET /api/v1/system/status` has the same as `scanners.isolation`.
- New optional `.env` keys `GARNETOPS_SCANNER_CPUS` (default 2) and `GARNETOPS_SCANNER_MEMORY` (default 4g).

### Changed

- `docker-compose.yml` has the new service `scanner` and the in-memory volumes `scan-work` and `scanner-socket`; `updater.yaml` lists
  `scanner` so that updates replace it with the worker. **In-app updates do not change these files**: download both from the release
  to switch ([docs/updating.md](docs/updating.md#scanner-service-from-009)). Until then the worker scans by itself as before, and the
  System status page says so. `GARNETOPS_WORK_TMPFS` now also sizes the clones' volume.

## [0.0.8] - 2026-10-28

### Changed

- The web app runs on SvelteKit with Svelte 5 instead of React ([ADR 0027](docs/adr/0027-web-app-on-sveltekit.md)). Pages, texts,
  colours, icons, links and addresses are the same; bookmarks keep working. Nothing in the API, the database or the configuration
  changes. The browser loads less framework code.

### Fixed

- The repository list showed the Gate, Scanners and Trend columns under the wrong headers on wide screens (1440p and up).
- Switching the nightly scan off was refused with a generic error; it now keeps the stored time and switches the scan off.

### Security

- The Content Security Policy is generated by the web build: `'self'` plus the SHA-256 of the app's one start script and of one fixed
  style attribute of SvelteKit's screen-reader announcer. Nothing inline runs or applies unless it matches those hashes; there is
  still no `'unsafe-inline'`. The web image and the end-to-end suite use the same policy.

## [0.0.7] - 2026-10-28

### Added

- **Statistics** (Daily → Statistics): what was found and resolved, the median time to fix per severity, gate results, merged fix pull
  requests and failed scans over the last 30, 90 or 365 days, counted in your own calendar days (daily bars for 30 days, weekly bars
  from Monday for longer ranges). It also ranks today's open findings by repository and package and lists the oldest open critical and
  high findings. Every number links to the list behind it, and every chart can be shown as a table
  ([docs/statistics.md](docs/statistics.md)). The same data is available as `GET /api/v1/statistics`.

## [0.0.6] - 2026-10-28

0.0.5 was tagged, but its release run failed in the upgrade test, so no images were published for it; 0.0.6 contains everything
listed under 0.0.5.

### Fixed

- The release's upgrade test through the update service gave the service a token volume of its own, so the app never saw the
  service's token, kept its version to itself and the upgrade stopped with `health.version_mismatch`. The test now gives the service
  the project's own shared volume (`updater-shared`), as a real installation does. Installations were not affected.

## [0.0.5] - 2026-10-28

The first published release of the developer pipeline. 0.0.4 was tagged, but its release run failed
(the external update-sidecar image did not exist), so no images were published for it; 0.0.5
contains everything listed under 0.0.4.

### Added

- The update service (the optional sidecar behind **Settings → Updates**) is now part of this repository (`updater/`, Apache-2.0,
  [ADR 0026](docs/adr/0026-maintain-the-update-sidecar-in-this-repository.md)) and is published with each release as
  `ghcr.io/lcsfls/garnetops-updater:<version>`, signed like the other two images, with an SBOM. Its signed digest is in `release.json`
  (`images.updater`). Set it up with `CICD_UPDATER_IMAGE=ghcr.io/lcsfls/garnetops-updater:<version>@sha256:<digest from the release>`
  as described in [docs/updating.md](docs/updating.md#set-it-up). Releases that complete from now on carry it (the release of 0.0.4 did not complete).

### Changed

- `CICD_UPDATER_IMAGE` in `.env.example` points to the GarnetOps image instead of `ghcr.io/restow-backup/cicd-updater`. If you set the
  old value, replace it with the verified GarnetOps image; the old one never existed on the registry.
- The release workflow builds the update service, runs the upgrade test from the previous release on that very image, and uses the
  build, smoke, publish and release.json actions from this repository instead of an external commit.
- `docs/updating.md` and `docs/installation.md`: the commands no longer use `sudo`, the update service is verified against the identity
  of this project's release workflow, and the runbook links point to a fixed commit of the original project.
- CI checks the update service (lint, types, tests, the action bundle, the vendored SDK against its source, the image build for amd64).

### Fixed

- A release could not be made, and in-app updates could not be set up, because the update service image named in the guide
  (`ghcr.io/restow-backup/cicd-updater:1.0.0`) was never published: the release of 0.0.4 stopped in the smoke test with "manifest
  unknown", and installations got "denied". The release no longer depends on an external image.

### Security

- The update service holds the Docker socket and is root-equivalent on the host. Its supply chain now has the same review as the
  application: frozen lockfile, install scripts only for the bundler, a minimum age for new package versions, base images pinned by digest,
  a signed image with an SBOM, and an upgrade test on the exact image that ships. The same release identity now signs the service and the
  releases it installs; the service still never updates itself and runs only the digest you verified and pinned
  ([threat model](docs/adr/0026-maintain-the-update-sidecar-in-this-repository.md#threat-model)).

## [0.0.4] - 2026-10-28

Tagged, but not released (see 0.0.5).

GarnetOps is now a pure **developer pipeline**: security for Git repositories across Forgejo, Gitea and GitHub, self-hosted
([ADR 0025](docs/adr/0025-focus-on-the-developer-pipeline.md)). Everything about infrastructure is removed from the product. It stays
available in the git history and in the tag `v0.0.3`.

### Removed

- **Servers.** The agentless SSH inventory of servers (Infrastructure → Servers), the add-server wizard, the host setup script and its
  one-time links, host key confirmation, server packages, findings, runs and grades, and the CSV import. The repository SSH deploy keys
  and pinned host keys are not part of this and stay.
- **Proxmox VE.** The read-only view of nodes, VMs and containers and its settings section.
- **UniFi.** The network devices view, the IPS preview and its settings section.
- **Wazuh / XDR.** The XDR page, the sync, the live alert feed, the agent enrollment helper and the settings section.
- **Attack overview.** The Attacks page with the globe and the world map, the local GeoIP data (DB-IP import and download), the
  optional AbuseIPDB lookup, the home location, the attack AI summary and the retention job. The map shapes and the d3-geo dependency
  are gone.
- **External exposure.** The Exposure page and assets, proof of control, stage 1 and 2 checks and Certificate Transparency suggestions.
- The **Infrastructure** navigation group, the settings sections Proxmox, UniFi, Exposure, XDR / Wazuh and Attack overview, their rows on
  the System status page (and the GeoIP card), their command search entries, their notification events and settings, and the server
  count in the AI triage context.
- API routes `/api/v1/hosts`, `/host-setup`, `/proxmox`, `/unifi`, `/exposure`, `/xdr` and `/attacks`, and the `servers`, `guests` and
  `assets` fields of `/api/v1/search`. This breaks the API of 0.0.3 within a 0.x line, on purpose.
- Dependencies d3-geo, d3-array, internmap, @types/d3-geo and @types/geojson; `scripts/build-world-map.mjs`; the DB-IP, Natural Earth,
  AbuseIPDB, crt.sh and MaxMind entries of `docs/COMPONENTS.md`.

**Your data.** Migration 0024 **deletes the data of the removed modules** when you update: every row of their tables (servers, inventories,
findings, Proxmox, UniFi, Wazuh and exposure data, GeoIP tables, stored attack events and source IP addresses, OSINT results), and the
personal notifications and notification choices of the removed event types. No table or column is dropped (that waits for 1.0). If you need anything from those modules, export it or take a database backup **before** updating,
while the version that has them still runs; the in-app update takes a backup, and `v0.0.3` is the last version that can read it. Old audit
log entries of the removed actions stay and keep readable labels.

After updating, revoke the credentials you created at the source systems for these modules (the Proxmox API token, the UniFi API key and
IPS user, the two Wazuh users, the public key of the server access key in `authorized_keys` on your servers). GarnetOps no longer has
them, but they still exist there.

### Changed

- The preference matrix of personal notifications has the groups Code, Account and team, and System. The event "A certificate changed"
  now means the certificate of a directory server and is in Account and team; your choice for it is kept.
- The audit log filter lists only groups that still exist. Entries of the removed modules show under **All**.
- The worker removes the job queues and schedules of the removed modules on start.
- Grades are for repositories only.
- Documentation: `docs/servers.md`, `proxmox.md`, `unifi.md`, `xdr.md`, `attacks.md` and `exposure.md` are deleted; the ADRs of the
  removed modules are marked as superseded and stay.

### Fixed

- Settings → Updates, the README and the update guide no longer say that there is no release.
  Without the update service, the manual update now builds the newest release tag, with the
  version taken from the tag instead of a fixed number.

### Security

- The stored credentials of the removed integrations are deleted from the database by migration 0024: the SSH key for servers, the
  Proxmox token, the UniFi API key and IPS password, both Wazuh passwords and the OSINT API key. Repository deploy keys, forge tokens, the
  AI key, notification secrets and the directory secrets are not touched.
- Stored source IP addresses, attack events and reputation results (personal data) are deleted.
- The attack surface shrinks: no more outbound connections to servers, Proxmox, UniFi, Wazuh or the public internet scanners, and no SSH key
  that reaches servers.

## [0.0.3] - 2026-10-23

The first published release, an alpha. Every 0.x release is an alpha: features and screens can
still change, and data stays when you update.

### Fixed

- The release build for arm64 stopped in `pnpm install`, because the development PostgreSQL's
  arm64 package was not allowed to run its install script. Every platform of that package is
  listed now. Because of this, 0.0.2 was tagged but never built or published; 0.0.3 contains
  everything listed under 0.0.2.

## [0.0.2] - 2026-10-23

Tagged, but not released: the release build failed (see 0.0.3). Version 0.0.1 was never
tagged; everything built until then is listed here.

### Added

- **System status** (ADR 0024, `docs/system-status.md`). New page **Admin → System status** (owners and admins; also in the command
  search) answers "is everything current and running?" in one read-only place, refreshed every minute while it is open. **Scanners:**
  grype and syft versions, read by the worker (`grype version`, `syft version`) when it starts and after every scan, and whether each
  equals the version this release pins. **Vulnerability database:** build time and age, schema version, source (Anchore's published
  database or imported by hand), last read, the last update attempt with its result and a short reason (never the tool's output),
  the next update, the providers in the database with the number of advisories each (grype prints no counts; they are counted with a
  read-only query over the database file and omitted, with a note, if that does not work). Limits: stale (amber) after 3 days,
  outdated (vermilion) after 7; scanning with an older database stays allowed and the page says what that costs. **Local database
  build (vunnel and grype-db):** "Not set up (planned)" with a link to the roadmap; the report shape for the future builder (per
  provider: last run, result, records, duration) is fixed in the ADR. **GeoIP:** per dataset the release month, age (stale after 45
  days, outdated after 90), source and the last refused load or download attempt. **Integrations:** Wazuh (sync and live feed),
  Proxmox VE, UniFi (sync and IPS preview), directory sign-in (last account check), external exposure (stage 1, stage 2, proof of
  control), the AI endpoint (last connection test and scope) and notification channels (last delivery): configured or not, last
  success, last attempt and its result, and what blocks it (certificate, unacknowledged privileges, refused service account, lost
  proof, unacknowledged external endpoint) or whether it is paused. **Worker and jobs:** heartbeat with version and start time (late
  after 90 seconds), per queue the waiting, running and failed-in-24-hours jobs and the wait of the oldest, the last nightly run with
  the outcome of its scans and the next run, database size and migration state. **Application:** the running version and the update
  service's phase. Every row has a word and an icon (grey check "as expected", amber triangle, vermilion octagon, dashed circle);
  nothing is green. One column of reading width, two from wide, three from xwide; English and German. The overview's vulnerability data
  card gets an age badge and, for admins, a link. `GET /api/v1/system/status` (owners and admins, `no-store`): numbers, states and
  short codes only. Migration 0023 (additive: `worker_heartbeat`, `system_report`, `ldap_config.last_reconcile_*`,
  `ai_settings.last_probe_*`). No new dependency. Not tested against a real downloaded vulnerability database (the build environment
  cannot reach Anchore), only against fake `grype` and `syft` binaries that print what the real ones print and a SQLite file with the
  columns grype's schema has.
- **External exposure monitoring** (ADR 0023, `docs/exposure.md`). New page **Infrastructure → Exposure** watches your organisation's
  own public domains, host names and single public IP addresses from the outside, run by your own installation. Up to 200 assets per
  organisation; only public names and addresses are accepted (private, loopback, link-local, shared, documentation and reserved ranges
  are refused). **Stage 1, from outside, daily and on request, needs no proof:** DNS (A, AAAA, CNAME, MX, NS, CAA, SPF, DMARC), the TLS
  handshake on 443 (chain, names, expiry, key, protocol, cipher, and whether TLS 1.0 and 1.1 are still accepted), one `GET /` over HTTPS
  (at most 3 redirects, only inside the registrable domain or to verified assets; security headers and `Server` banner kept, the body
  read up to 64 KiB and never stored) and a look at plain HTTP, and GeoIP and ASN from the local tables. Plain-rule findings
  (certificate expired or expiring at 30, 14 and 7 days, untrusted or wrong-name certificate, weak key, old TLS, missing HSTS and other
  headers, a banner with a version, no redirect to HTTPS, no SPF, no DMARC or `p=none`, no CAA, a dangling CNAME), no CVE matching of
  banners and no grade: counts by severity. **Verification:** a DNS TXT record `_garnetops-challenge.<domain>` with
  `garnetops-verify=<token>` or the file `/.well-known/garnetops-verify.txt` (a 256-bit token per organisation and asset; not a secret,
  stored as is); checked daily and before every stage 2 run; a proof that disappears switches stage 2 off at once and tells owners and
  admins. A verified domain covers its subdomains only with "Include subdomains". **Stage 2, light active checks, off by default, only
  for verified assets with an explicit, audited acknowledgement per asset** ("I am authorised to test the infrastructure behind this
  name", shown after a warning that a verified domain does not prove ownership of the CDN, hosting or cloud behind it): a TCP connect
  to a fixed list of 30 common ports, at most 4 at a time, at least 200 ms apart, 3 s connect timeout, at most once per 24 hours per
  asset (daily or weekly), a banner of at most 512 bytes read in 2 s only where the service speaks first, TLS details on TLS ports;
  nothing is ever written to a port apart from the TLS handshake. Findings for risky services (critical Docker API; high Telnet, SMB, RDP,
  VNC, databases, Redis, Elasticsearch, Memcached, ...; medium FTP; low cleartext mail and development ports) and new open ports.
  **Certificate Transparency** (Settings → Exposure; off by default, step-up and an acknowledgement, audited): subdomain suggestions
  from crt.sh for verified domains, with the exact request shown; suggestions are never scanned until added. Pentesting (exploitation,
  brute force, fuzzing, credential testing, denial of service) is out of scope and not built. Four new notification events (Account →
  Notifications; owners and admins; app and email): `exposure.certificate_expiring`, `exposure.verification_lost`,
  `exposure.new_open_port`, `exposure.risky_service`. Navigation entry, command search (the page, its settings section and each asset),
  audit filter **Exposure**, English and German, layout steps at base, wide and xwide. API under `/api/v1/exposure`. Migration 0022
  (additive: `exposure_settings`, `exposure_asset`, `exposure_run`, `exposure_finding`, `exposure_port`, `exposure_discovery`). New
  audit actions `exposure.*`. No new dependency and no scanner binary (`node:dns`, `node:net`, `node:tls`, `node:https`). Not tested
  against the real internet or the real crt.sh, only against local servers, throw-away certificates and a fake resolver. This is not
  legal advice: you are responsible for what you check.

- **UniFi IPS events in the attack overview's "Summarise with AI"** (ADR 0022 section 7.6, `docs/attacks.md`). The summary now
  also receives, as **numbers only**, the UniFi events of each period (blocked and alerted, source addresses, the same figures for
  the period before) and the counts per country code and AS number, in a block apart from Wazuh's so the two are never added up.
  Never sent: an IP address, a signature or category, an organisation, console, site, device or machine name, a port, or any text
  from an event; the only text is our own fixed keys and two-letter country codes. The summary works with UniFi alone, without a
  Wazuh connection. Migration 0021 (additive: `attack_summary.connection_id` may be null). `POST /api/v1/attacks/summary` is accepted
  with either source; the `ai.request` audit entry names the origins. The fixed system prompt gained the description of the two
  origins. No new dependency.
- **UniFi integration, read-only and local** (ADR 0022, `docs/unifi.md`). **Settings → UniFi** (owners and admins) connects UniFi
  consoles (UniFi OS or a self-hosted Network Application, 9.0 or newer) through the **official local UniFi Network API** with an
  API key made on the console; the key is sealed in the vault (new secret purpose `unifi-api-key`) and only the worker opens it. The
  client sends `GET` only, to a short allow-list, with response caps, timeouts and defensive parsers; the console's **certificate is
  pinned on first contact** (an admin confirms the SHA-256 fingerprint with a recent sign-in; a changed certificate blocks the sync
  before any request) exactly like Proxmox; loopback, link-local and metadata addresses are refused, private ones allowed. The cloud
  Site Manager API (`api.ui.com`) is never used. A sync every 15 minutes and on request reads sites, devices (name, model, MAC,
  address, state, firmware version, "update available", uptime) and the **number** of clients per site (no client name, MAC or
  address is read or stored). New tab **Servers → Network devices** with a card per console and a sortable, filterable device table
  (offline devices flagged, "update available" as a neutral maintenance hint: GarnetOps cannot match network firmware against
  vulnerability data, so a device is never called vulnerable), a detail dialog, command search and an audit filter. Three new
  notification events (Account → Notifications; owners and admins; app and email): a UniFi certificate changed, a UniFi device is
  offline (after two syncs in a row, once until it was online again), a UniFi firmware update is available (once per device and
  version). Migration 0020 (additive: `unifi_connection`, `unifi_site`, `unifi_device`, `unifi_sync_run`, `unifi_threat_event`).
  New audit actions `unifi.connection_*`, `unifi.certificate_*`, `unifi.sync_requested`. No new dependency. Not tested against a
  real console, only against a local HTTPS server with synthetic answers.
- **UniFi IPS and threat events, a preview, off by default** (ADR 0022). The official API reports no blocked or detected threats; this
  optional preview reads them from the console's **internal, unofficial** API with a **separate local view-only user** (names such as
  `admin`, `root`, `ubnt` are refused; a login answer that reports rights beyond viewing, such as owner, super administrator or any role that is not view-only, stops the preview before anything is read until an owner or admin acknowledges exactly that list, with a recent sign-in and an audit entry; other rights reported later void the acknowledgement, as with Proxmox and Wazuh). The
  password is sealed (`unifi-ips-password`); each poll is login, read, logout with the cookie and CSRF token kept in worker memory
  only, and the only POST requests the client can send are the console's login and logout. Every 60 seconds by default (30 to 600).
  Events (time, source address, blocked or alerted, signature and category as cleaned plain text, the targeted port; never payload,
  destination address or source port) join the **Attacks** page: the numbers, countries, networks and address table (with the
  part "blocked by UniFi"), the live list and stream (one shared sequence with the Wazuh events), and the **globe**, where blocked
  events are dashed steel-blue lines with the legend "Blocked by UniFi" next to "Observed". Kept for the attack overview's
  retention period (90 days) and at most 20,000 per console; "Delete stored addresses now" deletes them too. The Attacks entry
  now also appears when only the preview is used. May stop working with any UniFi update; the rest of GarnetOps does not depend on
  it. `GET /api/v1/xdr/status` gains `attacks`; `/api/v1/attacks/events`, the stream and the overview gain `source`, `action`,
  `destPort`, `unifi` and `blocked` fields (additive).
- **Globe view and live attack feed** (ADR 0021, `docs/attacks.md`, `docs/xdr.md`). **Attacks → Globe | Map**: an orthographic
  **globe** (the default; the flat map stays, and the choice is remembered in this browser) drawn with `d3-geo` (ISC) from the
  vendored Natural Earth shapes, countries filled on the same single-hue scale, with **lines from each source country to your
  network**: three line widths by count, orange ("Observed") or vermilion above an OSINT abuse score of 80 (only with the
  reputation lookup on), drawn in once within about a second. Drag it or use the arrow keys; it turns slowly by itself until
  touched, never under `prefers-reduced-motion`, with a pause button, and requests no frames while the tab is hidden. Text
  alternative that names the busiest countries; the tables stay. New **home location** (Settings → Attack overview: a country
  and optionally a point with two decimals or the capital; no default, so without it the sources are points; owners and admins,
  audited). **Live attack feed**: the worker polls the Wazuh indexer, read-only, every 30 seconds (15 to 300 and the lowest rule
  level 3 to 15, per connection, audited) with one new fixed query template (at most 50 alerts, eight fields, never `full_log`),
  only while the connection is healthy, with back-off, stores the newest 500 events per connection (subject to the attack
  overview's retention period and to "Delete stored addresses now") and tells browsers over `NOTIFY` on a channel per
  organisation. **Latest events** on the Attacks page and **Latest alerts** on the XDR page, fed by `GET /api/v1/attacks/events`
  and the stream `GET /api/v1/attacks/live` (session auth, organisation scoped, resumes with the last event id, heartbeats, at
  most four streams per person, polling every 30 seconds if the stream fails), each new event draws a live line on the globe,
  and an honest status line ("Live — last event 12 s ago", "Waiting for Wazuh", "Paused: connection blocked", switched off).
  Migration 0019 (additive: `wazuh_live_state`, `wazuh_attack_event`, home columns on `attack_settings`). New audit actions
  `attacks.home_changed`, `attacks.home_removed`, `attacks.live_feed_changed`. New dependencies `d3-geo` 3.1.1, `d3-array`
  3.2.4, `internmap` 2.0.3 (ISC) and `@types/d3-geo` 3.1.0 (MIT, dev), listed in `docs/COMPONENTS.md`. The live feed is on for an
  existing Wazuh connection after the update (one small request every 30 seconds; switch it off in Settings). Not tested against
  a real Wazuh indexer, only a local HTTPS server with synthetic answers.
- In-app notifications, toasts and personal preferences (ADR 0019, `docs/notifications.md`, `docs/account.md`).
  **Bell** in the top bar (left of the account menu) with an unread number ("99+" from a hundred, no animation) and a
  panel of the latest notifications grouped by day in your time zone, relative times, mark one or all read, a link on
  each, "Show older" and a link to your settings. Notifications hold a title key, a few facts (names, counts) and an app
  link, never free text or scanned content, and are kept 90 days or 500 per person. Events: new critical findings, a
  blocked gate, a failed scan, a fix pull request merged or failed, a server's SSH host key changed, a Proxmox VE or Wazuh
  certificate changed or sync blocked, an invitation accepted, your role changed, an update finished or failed; role
  decides who is told. They arrive live over one server-sent event stream (`GET /api/v1/me/notifications/stream`, via
  PostgreSQL LISTEN/NOTIFY on the shared connection, resumes with the last id, at most four streams per person) and fall
  back to polling every 30 seconds. **Account → Notifications**: a matrix per event type with "In app" and "Email" (email
  only with an organisation SMTP or Graph channel), a scope where it makes sense, defaults in app on and email off.
  **Personal mail** goes through the organisation's mail channel to your own address only, summary and link, at most one
  per event type every 15 minutes and a digest after that. **Toasts** (our own, no dependency) for the results of
  actions: bottom right, at most three, errors stay until closed, pause on hover and focus, `role="alert"` and
  `role="status"`, keyboard reachable with Alt+Shift+T without taking focus, no green for plain success, reduced motion
  respected. Settings → Notifications and Account → Notifications explain how organisation channels and personal choices
  relate. Migration 0017 (additive: `user_notification`, `notification_preference`). API (additive):
  `/api/v1/me/notifications` (list, `/{id}/read`, `/read-all`, `/stream`) and `/api/v1/me/notification-preferences`. In
  English and German.
- Grades A to F for repositories and servers (ADR 0018, `docs/grades.md`), display only: they never change a gate
  result, a notification or an alert. The worst open finding decides: F a known exploited vulnerability (CISA KEV)
  with a fix, E a critical with a fix, D a high with a fix or a critical without, C a medium with a fix or a high
  without, B anything milder, A nothing open. Accepted risks do not count while the acceptance lasts and count again
  once it has run out. A repository or server that was never scanned has no grade (not an A); after a failed run the
  grade of the last successful one stays, marked as such. A is neutral, never green. A Grade column on the
  Repositories and Servers lists (letter badge, a note on hover or focus with the reason in plain words and a link to
  the findings behind it), the grade under the title of both detail pages, sorting (F first), a grade filter and a
  short "How grades work" help, in English and German. API (additive): `grade`, `gradeReason` and `gradeStale` on
  `GET /repositories`, `/repositories/{id}`, `/hosts` and `/hosts/{id}`; `sort=grade` and `grade=` on both lists;
  `GET /repositories/grades` and `GET /hosts/grades`; `fixable` and `kev` filters on `GET /hosts/{id}/findings`. The
  server page has the same filters (severity, known exploited, fix available). No migration.
- Account page (avatar menu, then "Account settings"; ADR 0017, `docs/account.md`), readable width with sections on
  the left like Settings: **Profile** (display name; the email address is shown and cannot be changed yet; language and
  time zone saved on the account and applied to shown times), **Password** (current and new password, 12 or more
  characters, Argon2id, other sessions signed out unless you opt out, rate-limited), **Authenticator app** (replace it
  with a QR code, confirmed with the first code before the old secret goes; new backup codes shown once; it can never be
  switched off), **Passkeys** (WebAuthn with user verification required: add, rename, remove, last used; a passkey signs
  in without a password and code and also counts as a second factor, on the sign-in page, the second step and the
  "Confirm it is you" dialog) and **Sessions** (browser and system, address, signed in, last active; sign out one or all
  others). Passkeys use better-auth's `@better-auth/passkey` 1.7.10 with `@simplewebauthn` (MIT); relying party ID and
  origin come from `PUBLIC_URL` only. The Content Security Policy is unchanged.
- Lost second factor: `node apps/api/src/cli.ts reset-second-factor <email> [--yes]` in the API container removes the
  authenticator app and all passkeys of one account and ends its sessions; the password stays and the next sign-in
  leads to a new setup. Audited, not reachable over the network, never offered in the web UI.
- Audit log: filter "Account" and new actions `account.profile_changed`, `account.password_changed`,
  `account.totp_replace_started`, `account.totp_replaced`, `account.backup_codes_regenerated`,
  `account.passkey_registered`, `account.passkey_renamed`, `account.passkey_removed`,
  `account.passkey_removal_refused`, `account.session_revoked`, `account.sessions_revoked`,
  `account.second_factor_reset`, `auth.passkey_sign_in` and `auth.endpoint_refused`, in English and German.
- Migration 0016 (additive: table `passkey`, columns `user.locale` and `user.time_zone`). API: `/api/v1/account`
  (overview, profile, preferences, password, authenticator replacement, backup codes, passkeys, sessions); `/api/v1/me`
  also returns `user.locale` and `user.timeZone`. New dependencies: `@better-auth/passkey` 1.7.10,
  `@simplewebauthn/server` 13.3.3 (through it), `@simplewebauthn/browser` 13.3.0, `@better-auth/utils` 0.5.0 (all MIT;
  see `docs/COMPONENTS.md`).
- Form rows with several fields (`FormRow`, `FormField`): labels, controls and hints line up across the row and the
  fields stack below the width of their card, in Settings, the dialogs and the account page.
- XDR page for your own Wazuh 4.x or 5.x (Infrastructure → XDR, ADR 0015, `docs/xdr.md`),
  shown only once a connection exists: alerts by severity for 24 hours, 7 and 30 days with the
  change against the period before, MITRE ATT&CK tactics, the ten busiest agents, the latest file
  integrity events (paths as plain text), vulnerability counts per agent, a sortable and
  filterable agents table with more columns on wide screens, and a link to your Wazuh dashboard.
  Adapters `wazuh4` and `wazuh5` are chosen by the detected version; 5.x is marked **preview**.
  A worker sync runs every 15 minutes and on demand. GarnetOps only reads: it builds no agent
  and no SIEM, and Wazuh (GPL-2.0) stays a separate program.
- Settings → XDR / Wazuh (owners and admins, with a recent sign-in, audited): the manager API
  (port 55000) and the indexer (port 9200), each with its own read-only user whose password is
  sealed in the vault. Each endpoint is trusted by a **pinned certificate** (read without
  credentials, confirmed by an admin; a changed certificate blocks the sync) or by your own
  **certificate authority**. If a user can do more than read, the sync waits until an admin
  acknowledges it.
- Wazuh agents on Servers: every agent is a read-only row (Servers → Wazuh), can be added as a
  server (`source: "wazuh"`) or linked to an existing server after a suggestion (same address,
  name or short host name) that an admin confirms and that is audited.
- Agent enrollment helper (XDR page, and "Monitor with Wazuh instead" when adding a server): the
  official Wazuh install commands for Debian, RHEL, SUSE, Windows and macOS with your manager
  address, group and name, strictly validated and quoted; a password only as a placeholder.
- "Summarise with AI" on the XDR page (only with AI switched on): the model gets numbers only,
  the answer is labelled **AI suggestion**, rendered without HTML and audited.
- Migration 0014 (additive: `wazuh_connection`, `wazuh_endpoint`, `wazuh_agent`, `wazuh_snapshot`,
  `wazuh_fim_event`, `wazuh_source_ip`, `wazuh_sync_run`, `wazuh_summary`; secret purposes
  `wazuh-api-password` and `wazuh-indexer-password`; queues `xdr.certificate`, `xdr.sync`,
  `xdr.sync-tick`, `xdr.summary`). API: `/api/v1/xdr`; `POST /api/v1/hosts` accepts
  `source: "wazuh"` with `sourceRef`. New audit actions `xdr.*` and an audit filter "XDR".
  Source addresses of alerts are collected (top 100 per period) for a later attack overview. No
  new dependency. Not yet run against a real Wazuh installation.
- Attack overview (Infrastructure → Attacks, ADR 0016, `docs/attacks.md`), listed only while a Wazuh
  connection exists: where failed logins and attacks come from, for 24 hours, 7 and 30 days. Key
  figures with the change against the period before (attack alerts, source addresses, countries, the
  most targeted machines), a **world map** (Natural Earth, public domain; plain SVG shipped with the
  app, no tiles, no map library) filled on a single-hue scale, complete **countries, networks and
  machines lists** as its table alternative, and a sortable, filterable, searchable address table with
  cursor pagination, more columns on wide screens, first and last seen, the machines attacked (linked
  to Servers or XDR) and rule groups. Addresses are plain text with a copy button; private and
  reserved addresses are labelled "Internal" and never looked up.
- **Local GeoIP from DB-IP Lite** (IP to Country Lite and IP to ASN Lite, CC BY 4.0, never bundled;
  attribution on the page): **manual import** of the `.csv.gz` files in Settings → Attack overview
  (streamed, size-capped, validated line by line, replaces the data only when the whole file is valid,
  the last good data stays, release month recorded; owners and admins, recent sign-in, audited) and an
  **opt-in monthly download** by the worker from `download.db-ip.com` (off by default, the exact
  addresses shown, public addresses only, no redirects, size and time limits).
- **Optional reputation lookup** (off by default; AbuseIPDB with your own API key, sealed in the vault
  and opened only by the worker): an explicit warning that public source addresses leave the network,
  two confirmations, a recent sign-in, at most the top N addresses per sync within a daily budget below
  the provider's free tier, results cached 24 hours, only public addresses. Built as a provider
  interface; AbuseIPDB's terms could not be confirmed, so the confirmation is the customer's.
- Retention of source addresses (default 90 days, 1 to 365, configurable): only the latest aggregate
  of each period is kept, an hourly job deletes older rows, and "Delete stored addresses now" erases
  them at once.
- "Summarise with AI" on the Attacks page (only with AI switched on): numbers per country code and AS
  number, never an address, name or organisation; the answer is labelled **AI suggestion**.
- Migration 0015 (additive: `geoip_dataset`, `geoip_country_range`, `geoip_asn_range`,
  `attack_settings`, `attack_osint_result`, `attack_summary`, `wazuh_attack_window`, three columns on
  `wazuh_source_ip`; secret purpose `osint-api-key`; queues `attacks.summary` and `attacks.maintenance`).
  API: `/api/v1/attacks` (`/overview`, `/sources`, `/settings`, `PUT /geoip/{country|asn}`, `/data`,
  `/summary`). New audit actions `attacks.*` and an audit filter "Attacks". The Wazuh sync asks the
  indexer for a few more fixed aggregations. No new dependency.
- Fix proposals and fix pull requests (Code → Fix proposals, ADR 0014, `docs/fix-prs.md`): for
  every open finding with a fixed version, one proposal per package and manifest with the
  lowest version that fixes all its open vulnerabilities (a **major upgrade** is marked),
  severity, vulnerabilities fixed, ecosystem, file and direct or transitive. Transitive and
  unsupported cases say why they are left to you. Sortable, filterable, searchable, extra
  columns and a detail pane on wide screens, a labelled read-only AI suggestion, the pull
  request status, and a history of all pull requests. The version always comes from the
  vulnerability data, never from the AI.
- **Create PR** (members and above, with a recent sign-in; rate limited; audited): the worker
  creates the branch `garnetops/fix-<package>-<version>` through the forge's REST API, changes
  **one version string** in the manifest (npm `package.json`, Python `requirements*.txt`,
  Composer, Go `go.mod`, Cargo; formatting, comments and line endings untouched), and opens a
  pull request with a fixed text. Nothing is cloned or executed, lockfiles are not edited (the
  pull request says so), nothing is merged, approved or pushed to the default branch. A manifest
  that changed since the scan is refused. GitHub (including Enterprise Server), Gitea and Forgejo.
- Write access is an **opt-in per repository** by owners and admins with a recent sign-in (repository
  page, "Fix pull requests"): a separate write token, stored encrypted and opened only by the
  worker, never the read credential. The page shows off or on, by whom and since when, the check
  of the token, and a warning for tokens broader than one repository. Turning it off deletes the
  token. Pull request status (open, merged, closed, failed with a safe reason) is refreshed every 15
  minutes and on demand.
- Renovate configuration: a button on the repository page generates a `renovate.json` (vulnerability
  alerts on, a rule per vulnerable package with the proposed version) for teams that run their own
  Renovate. GarnetOps never runs or bundles Renovate.
- Scans record the dependency manifests of the scanned commit (migration 0013, additive:
  `repository_manifest`, `repository_write_access`, `fix_pr`; secret purpose `forge-write-token`;
  queues `fix-pr.create`, `fix-pr.check`, `fix-pr.refresh`). Repositories scanned before this version
  need one scan before their proposals can be applied. New audit actions `fix_pr.*` and an audit
  filter "Fix PRs". API: `/api/v1/fixes`, `/fixes/prs`, `/fixes/refresh`,
  `/repositories/:id/write-access`, `/repositories/:id/renovate-config`. No new dependency.
- AI triage with your own model (Settings → AI and a panel in every finding, ADR 0013,
  `docs/ai.md`): connect vLLM, Ollama, LiteLLM, LM Studio or anything that speaks the
  OpenAI API. Open a finding and press **Ask AI**: the first answer is a structured triage
  (exploitable, reachable, confidence, summary, recommendation, an upgrade hint and
  references taken from your vulnerability data), then you ask follow-up questions. Answers
  stream as they are written, with Stop, Regenerate, Copy and "What the model saw". From the
  xwide layout step the conversation is a third pane beside list and details; below it, a
  drawer. The conversation belongs to the finding and is shared by the organisation; **Take
  over as note** keeps a suggestion on the finding (author: the person, audited). Off until an
  owner or admin switches it on; "Load models" and "Test connection" included.
- Everything the model writes is an **AI suggestion**: it never changes a severity, a state, a
  gate result or a setting. Markdown is rendered without any HTML path (text is escaped, only
  `http(s)` links, each shown with its host). The model receives metadata of the finding in a
  delimited data block, never credentials, user data, clone URLs or source code.
- Endpoint rules: plain http only works for a model on the same host or Docker network as the
  worker (an address inside a subnet of the worker's own network interfaces, for example a
  Compose service) and inside a VPN overlay (100.64.0.0/10, NetBird and Tailscale); other
  addresses on your network (RFC 1918, IPv6 unique local) need https, because cleartext on a LAN
  exposes the vulnerability list to anyone who can sniff or spoof traffic (error "insecure-private").
  An address outside the network needs https and a per-host confirmation and shows a permanent
  warning; loopback, link-local (cloud metadata), unspecified and multicast addresses are always
  refused. The worker decides on every connection from its own interfaces.
- Limits: 12 requests a minute per person, 40 per organisation, answers at the same time per
  organisation (default 2), question, input and output budgets. Command search finds
  Settings, AI; the audit log has an AI filter (`ai.request` records finding and model, never
  the prompt).
- API: `/api/v1/ai/…` (settings, probes, per-finding thread, triage, questions, stop,
  regenerate, "what the model saw", accept as note, `GET /ai/threads/:id/stream` as
  server-sent events) and `GET /api/v1/findings/:id/notes`.
- Migration 0012 (additive): `ai_settings`, `chat_thread` and `chat_message` (unused until now)
  gain columns and a unique index per finding; new tables `ai_probe` and `finding_note`; queues
  `ai.generate` and `ai.probe`. No new dependency.
- Proxmox VE (Infrastructure → Servers → Proxmox and Settings → Proxmox, ADR 0012,
  `docs/proxmox.md`): connect clusters with a **read-only API token** and see every node,
  virtual machine and container with status, CPU, memory, disk, uptime, OS type, tags, HA
  state, last backup, snapshots, addresses and the node's own pending updates, plus storage.
  Stale guests (stopped for more than 30 days, no backup in 7 days, a snapshot older than 30
  days) and untracked guests (running, no linked server) are flagged. The guest list is
  sortable, filterable by flag, type, status, node, cluster and text, with extra columns on wide
  screens and a detail dialog. **Add as server** opens the usual add-server wizard prefilled
  from the guest and links the new server to it (agentless SSH; nothing is ever run through
  Proxmox). Syncs run every 15 minutes and on request. The settings dialog shows exactly how to
  create the token (a dedicated user, role `PVEAuditor`, privilege separation on, `pveum`
  commands). Command search finds guests; the audit log has a Proxmox filter.
- Migration 0011 (additive): tables `proxmox_cluster`, `proxmox_node`, `proxmox_guest`,
  `proxmox_storage`, `proxmox_sync_run`; secret purpose `proxmox-token`. `POST /api/v1/hosts` accepts
  `source: "proxmox"` and `sourceRef` (`<cluster id>:<vmid>`); servers show the guest they were
  created from.
- Servers (Infrastructure → Servers, ADR 0011, `docs/servers.md`): agentless, read-only
  inventory over SSH. The list shows system, vulnerabilities per severity, pending updates,
  last inventory and status, sortable and searchable, with extra columns on wide screens; a
  server's page has its facts, vulnerabilities (CVSS, EPSS, known exploited, fixed in),
  packages (with the update that is available and whether it is a security update) and the
  inventory history. Inventories run nightly with the repository scans and on demand, and
  are matched against the same local vulnerability database as repositories. A server that
  could not be checked (unknown operating system, no database) is never shown as clean.
- Host setup script ("install via script"): "Add server" is a four-step wizard (address and
  allowed source address, the script, the host key, the first inventory). The script creates
  the account `garnetops`, installs a read-only wrapper and one `authorized_keys` line
  (`restrict,from=…,command=…`, both owned by root), prints the server's host key
  fingerprints, is idempotent and has `--uninstall`. Copy it, download it, or use a one-line
  installer that verifies a SHA-256 before it runs anything (one-time link, 60 minutes,
  stored as a hash, rate limited, audited).
- Host keys are pinned on first contact (`ssh-keyscan`, the admin confirms the fingerprint);
  a changed key stops the server until an admin confirms the new fingerprint.
- CSV import of servers (address, name, port; 500 rows, checked per row, duplicates skipped).
- One SSH access key per organisation, generated by the worker and sealed in the vault
  (purpose `host-ssh-key`); only its public half is stored in clear.
- Command search finds servers; the audit log has a Servers filter.
- Migration 0010 (additive): tables `host`, `host_package`, `host_finding`,
  `host_inventory_run`, `host_access_key`, `host_setup_link`.
- Notifications (Settings → Notifications, ADR 0010, `docs/notifications.md`): webhooks in
  Discord, Slack-compatible (Slack, Mattermost, Rocket.Chat) and generic JSON format, and
  mail via SMTP or Microsoft Graph, for new critical or known exploited vulnerabilities,
  blocked gates and failed scans, with a test button and the last delivery's result.
  Messages hold a summary and a link only. Credentials are sealed in the vault; webhooks go
  over HTTPS only and never to loopback, link-local or metadata addresses.
- Migration 0009 (additive): tables `notification_channel`, `notification_delivery`.
- New dependency: nodemailer (MIT-0) in the worker; MIT-0 joins the allowed licences.
- An "Alpha" badge next to the wordmark in the sidebar, with a short explanation on hover.
- The version is 0.0.1, the first alpha. The sidebar and Settings → About show it as
  "0.0.1 Alpha" (every 0.x release is an alpha) instead of "Development build"; builds
  without a version argument report 0.0.1.
- Team (Admin → Team, ADR 0009): owners and admins invite people by email and role. The
  invitation is a link that works once and for 7 days (shown once, stored as a hash,
  revocable); e-mail delivery follows with the mail module. The invited person sets a
  name and password and must set up a second factor at the first sign-in. Owners manage
  every role, admins only members and viewers; the last owner is protected. Removing
  someone ends their access and every session at once and keeps the account for the
  audit trail. Inviting, changing roles and removing need a sign-in from the last ten
  minutes. Everything is in the audit log (filter Team).
- Migration 0008 (additive): table `invitation`.
- Quality gates (ADR 0008, `docs/quality-gates.md`): rules for critical and high
  vulnerabilities with a fix, known exploited vulnerabilities and denied licences, each
  Off, Report or Block. **Every rule starts as Report or Off; nothing blocks until an admin
  sets it to Block.** Every scan gets a gate result (Passed, With notes, Blocked), shown on
  the new Quality gates page, as a column in the repositories list and on the overview.
- Gate API for CI: per-repository gate tokens (shown once, stored as a hash, revocable,
  audited, rate-limited) request a check of a pull request's exact commit
  (`POST /api/v1/gate/checks`, `GET /api/v1/gate/checks/{id}`) and get the result with rule
  names and counts only. Checks of other refs never change the repository's findings. A
  ready-to-copy pipeline step for Forgejo, Gitea and GitHub Actions.
- Migration 0007 (additive): tables `gate_rule`, `gate_token`, `gate_run`; scans gain `ref`
  and `expected_sha`.
- Sortable columns in the findings, repositories and packages lists: the first click
  sorts in the column's natural order, the second reverses it, the third returns to the
  default; the order is in the URL and page-by-page loading keeps every row exactly once
  (`sort` and `dir` on the list endpoints).
- Quick search (Ctrl K) shows matching repositories, vulnerabilities and packages as you
  type (`GET /api/v1/search`).
- Overview as in the mockup: an Activity feed (repositories added or removed, risks
  accepted or reopened, nightly scans, updates; visible to every member, without sign-ins
  or IP addresses), "Fix available" per severity on the critical and high tiles, the
  advisory sources behind your findings, and the two- and four-column layouts.
- Repositories list as in the mockup: the whole row opens the repository, a "…" menu
  holds Scan now, Deploy key and Remove, open findings as tinted counts, and from the
  xwide step the scanners of the last scan and a 14-day trend line.
- Findings as in the mockup: Scan now in the header (the filtered repository or all),
  rows open the detail, the detail starts with a short title, the CVSS/EPSS/Fixed in
  strip and the advisory text; accepting a risk opens a dialog. From the xwide step list
  and detail sit side by side with the first finding shown.
- README: the tools GarnetOps is built on. Roadmap: read-only Proxmox VE monitoring of
  nodes, VMs and LXC containers.
- Add several repositories at once: up to 50 `https://` addresses, one per line, with one
  branch and one token (`POST /api/v1/repositories/bulk`). Already connected ones are
  skipped and listed; each repository keeps its own encrypted copy of the token, so
  removing one never affects another.
- README: getting started from source, first sign-in with the setup token and the
  mandatory second factor, HTTPS-only operation behind a reverse proxy, and updating
  until signed images exist.
- Docker Compose stack (ADR 0007): `web` (Caddy with HTTPS, the web app and the
  maintenance page during updates), `api`, `worker`, `db` (PostgreSQL 17) and `init`
  (creates the vault key pair once). Images pinned by digest, app containers non-root
  with a read-only file system and no capabilities, an internal network without a route
  out; only the worker and the update service reach the outside. Installation guide in
  `docs/installation.md`, `deploy/install.sh` writes `.env` with random secrets.
- In-app updates (optional): with the cicd-updater sidecar (profile `updater`), owners
  and admins install signed releases from Settings → Updates: release notes, start now or
  later, live progress, cancel, the result to acknowledge, and a guide when an update
  needs attention. Scheduling asks for password and code when the sign-in is older than
  ten minutes. Everyone signed in sees a banner with a countdown and the progress; the
  page reloads once after a successful update. Every step is in the audit log (filter
  Updates), with who asked for it. Without the sidecar the page shows how to update by
  hand (`docs/updating.md`).
- Release workflow (`.github/workflows/release.yml`): builds and smoke-tests both images
  per architecture, including the upgrade from the previous release through the update
  sidecar, then signs images and `release.json` keyless and publishes the release. CI
  workflow for lint, types, unit tests, web build and a gitleaks scan.
- `GET /api/healthz`: readiness for health checks; the version only for the update
  sidecar's token. `GET /api/v1/system` returns the running version.
- Findings export as CSV, Excel (XLSX), PDF or text, with exactly the filters that are
  set, from the findings list and from each repository's page. Dates in the user's time
  zone, column names in the user's language. Cells from scanned data can never become
  spreadsheet formulas. Exports are audit-logged.
- Repository page (click a repository anywhere): open findings per severity, 30-day
  trend, scan history and patch history (which finding was fixed when, the version then
  and now, and how long it was open).
- Overview: 30-day trend chart of open findings by severity (the legend leads to the
  filtered findings), changes against last week, a notice while critical findings are
  open, accepted risks, the vulnerability database and scanner versions of the latest
  scan, "Scan all", refresh and the time of the last update.
- Findings and repositories show counts on their filter tabs; repositories show a
  source column (forge and access) and open findings per severity in columns.
- App shell as in the mockup: collapsible sidebar, breadcrumbs, search (Ctrl K) that
  opens findings, packages or repositories filtered by the text, light and dark theme
  (follows the system until chosen), account menu with language, theme and sign-out,
  open critical findings next to Findings, the running version in the sidebar.
- Settings with sections (Scanning, Updates, About) and short help beside the form.
  About shows the version, the licence and the link to the source of exactly this
  version (AGPL-3.0, section 13).
- The worker can keep the vulnerability database current by itself
  (`GARNETOPS_GRYPE_DB_UPDATE=auto`, daily); off by default.
- Package inventory: every scan builds an SBOM with syft, stores every
  package of the repository (name, version, type, licences, location) and
  lets grype match that same SBOM. New Packages page: search across all
  repositories by name or `name@version`, filter by repository or to packages
  with open findings, and jump to their findings.
- Scans record the real number of packages (it counted only the vulnerable
  ones before). Without syft configured (`GARNETOPS_SYFT_BIN`, optional) the
  worker scans the directory as before and leaves the count empty.
- Findings table: CVSS score, EPSS (probability of exploitation in the next
  30 days), publication date of the advisory and the date it was detected in
  the repository; the detail pane adds the last change of the advisory.
  Publication dates come from the local vulnerability database (the earliest
  of the advisory and the CVEs it aliases) and appear after the next scan.
- SSH repositories with a deploy key generated by GarnetOps (Ed25519): the
  dialog shows the public key to add to the forge as a read-only deploy key,
  and the first scan starts when the user says so. The private key is sealed
  in the vault at once and never shown. Each repository row opens its public
  key and the pinned server host key fingerprint.
- Server host keys are pinned on the first SSH contact (trust on first use)
  and required on every later scan; a changed key fails the scan with a clear
  message. Owners and admins can forget a pinned key (audit-logged with the
  old fingerprints).
- Settings page: switch the nightly scan on or off and set its time and time
  zone (owners and admins; others see it read-only), with the recent nightly
  runs. Zones the database does not know are refused.
- Audit log page for owners and admins: who did what and when, filterable by
  sign-in, repositories, findings and settings, paginated.
- Sign-in events are audit-logged: password step, second factor, backup code,
  start of second-factor setup, sign-out, and refused attempts to switch the
  second factor off; failed attempts included, passwords and codes never.
- Nightly scans: every repository is scanned once a night at 04:00 in the
  organisation's time zone, taken from the owner's browser at setup (UTC for
  organisations created before). Exactly one run per local date, also on the
  nights the clock changes, and with several workers; a scheduled time inside
  the skipped spring hour is caught up. The repositories page shows the
  schedule. After an upgrade the first run of the day starts with the next
  tick if its time has already passed.
- End-to-end scan tests with the real scanner: grype and the local
  vulnerability database scan recorded fixture repositories (vulnerable and
  fixed npm projects), covering new, resolved, reopened and expired-acceptance
  findings, clone failures and the take-over of scans whose worker died.
- Unit tests for the clone hardening (allowed transports, no hooks, symlinks,
  submodules or redirects, token never in arguments, helper scoped to the
  repository's origin) and for safe clone error messages.
- Signed-in app shell with navigation (Overview, Findings, Repositories).
- Overview: key figures for critical and high open findings, known exploited,
  fix available and repositories with critical findings; every figure links
  to the matching filtered list. "Fix first" list and recent scans.
- Repositories: list with latest scan state and open findings per severity,
  filters in the URL, add over HTTPS (optional read-only token), scan now,
  remove (admins).
- Findings: filters for state, severity, repository, known exploited, fix
  available and text, all kept in the URL; cursor pagination with 25/50/100
  per page; detail pane beside the list on wide screens; accept a risk with
  reason and expiry, reopen.
- Form controls (checkboxes, radio buttons, dropdowns) share the look of the
  text inputs in light and dark mode; filter controls keep their position
  when filters are set or cleared.
- Web app (`apps/web`): first-run setup, sign-in, mandatory TOTP enrolment
  with locally rendered QR code and one-time backup codes, second sign-in
  step with authenticator or backup code, and a minimal signed-in shell.
  English and German (`packages/i18n`, ICU messages), following the system
  colour scheme. English is the default for everyone; German is an explicit
  choice in the language picker (remembered in the browser), never taken
  from the browser's language setting.
- End-to-end tests (Playwright) for the whole sign-in flow against the
  production build, plus layout checks at 1920×1080, 1536×864 and 1280×720.
- Monorepo scaffold (pnpm workspaces): `apps/api` (Hono, better-auth),
  `apps/worker` (pg-boss consumer), `packages/core`, `packages/db` (Drizzle
  schema and first migration); `pnpm dev` runs everything locally on an
  embedded PostgreSQL without Docker.
- First-run setup: the first organisation and owner can only be created with a
  one-time setup token printed by the API on start.
- API v1: repositories (manual add over HTTPS, optional token), scans,
  findings with filters, accept-risk with reason and expiry, reopen, and an
  overview endpoint; cursor pagination with page sizes 25/50/100 and errors as
  RFC 9457 problem details.
- Worker: hardened shallow clone, grype scan against the local vulnerability
  database, deduplicated findings that resolve and reopen across scans.
- `scripts/fetch-scanners.mjs`: downloads pinned grype builds and checks
  their SHA-256 checksums.
- ADR 0003 (technology stack) and ADR 0004 (SSH key vault, NetBird, firewall
  monitoring).
- ADR 0005 (time and time zones).
- `LICENSE` (proprietary), `README.md`, `.gitignore`, `.gitattributes`,
  `.editorconfig`.
- ADR 0001 (separate, proprietary product) and ADR 0002 (host connectivity and
  Wazuh XDR integration).

- Project charter and contributor rules in `AGENTS.md`, imported by `CLAUDE.md`.
- `ROADMAP.md` with phases from foundations to hosted offering.
- `CHANGELOG.md` (this file).
- `docs/COMPONENTS.md`: register of every library, tool, dataset, font and
  service with version, license, source URL, status and attribution.
- Requirements: multi-user with organizations and roles, mail delivery via
  SMTP or Microsoft Graph, better-auth with mandatory second factor (passkey or
  TOTP), sign-in via OIDC/OAuth and LDAP with allowed-domain registration,
  per-user forge connections with repository listing, and manual repository add.
- `AGENTS.md` rule 6: visual language follows Restow; wide-screen layout rules
  with container-query breakpoints (base, wide, xwide).
- Visual mockup `mockup.html` covering overview, findings with streamed AI
  triage, repositories, quality gates, fix proposals, servers, live attack
  globe and settings.
- Sign in with **LDAP and Active Directory** (ADR 0020, `docs/ldap.md`). Owners set it up under **Settings → Sign-in**:
  servers (`ldaps://`, or `ldap://` upgraded with StartTLS before anything is sent; plain LDAP does not exist),
  certificate trust (certificate store, own CA, or the pinned SHA-256 of the server certificate confirmed on first
  contact like Proxmox), a read-only service account (its password sealed in the vault, readable only by the worker),
  search base and user filter, mail/name/unique-ID attributes, presets for Active Directory and OpenLDAP, group modes
  (`memberOf`, Active Directory nested groups through the matching rule `1.2.840.113556.1.4.1941`, or a search filter
  for `groupOfNames`/`posixGroup`) and **allowed groups with a role each** (highest role wins; owners are never set by
  the directory). A **connection test** shows every server, whether each group exists, and for a user name the entry,
  mail, unique ID, matched groups and the role the person would get, never a password. Untested settings never go
  live: switching on needs a successful test with a person, and a change to how the directory is reached switches it
  off. The sign-in page offers **Directory account** (user name and password); a person in none of the allowed groups
  gets no account and the same message as for a wrong password. Accounts are linked by the directory's immutable unique
  ID, never by mail address; an existing local account with the same address is refused with an entry for the
  administrators and linked only explicitly by an owner on the Team page. The mandatory second factor is unchanged
  (enrolment at the first sign-in without a password prompt, then code or passkey). Roles are re-read at every sign-in
  and by a check every 15 minutes, which also ends the sessions of someone who left every allowed group, is deleted
  or no longer matches the user filter (nothing changes while the directory cannot be asked). Directory accounts have
  no local password, their role is read-only on the Team page ("Set by the directory groups") and the Team page has a
  Source column (Local, Directory). Migration 0018 (additive: `ldap_config`, `directory_identity`,
  `directory_request`). API (additive): `GET/PUT /api/v1/directory`, `POST /api/v1/directory/{test,lookup,link}`,
  `POST /api/v1/directory/certificates/{scan,confirm}`, public `GET /api/v1/sign-in-options`, `source` on
  `GET /api/v1/team/members`, `profile.source` and `profile.loginName` on `GET /api/v1/account`, and the better-auth
  endpoints `POST /api/auth/sign-in/username` and `GET /api/auth/directory/me`. New audit actions `auth.directory_sign_in`
  and `directory.*` (filter "Directory"). New dependency in the worker: ldapts 9.2.0 (MIT). In English and German.

### Fixed

- Signing out loads the sign-in page at once, without error messages from requests that were still
  running. When a session ends elsewhere (expiry, another tab, signed out from the account page
  or by an admin), the next request leads to the sign-in page with a short notice instead of
  showing errors in place.
- Settings → Scanning: the time and the time zone of the nightly scan sit on one line (the time field no longer drops
  below the zone's hint). The same shared form row fixes the side-by-side fields of notifications (SMTP), AI, updates,
  XDR, attack overview, the Wazuh enrollment helper and the add-server dialog.
- Settings at narrow widths: the help column no longer runs past the right edge. The sections, the form and the help
  follow the width of the content area: a row of sections above the form and the help below it when narrow, sections on
  the left from 48 rem, all three side by side from 1450 px.
- The sidebar footer ("Local only" and the version) no longer wraps onto two lines: the expanded sidebar is 15 % wider
  (a single `--sidebar-width` token) and the version shortens with an ellipsis if it must.
- Pages no longer wait forever or show an empty table when the server cannot be
  reached: every list and page shows loading and error states with a retry, and an
  action that failed says so. The error page reconnects by itself, for example after an
  update restarted the API.
- Removing a repository and forgetting a pinned host key ask in the app's own dialog
  instead of the browser's unstyled one.
- Scan errors are shown in the chosen language, also for scans that ran before.
- The repository table no longer runs out of its card at 1280×720 (150 % scaling);
  a layout test now checks every card on every screen.
- Audit log entries name their details in words, and the removal of a pinned host key
  is labelled.

- Accepted risks now last through the whole chosen day in the user's time
  zone; before, they ended at midnight UTC (01:00 or 02:00 in Berlin) and the
  date picker could offer the wrong day shortly after midnight.
- The open-findings trend counts the viewer's calendar days, including the
  23- and 25-hour days of a daylight-saving change, instead of days in the
  database server's zone.
- "Yesterday" and similar relative times count calendar days, so a 23-hour
  day is still "yesterday".
- The scan worker uses the database clock to start scans and to detect stuck
  ones, so a worker with a wrong or jumping clock cannot take over a running
  scan early or leave a dead one hanging.
- Database sessions always run in UTC, and SQL dates are no longer shifted to
  the server's local midnight when read.

### Changed

- The sign-in page offers "Sign in with a passkey", the second step "Use a passkey instead", and "Confirm it is you"
  "Confirm with a passkey" once an account has one. The step-up text is no longer specific to updates.
- A fresh sign-in (second factor, backup code, passkey) now ends the session it was started from, so the list of
  sessions does not fill up with leftovers of "Confirm it is you".
- Update guides and the Updates page put today's way first: until the first release,
  images are built from the repository; `docker compose pull` and in-app updates apply
  only to signed releases.
- Visual details follow the mockup: badges, dialogs with a separated action row, cards,
  hover on table rows, search fields with an icon, warning banner.
- API and worker run their TypeScript sources directly with Node.js 24 (type stripping)
  in production; `erasableSyntaxOnly` keeps the code compatible.
- Sign-out, language and theme moved into the account menu behind the avatar.

- License: GarnetOps is now dual-licensed under AGPL-3.0-only and a
  commercial license (ADR 0006); added `LICENSING.md`, `TRADEMARKS.md`,
  `SECURITY.md` and `CONTRIBUTING.md`.
- `pnpm dev` reuses a development PostgreSQL that is still running, stops
  whole process trees on exit (on Windows, API, worker and Vite used to keep
  running), reloads API and worker when shared packages change, and explains
  a busy port instead of crashing. New `pnpm dev:stop` stops everything an
  earlier run left behind, touching only processes of this repository; it
  shuts PostgreSQL down gracefully first and removes a lock file left by a
  crash (a lock file alone is not trusted: its PID may belong to another
  program by now).
- Repository lists show the most recent scan in any state (queued, running,
  failed), not only the last successful one.
- Node.js 24.7 or newer is required (was 22), see the amendment in ADR 0003.
- Roadmap reordered: repository monitoring first, then AI
  triage, servers and XDR; cross-cutting UX rules (every tile links to its
  filtered view, cursor pagination everywhere).
- Product name: GarnetOps.
- Moved planning into its own git repository;
  mockup now lives in `design/mockup/`.
- Product is proprietary with pricing on request; English is the primary
  language for product and materials (ADR 0001).
- Mockup uses its own burgundy palette (v1) instead of Restow's blue; critical
  severity moved to a brighter vermilion so it never looks like the brand colour.
- Mockup switched to English; new XDR page (Wazuh) under Infrastructure;
  "Add server" dialog showing the agentless SSH flow (restricted key, host key
  confirmation); neutral placeholder mark instead of Restow's logo.
- Hosts connect agentlessly over restricted SSH by default; Wazuh 4.x and 5.x
  are integrated read-only via manager and indexer APIs as the XDR page
  (ADR 0002).
- Mockup rebuilt on Restow's design tokens, Inter Tight and IBM Plex Mono, and
  shadcn/ui new-york patterns; removed gradients, glow, emoji and greeting copy.
- Mockup uses wide screens: six key figures in one row, three-pane findings
  view, extra table columns and side panels from 1900 px content width
  (1440p and up); verified at 1280×720, 1920×1080 and 2560×1440.
- Security rule 1 extended: "We never compromise security."
- Positioning: separate product from Restow with its own name, visual identity,
  logo and login; modules (quality gates, update checks, host monitoring)
  available in every edition; perpetual paid licenses with renewable feature
  updates and free security fixes; agentless host scan first, Wazuh only as an
  optional API integration.

### Security

- **External exposure is built so that it cannot quietly become a scanner against third parties** (ADR 0023): assets must be public
  names or addresses and every resolved address is checked again before a connection (a mixed answer means no connection at all); stage 2
  needs a proof of control, a per-asset acknowledgement written to the audit log, a fixed port list, fixed rate and concurrency limits and
  a once-a-day limit enforced in the worker, API and schedule; the proof is re-checked daily and before each run and a lost proof stops the
  run between two ports; the code never writes to a port except the TLS handshake (pinned by tests that record every byte); banners,
  headers, certificate names and DNS answers are hostile text, cleaned, cut and shown as text only; the Certificate Transparency
  lookup is opt-in with step-up and acknowledgement.
- UniFi integration (ADR 0022): read-only by construction (a client that can only send allow-listed `GET` requests and, for the
  optional preview, the console's login and logout); the API key and the IPS password are sealed and opened by the worker only;
  the console's certificate is pinned and checked before the first byte of any request, so neither is sent to a console that
  presents another certificate; resolve-check-connect SSRF rules; hostile JSON and attacker-written signatures are cleaned, cut,
  stored and shown as plain text and never sent to a model; clients are a number only. Ubiquiti's API key cannot be narrowed to
  read-only, which the documentation and the dialog state; the preview's user must be view-only and administrator names are refused and rights
  beyond viewing block the preview until acknowledged.
- Live attack feed (ADR 0021): read-only and outbound only (we poll, nothing calls us), one fixed query template whose only
  inputs are a time we parsed ourselves and an integer rule level between fixed bounds, so no alert text ever reaches a
  query; at most 50 alerts and 1 MiB per request, eight fields and never the log line, source port or user name tried;
  polling only while the connection is healthy (confirmed, unchanged certificates, acknowledged privileges), with a pin
  check before the first byte, back-off on errors and an atomic lease against double polling. Alert descriptions and
  agent names are attacker-influenced: cleaned, cut, stored and shown as plain text, never a link, never HTML, never sent
  to a model. Events are source addresses (personal data): the newest 500 per connection, deleted after the attack
  overview's retention period and by "Delete stored addresses now". The browser stream is session-authenticated,
  scoped to the organisation by channel and by query, limited to four per person, ten minutes long, and carries no
  content in the database notices.
- Directory sign-in (ADR 0020): the web-facing API never holds the service account's password or a key for it, only
  the worker opens it, and a typed password lives sealed in one row for about a second and is deleted by the worker
  the moment it takes the request. LDAP injection: user names are limited to a safe character set and escaped per
  RFC 4515 into the filter; exactly one result below the search base counts; the bind DN comes from the directory.
  An empty password is refused in the API and again in the worker (no unauthenticated bind); anonymous binds never
  happen. TLS 1.2+ or StartTLS always, trust decided before the first LDAP byte (store, own CA or pinned leaf), a
  changed pinned certificate refused, audited and announced; the server address goes through the SSRF policy. Failed
  attempts are limited below typical directory lock-outs (3 per name and 20 per address in 15 minutes, only failures
  counted, no directory contact once limited; the service account is paused 10 minutes after a refusal); every refusal
  looks the same and takes at least one second; typed names are never written to the audit log. A directory sign-in
  cannot skip the second factor (the two-factor plugin handles its endpoint). Owners are local accounts and cannot be
  made or linked by a group. A failed periodic check or a directory outage changes nobody.
- Personal notifications (ADR 0019): every query names the signed-in person and organisation, so nobody reads another
  person's or organisation's notifications; the NOTIFY payload carries no content (a stream reads its own rows); role
  decides first who is told, and a stored choice can never widen it; notifications hold no free text and no scanned
  content, parameters are sanitised and shown as text, links must be paths inside the app (checked on write and again
  in the browser); personal mail goes to the person's own sign-in address only, never to a channel's recipient list,
  at most one per event type every 15 minutes, summary and link only; at most four event streams per person, ten
  minutes each, 500 notifications and 90 days per person.
- Development dependencies: Vitest 3.2.7 to 4.1.12 (GHSA-82fw-gwwq-j7x9, GHSA-qxg6-89mg-rqv8, GHSA-xp26-3454-mjgp; it no longer pulls in tinypool 1.1.1 with its
  two critical advisories), and the old esbuild 0.18.20 (GHSA-67mh-4wv8-2f99) that drizzle-kit 0.31 reaches through
  the deprecated `@esbuild-kit` loader is replaced by esbuild 0.25.12 with a scoped pnpm override; no esbuild below
  0.25 remains in the lockfile. None of these packages is part of the shipped images. The recorded test repositories
  in `apps/worker/test/fixtures/` keep their manifests as `package.json.fixture` and `package-lock.json.fixture`, so
  scanners and dependency bots no longer mistake the deliberately vulnerable lodash and minimist for real dependencies
  of the product; the tests copy them under their real names into a temporary directory.
- Accounts (ADR 0017): changing the password, replacing the authenticator app, renewing backup codes, adding or
  removing a passkey need a sign-in from the last ten minutes (and the password again for the authenticator app and
  the password change); the last second factor can never be removed (checked in one database transaction, so two requests
  cannot race it to zero); passkeys count only with **user verification**, which better-auth's plugin does not enforce
  itself (it verifies with `requireUserVerification: false` and asks for "preferred"), so GarnetOps checks the signed
  flag for registration and every sign-in; relying party and origin come from `PUBLIC_URL`, never from a request
  header. better-auth's own endpoints for the same changes (`/change-password`, `/update-user`, session revocation,
  `/two-factor/get-totp-uri`, `/two-factor/generate-backup-codes`, passkey rename, delete and list) are closed and
  answer 403, so nothing goes around the step-up and the audit log; `/change-password` with "sign out everywhere" would
  also have created a session without a second factor. Recovery of a lost second factor is an operator command with
  shell access only, audited.
- The attack overview (ADR 0016) keeps data local by default: location comes from tables on your server;
  the monthly download and the reputation lookup are off, need a recent sign-in to switch on, and are
  audited. GeoIP files are treated as hostile (compressed and inflated size caps counted while
  streaming, 1 KiB lines, validated sorted ranges, one transaction, the last good data survives).
  Outbound calls go to fixed hosts, accept only public addresses, verify TLS, follow no redirects and
  cap size and time. The reputation API key is sealed in the vault and never shown, logged or audited;
  only public addresses are sent. The AI summary sees numbers only. Source addresses are replaced at every
  sync and deleted after a configurable retention period.

- Wazuh integration (ADR 0015) is read-only by construction: both HTTP clients check a method
  and path allow-list before a connection is opened (manager: `GET /`, the agent list with a
  fixed field list, the user's own policies, and the login `POST`; indexer: `GET` of the version
  and the user's own roles, `POST` of `_search` and `_count` on two indices with fixed query
  templates whose only input is a period). Agent keys are never requested. The login token stays
  in the memory of the worker. Passwords are sealed by the API and opened only by the worker. A
  certificate is pinned on first contact (read without credentials), a changed certificate
  blocks the sync, a custom authority is accepted only as certificates without a key. Addresses
  are resolved and checked, the checked address is used, redirects are not followed, and size,
  count and time are limited. Everything Wazuh sends is treated as hostile: validated with a
  schema, cleaned of control and direction-changing characters, shown as text, never as a link or
  HTML. The AI summary sees numbers only.
- Fix pull requests use a **separate write token per repository** (never the read credential),
  sealed in the vault and opened only by the worker; its use is limited to reading the repository,
  creating one branch, changing one file and opening a pull request. The token goes only to the
  stored https API address (private addresses allowed; loopback, link-local and metadata refused;
  resolved address checked and used; no redirects; TLS verification always on; size and time
  limits; error bodies never read). Pull request text puts values from scanned data inside code
  spans that cannot be closed, uses no advisory text and keeps mentions inert. The manifest editor
  is a strict text scanner with refusals instead of guesses and is fuzz-tested.
- AI triage (ADR 0013): only the worker opens the model's API key and makes the calls; the
  API stores messages, queues jobs and relays progress (PostgreSQL LISTEN/NOTIFY, server-sent
  events). The endpoint address is checked when saved and again on every connection (resolve,
  check every answer, connect to the checked address, no redirects, TLS verified, size and time
  limits); loopback, link-local, metadata, unspecified and multicast addresses are refused in
  every notation, a public address needs https and an audited per-host confirmation.
- Model output is untrusted: parsed into a small validated shape (unknown fields dropped,
  references limited to your own vulnerability data, the upgrade hint version-shaped), cleaned
  of control and invisible characters, rendered without HTML, and unable to change a finding,
  a gate or a setting (tested with an injection in advisory text and a model that obeys it).
- Proxmox VE integration is read-only by construction: the HTTP client sends `GET` only, to a
  fixed list of paths, refuses anything else before it connects, follows no redirects, caps every
  answer at 8 MiB and runs one request at a time. Descriptions and cloud-init data of guests are
  never read.
- The Proxmox API certificate is pinned on first contact: the worker reads the leaf certificate
  without sending the token, an admin confirms its SHA-256 fingerprint (step-up, audited), and
  every later request verifies exactly that certificate before any byte of the request is written;
  a different certificate blocks the sync until an admin confirms it. Hosts are resolved by the
  worker, checked against loopback, link-local, metadata and multicast addresses, and the checked
  address is the address it connects to.
- The API token secret is sealed in the vault (purpose `proxmox-token`); only the worker opens
  it. Tokens of `root` are refused. A token with privileges beyond `*.Audit` blocks the sync and
  shows a warning until an admin acknowledges exactly those privileges.
- Servers are read with one SSH key per organisation that can run only a read-only wrapper
  (`restrict`, `from=<allowed source>`, `command=`; wrapper and `authorized_keys` owned by
  root), never as a shell. Host keys are pinned after an admin confirmed the fingerprint and
  checked strictly on every connection; a change blocks the server. Everything a server
  prints is hostile input: parsed with strict per-field patterns, bounded (60 seconds,
  16 MiB, 20 000 packages), never executed and never shown in an error message. Addresses
  are validated (no ssh options, no loopback, link-local or metadata addresses, no numeric
  host name tricks) and checked again after the worker resolved them. Adding, importing and
  removing servers and confirming host keys need a recent sign-in; the setup download link is
  single use, hashed and audited.

- The update sidecar's token reaches only the API (read-only), never the worker or the
  browser; the API alone decides who may update (owners and admins, recent sign-in) and
  the sidecar installs only releases signed by our release workflow, by digest.
- The web edge sends a strict Content Security Policy, HSTS and no server header; TLS
  1.3 prefers the hybrid post-quantum key exchange X25519MLKEM768.
- The vault's private key is mounted into the worker only; the API gets the public half.

- SSH clones ignore user and system ssh configuration, use no agent, no
  forwarding and no password prompts, accept only the repository's own deploy
  key and the pinned host key, and prefer hybrid post-quantum key exchange
  (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) with only classical
  fallbacks accepted by BSI TR-02102-4; SHA-1 key exchanges are never offered.
  The decrypted key exists on disk (mode 0600) only while git runs.
- The second factor cannot be switched off by the user, and "trust this
  device" is refused, so every sign-in asks for it.
- The web app's production build runs under a strict Content Security Policy
  without inline scripts or styles; fonts and icons are bundled, no third
  party is contacted.
- Secrets vault with envelope encryption: the API can only seal secrets with
  the vault public key, only the worker holds the private key (ADR 0004).
  Data keys are wrapped with a hybrid post-quantum scheme (X25519 and
  ML-KEM-1024), so stored secrets resist "store now, decrypt later".
- Passwords are hashed with Argon2id (64 MiB, 3 passes, 4 lanes) instead of
  better-auth's scrypt default.
- TOTP lockout after repeated wrong codes: the two-factor table now has the
  columns better-auth needs for it (migration 0001).
- Mandatory second factor (TOTP) on every API route, open sign-up disabled,
  rate limits stored in the database, same-origin check against CSRF, strict
  security headers, telemetry of better-auth disabled.
- Repository clones ignore user and system git config, allow only https and
  ssh, run no hooks or submodules, refuse HTTP redirects and offer the token
  only to the repository's own origin.
- All mockup assets (fonts, icons, scripts, map data) are self-hosted in
  `vendor/` with their license files; no CDN or font service is contacted.
- Renovate (AGPL-3.0) excluded from the product; Semgrep Registry rules
  excluded because their license forbids competing products.

[Unreleased]: https://github.com/lcsfls/garnet-ops/compare/v0.1.16...HEAD
[0.1.16]: https://github.com/lcsfls/garnet-ops/compare/v0.1.15...v0.1.16
[0.1.15]: https://github.com/lcsfls/garnet-ops/compare/v0.1.14...v0.1.15
[0.1.14]: https://github.com/lcsfls/garnet-ops/compare/v0.1.13...v0.1.14
[0.1.13]: https://github.com/lcsfls/garnet-ops/compare/v0.1.12...v0.1.13
[0.1.12]: https://github.com/lcsfls/garnet-ops/compare/v0.1.11...v0.1.12
[0.1.11]: https://github.com/lcsfls/garnet-ops/compare/v0.1.10...v0.1.11
[0.1.10]: https://github.com/lcsfls/garnet-ops/compare/v0.1.9...v0.1.10
[0.1.9]: https://github.com/lcsfls/garnet-ops/compare/v0.1.8...v0.1.9
[0.1.8]: https://github.com/lcsfls/garnet-ops/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/lcsfls/garnet-ops/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/lcsfls/garnet-ops/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/lcsfls/garnet-ops/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/lcsfls/garnet-ops/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/lcsfls/garnet-ops/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/lcsfls/garnet-ops/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/lcsfls/garnet-ops/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/lcsfls/garnet-ops/compare/v0.0.18...v0.1.0
[0.0.18]: https://github.com/lcsfls/garnet-ops/compare/v0.0.17...v0.0.18
[0.0.17]: https://github.com/lcsfls/garnet-ops/compare/v0.0.16...v0.0.17
[0.0.16]: https://github.com/lcsfls/garnet-ops/compare/v0.0.15...v0.0.16
[0.0.15]: https://github.com/lcsfls/garnet-ops/compare/v0.0.14...v0.0.15
[0.0.14]: https://github.com/lcsfls/garnet-ops/compare/v0.0.13...v0.0.14
[0.0.13]: https://github.com/lcsfls/garnet-ops/compare/v0.0.12...v0.0.13
[0.0.12]: https://github.com/lcsfls/garnet-ops/compare/v0.0.11...v0.0.12
[0.0.11]: https://github.com/lcsfls/garnet-ops/compare/v0.0.10...v0.0.11
[0.0.10]: https://github.com/lcsfls/garnet-ops/compare/v0.0.9...v0.0.10
[0.0.9]: https://github.com/lcsfls/garnet-ops/compare/v0.0.8...v0.0.9
[0.0.8]: https://github.com/lcsfls/garnet-ops/compare/v0.0.7...v0.0.8
[0.0.7]: https://github.com/lcsfls/garnet-ops/compare/v0.0.6...v0.0.7
[0.0.6]: https://github.com/lcsfls/garnet-ops/compare/v0.0.5...v0.0.6
[0.0.5]: https://github.com/lcsfls/garnet-ops/compare/v0.0.4...v0.0.5
[0.0.4]: https://github.com/lcsfls/garnet-ops/compare/v0.0.3...v0.0.4
[0.0.3]: https://github.com/lcsfls/garnet-ops/compare/v0.0.2...v0.0.3
[0.0.2]: https://github.com/lcsfls/garnet-ops/releases/tag/v0.0.2
