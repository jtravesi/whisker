# Changelog

Notable changes to whisker, for the people who run it. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/). Before 1.0, any version may change behaviour, settings or the API.

## [Unreleased]

### Added
- **Rules for Express** (Node.js), in JavaScript and TypeScript. They follow a value from the HTTP request to where it does harm, through functions and from one file to another: SQL, NoSQL, command and code injection, path traversal, open redirect, SSRF, XXE, reflected XSS and template injection. When a generic rule had already found the same flaw, it stays the same vulnerability, with its status and history. Scans of JavaScript and TypeScript code take somewhat longer.
- **Data flow**: the page of a finding of the Express rules shows how the value gets to the flaw, from where it enters to the dangerous call, with the file and line of each step. The API also has the parameters of the request that carry it. Scan the code again to see it in the findings you already have.
- **Routes of the code**: a scan of the code of an Express application lists its routes, with the method, the full path and where each one is declared. "View routes", in the page of the scan, opens the list, and the API also has the function that handles each route and the parameters that it reads. A route that whisker cannot resolve says why. The list is deleted with the code.
- **White box scans**, from New scan or the API: the source code and the running application in one scan, without signing in or as a test user. Everything that the other modes ask for applies too. ZAP starts when the scan of the code ends. Upload the version that runs in the target: whisker cannot check that they match. The filters by mode and Open by scan mode have it too, and a vulnerability counts in every mode that found it.
- **"Source code" link** under the version, on every page once you sign in. It leads to the code of the version that is running. If you run a modified whisker for other people, set the address of your code in the new variable `SOURCE_URL` (`.env.example`).

### Changed
- **Shorter names** for the flaws found in the code: "SQL Injection", "Path Traversal" or "OS Command Injection", instead of a description. Vulnerabilities you already have take them in the next scan of the code, unless you edited their title.

## [0.4.0] - 2026-12-26

whisker now signs in to the applications it tests: give a target one or two test users, check that their login works, and scan it as them. Each vulnerability says who can reach it. Linking the findings of the code with those of the running application starts in 0.5 of the [roadmap](docs/roadmap.md).

**Upgrading from 0.3.0**: back up your database, get the new version, run `make up` and reload any open whisker tab. There are no settings you have to change with the `docker-compose.yml` of whisker; with your own, see `SECRETS_ENCRYPTION_KEY` and `ZAP_TIMEOUT` below. The first start builds the image of ZAP again, of about 2 GB. There is no way back to 0.3.0 without the backup. The license changes too.

### Added
- **Sign-in hosts** of a target, for applications whose login is on another host, such as a company's single sign-on. They are part of the scope that a Manager authorises, and whisker never crawls or attacks them. Only the login test and gray box scans use them.
- **Test users** of a target, on its page: up to two accounts made for testing, with seven ways to sign in (login page, login request, OAuth 2.0, HTTP authentication, token or cookie, client certificate and recorded script) and one-time codes. Their credentials are stored encrypted with `SECRETS_ENCRYPTION_KEY`, and nobody can read them again. If you change that key, they have to be typed again.
- **Login test**: whisker signs in once as a test user, in up to 3 minutes, and says if it worked, or at which step it failed and why, with a picture of the last page. Start it from the target's page or when you save the test user. A failed one leads to the setting that fixes it. It needs 1.5 GB of memory while it runs.
- **Gray box scans** from New scan or the API: ZAP scans a target signed in as one of its test users, once its login test passes. whisker keeps the session during the whole scan: it renews it before it ends, signs in again when it is lost, and repeats what was answered without it. If it cannot sign in, the scan fails and says why. The page of the scan shows the session as it goes. The credentials and the session are hidden in the results. For a single-page application, use the Login page method: with the ones that sign in without a browser, the scan may miss the pages behind the login, and whisker says so.
- **Who found it**: vulnerabilities of a target say if they were found without signing in or as which test user, so what only an administrator can see is easy to spot. The findings lists have a filter for it, and another one for the scan mode.

### Changed
- **License**: whisker is now under the GNU Affero General Public License, version 3 (`AGPL-3.0-only`), instead of MIT. Running it as it is asks nothing new of you. If you distribute it, or let other people use a version that you changed over a network, you have to offer them its source code under the same license. Versions 0.1 to 0.3 stay under MIT.
- The counts of Open by scan mode open the findings of that mode, and one found in two modes counts in both.
- The api reads `ZAP_TIMEOUT` too, to warn about sessions that end before the scan does. `docker-compose.yml` already passes it: only a deployment with its own Compose file and another value has to add it.
- The worker needs `SECRETS_ENCRYPTION_KEY` too, and does not start without it. `docker-compose.yml` already passes it: only a deployment with its own Compose file has to add it.

### Fixed
- A black box scan could fail with a tool error on a busy computer, because whisker thought that ZAP's browser had finished when it had not started yet.

### Known limitations
- A login with a CAPTCHA, a code by SMS or email, push approval or a passkey cannot be automated. Sign in by hand and paste the token or cookie, which whisker cannot renew.
- Gray box scans do not check yet whether a user can see the data of another one. That arrives in 0.7.
- ZAP follows links, forms and buttons. What nothing links to, or needs several steps with the right data, may be missed.
- An application can lose the session and answer as if nothing had happened. whisker finds out in its next check, up to 15 seconds later, and says for how long some pages may have been tested without it.
- A full scan acts as the test user, and can change or delete whatever that account can. Use accounts made for testing, in an environment for testing.
- The limitations of 0.3.0 about WebSocket, applications that only listen on `127.0.0.1` and vulnerabilities solved by refusing access still apply, and so do those of 0.2.0 about dependencies, prebuilt images and the vulnerability database.

## [0.3.0] - 2026-12-25

whisker now tests running applications too: declare a target with its scope and authorisation, and scan it with OWASP ZAP without touching anything else. Scans that sign in to the application start in 0.4 of the [roadmap](docs/roadmap.md).

**Upgrading from 0.2.0**: back up your database, get the new version, run `make up` and reload any open whisker tab. There are no settings you have to change; those of ZAP are `ZAP_*` in `.env.example`. The first start builds a new image of about 2 GB, and each black box scan needs 4 GB of free memory while it runs. There is no way back to 0.2.0 without the backup.

### Added
- **Targets**: a new tab in each project for the running applications to test. Each target has its own scope: hosts, allowed and excluded paths, and requests per second. Managers record who authorised testing it, and a wider scope ends that authorisation.
- **Black box scans** of a target with OWASP ZAP, from New scan or the API. A passive scan crawls the application and analyses its responses. A full one also attacks it, and needs a confirmation because it can change its data. The page of the scan shows what ZAP is doing, the scope it used and the requests that were blocked for being outside it. If the start URL only answers with errors, for example because a firewall refuses whisker, it warns that the scan may have missed flaws.
- **What black box scans find** are vulnerabilities like the others, with the affected URLs, the request with its parameter highlighted, and the response. Dashboard and Overview count what is open by scan mode, and the lists of scans can be filtered by it.
- **Private addresses**: whisker looks up the hosts of a target when it is saved. Admins approve each private address in Users › Private addresses, and see how many wait in the sidebar and on the Dashboard. An admin who saves a target can approve its addresses there. Cloud metadata and whisker's own addresses are never allowed.
- **`localhost` in targets** means the computer where whisker runs, so you can add an application of your own computer. An admin approves it like a private address.
- A new service, **`scope-gateway`**, the only way out for scans of running applications. It lets each scan reach the scope of its target and nothing else, and looks up the hosts of targets, so it needs to reach your DNS server. It can use up to 256 MB of memory and 1 CPU.
- **Lines of code around a finding**: the page of a code finding shows the 5 lines before and after the matched ones, which are still the only ones highlighted. A line where the same scan found a secret is hidden. Findings you already have show them after the next scan of their project.

### Changed
- What is **new** in a project's code refers to its newest finished code scan, and in a target, to the newest finished scan of that target.

### Fixed
- The menu of a row (•••) in Users and Members is no longer cut by its table.

### Known limitations
- Black box scans do not sign in, so they only see what anyone can. WebSocket is blocked.
- An application that only listens on `127.0.0.1` cannot be reached from whisker's containers. The [README](README.md#scanning-an-application-on-your-own-computer) says what to do.
- A vulnerability that is solved by refusing access to its page stays open until someone marks it as fixed: a refused page tells whisker nothing.
- In the requests and responses of a finding, whisker hides cookies and the `Authorization` and `Proxy-Authorization` headers. Credentials anywhere else, such as in a body or in `X-Api-Key`, can be read by the members of the project.
- The limitations of 0.2.0 about dependencies, prebuilt images and the vulnerability database still apply.

## [0.2.0] - 2026-12-23

Findings become vulnerabilities you can work on: whisker follows each one across scans, and you triage it, correct its score and see the whole picture on a dashboard. Scans of running applications (DAST) start in 0.3 of the [roadmap](docs/roadmap.md).

**Upgrading from 0.1.0**: back up your database, get the new version and run `make up`. Existing findings are grouped on the first start, and there are no settings to change. There is no way back to 0.1.0 without the backup.

### Added
- **Search and filters** in a project's findings: search by title, path, rule, package or CVE, and filter by severity, status, category, tool, CWE, OWASP, CVSS, scan or what is new. Most filters take several values at once, such as SAST and Secrets without SCA. A summary counts each severity, and the address of the page keeps the filters so you can share it.
- **Findings page** in the sidebar, with the vulnerabilities of all your projects, the same search and filters, and a filter by project. Archived projects show only when you choose them.
- **Vulnerabilities**: findings of the same issue are grouped across scans. The Findings tab lists what is open in the project, marks what the newest scan found for the first time as new, and still shows the results of any single scan. All the CVEs of a package are one entry, each with its score and fixed version.
- An issue that a later scan no longer finds becomes fixed on its own, and open again if it comes back. Its page shows the scans that found it.
- **Triage**: Managers, Analysts and admins can mark a vulnerability as open, confirmed, false positive, accepted risk or fixed on its page, and comment on it. Later scans keep the decision, and each vulnerability shows its history. The lists show open and confirmed ones by default.
- **Report texts**: edit the title, description, impact, remediation and reproduction steps of a vulnerability on its page. Later scans never change an edited text, the search finds both the new and the original title, and the tool's text can be restored.
- **Attack patterns**: a finding's page shows the CAPEC attack patterns MITRE relates to its CWEs, and the names of the CWEs.
- **CVSS adjustments**: Managers, Analysts and admins can change the CVSS vector of a vulnerability on its page, with a justification, and restore the original. Lists, filters and counts use the adjusted score and mark it "adj.". Later scans keep it, unless one finds a new CVE in the package.
- **Dashboard**, now the home page: the open vulnerabilities of all your projects by severity, OWASP category and tool, all of them by status, the newest scans, and the projects scanned last. Each count opens the list of what it counts. A project has the same in its new **Overview** tab.
- **Scans page** in the sidebar, with the scans of all your projects. Filter them by project, status and who launched them; a project's Scans tab has the same filters. The address of the page keeps them.
- The **version** of whisker is next to its name in the sidebar.

### Changed
- A project's open findings count its open and confirmed vulnerabilities, not everything its newest scan reported.
- Existing findings are grouped when you upgrade. Links to the page of a single finding stop working.
- The API lists `/projects/{id}/vulnerabilities`, which replace the findings of a scan (`/scans/{id}/findings`) and `/findings/{id}`. `open_findings` no longer has a scan.
- Scans of the same project take turns: a tool starts on a scan once it has finished the project's older ones. Scans of different projects still run at the same time.

### Fixed
- Changing your password from Account now says it worked. Password managers can also tell which account the new password belongs to.

### Known limitations
- Dependencies are only found when their exact versions are written down: a `package.json` without a lockfile gives no results. Maven dependencies that need the network to be resolved are missed, and a lockfile Trivy cannot read is skipped without a warning.
- There are no prebuilt images: `make up` builds them on your machine.
- The vulnerability database takes about 2 GB of disk, twice that while it is being replaced, and needs 4 GB free to download.

## [0.1.0] - 2026-12-22

First release. whisker scans the source code of a web application and shows every finding in one place. Scans of running applications (DAST) are not included yet: they start in 0.3 of the [roadmap](docs/roadmap.md).

### Added
- **Code scans**: upload a `.zip` or `.tar.gz` and scan it with up to three tools. Launch, follow, cancel and review past scans of each project.
  - **Opengrep**: code analysis with whisker's own generic rules for JavaScript/TypeScript, Python, Java, PHP and Go.
  - **Trivy, dependencies**: known vulnerabilities in lockfiles and manifests, development dependencies included.
  - **Trivy, secrets**: hard-coded credentials. The secret itself is never stored, logged or shown.
- **Findings**: one list for all tools, most severe first, with a page for each finding. Each one has its CWE, OWASP Top 10:2025 category, confidence, and CVSS 3.1 and 4.0 scores. A score that its source did not publish is marked as estimated.
- **Projects** with Manager, Analyst and Viewer roles, a choice of CVSS version, and archiving.
- **Accounts**: local users, two-factor authentication (required for admins), account lockout, user administration and an audit log.
- **Isolation**: archives are extracted and scanned in containers with no network, no privileges and a read-only file system. Uploaded code is never executed, and it is deleted after a configurable number of days.
- **Offline vulnerability database**: a separate service downloads it and keeps it up to date, so dependency scans run without internet access.
- Dark and light themes.

### Known limitations
- Findings cannot be searched, filtered or grouped yet, and each vulnerability of a package is its own finding. An old lockfile can produce a long list. Planned for 0.2, with triage.
- Dependencies are only found when their exact versions are written down: a `package.json` without a lockfile gives no results. Maven dependencies that need the network to be resolved are missed, and a lockfile Trivy cannot read is skipped without a warning.
- There are no prebuilt images: `make up` builds them on your machine.
- The vulnerability database takes about 2 GB of disk, twice that while it is being replaced, and needs 4 GB free to download.

[Unreleased]: https://github.com/jtravesi/whisker/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/jtravesi/whisker/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/jtravesi/whisker/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/jtravesi/whisker/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/jtravesi/whisker/releases/tag/v0.1.0
