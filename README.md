<!--
SPDX-FileCopyrightText: 2025 SUSE LLC

SPDX-License-Identifier: Apache-2.0
-->

[![REUSE status](https://api.reuse.software/badge/git.fsfe.org/reuse/api)](https://api.reuse.software/info/git.fsfe.org/reuse/api)

These are tools used to help Uyuni release engineers package and submit the various projects.
These used to be in the `uyuni` repository and have been extracted to be used for other repositories.

# Dependencies

- `tito` from [systemsmanagement:Uyuni:Utils](https://build.opensuse.org/project/show/systemsmanagement:Uyuni:Utils)

# Existing tools

## mkchlog

This tool creates a changelog entry that can be later on tagged with tito.

~~~
Usage: mkchlog [OPTIONS] [MESSAGE]

When called from a subdirectory of any Uyuni package, create a changelog file in
the following format:

    <package_name>.changes.<username>.<feature_name>

If not explicitly specified, fetch username and feature_name from git email's
username part and the current branch name.

With no MESSAGE, open a text editor for manual input.
The default editor can be specified by setting the EDITOR environment variable.

  -f, --feature         set the feature name to use as a filename part
  -u, --username        set the username to use as a filename part
  -r, --remove          remove existing changelog file
  -c, --commit          do a git commit with MESSAGE as the commit message
  -n, --no-wrap         do not wrap automatically the message at 67 characters
  -h, --help            display this help and exit
~~~

## build-packages-for-obs and push-packages-to-obs

The script `build-packages-for-obs` is used together with `push-packages-to-obs` for building a source from git and pushing it to a project on the Open Build Service and build it there.

A comprehensive how-to is available at the following wiki page [Building-an-RPM-or-images-in-an-OBS-branch](https://github.com/uyuni-project/uyuni/wiki/Building-an-RPM-or-images-in-an-OBS-branch)

## codeowners-sync.sh

This script is used to sync the CODEOWNERS file from Uyuni to downstream Spacewalk repository.

### Usage

1. Review the substitution rules defined with the `SUBSTITUTION_COMMANDS` variable in `codeowners.sync.sh`.
2. Run the script from the Uyuni repository root directory.
3. Move the generated CODEOWNERS_spacewalk_temp file to the Spacewalk repository and replace with the original.


## push-images-to-git and push-packages-to-git

These scripts push package or image sources prepared with `build-packages-for-obs` into git (src.opensuse.org or src.suse.de) which act as source storage for the Open Build Service.


## push-to-obs.sh

The script `push-to-obs.sh` run a container to push SUSE Multi-Linux Manager/Uyuni packages to IBS/OBS and git.

Internally it uses build-packages-for-obs, push-packages-to-obs, push-images-to-git and push-packages-to-git to perform the final tasks.


## check-obs-project-status

The script `check-obs-project-status` is used to verify that all packages, products, containers and images are successfully building in the given projects.
By default it check Uyuni repositories in build.opensuse.org

The following environment variables can be set to configure the behavior:
~~~
OSCAPI       (Default: https://api.opensuse.org)
OSCCNF       (Default: $HOME/.oscrc)
OBS_PRJS_URL (Default: https://build.opensuse.org/project/show)
OBS_PROJS    The projects to check. Seperated by space.
             (Default: systemsmanagement:Uyuni:Master systemsmanagement:Uyuni:Master:Other ...)
~~~

## find_labels.py

This script searches an Open Build Service (OBS) project to find all packages that have a specific label assigned to them.

Since OBS does not natively expose package labels to its XPath search API, this script works around the limitation by discovering packages using `osc ls` and then individually querying the `/labels` API endpoint for each package.

**Note on scmsync:** Projects managed entirely via Git (`scmsync`) currently suffer from an OBS backend bug where virtual packages are not fully represented in the database, causing label lookups to fail. The script detects these projects and exits early to save time, but this safety check can be bypassed with the `--force` flag.

### Usage

~~~
Usage: find_labels.py [-h] -p PROJECT -l LABEL [-a API_URL] [-v] [-f]

Examples:
  # Basic search on the default OBS instance
  find_labels.py -p systemsmanagement:Uyuni:Utils -l deleteme

  # Search on a specific OBS instance (e.g., SUSE internal) with verbose output
  find_labels.py -p Devel:Galaxy:Manager:5.2 -l deleteme -a https://api.suse.de -v
~~~

## obs_subproject_creator.py

The script  `obs_subproject_creator.py` is used for generating an OBS/IBS subproject.

This script is an interactive command-line utility designed to streamline the creation of new
subprojects within the Open Build Service (OBS). It communicates with the OBS API endpoints
by leveraging the official **'osc' command** for all authenticated network operations.

Key Features:

- Secure and native authentication: Relies entirely on the system's 'osc' configuration.
- Intelligent Defaults: Suggests API URLs (e.g., api.opensuse.org) and template projects based on the target API endpoint.
- Input Validation: Strictly validates Project names, User IDs, and Group IDs against the API before proceeding.
- Template Merging: Supports cloning meta-data from a project template, allowing the user to selectively import Roles, Repositories, Release Targets, and Build Tags.
- Dynamic Repositories: Enables defining multi-path repositories and automatically discovers the available architecture list from the specified source repository/path.
- Consolidated Role Input: Streamlines the process of assigning multiple roles (Maintainer/Reviewer) to users or groups.
- Post-Creation Action: Offers to execute 'osc browse' to immediately open the newly created project in the web browser.

## obs_setup_special_projects.py

This script automates the maintenance and protection of special Open Build Service (OBS) subprojects (such as Uyuni Snapshot releases). It leverages the official `osc` client for authenticated API calls and metadata updates.

Key Features:
- **Delete Request Cleanup:** Automatically searches for and declines open (`new` or `review`) delete requests targeting the matched subprojects.
- **Role Management:** Ensures the specified group (default: `uyuni-maintainers`) is assigned as both `maintainer` and `reviewer` in the project `_meta`.
- **Request Rejection Policy:** Configures the `OBS:RejectRequests` project attribute with a custom explanatory message followed by `delete` and `submit` actions.
- **Safe Lock Handling:** Detects locked projects and skips them by default. When `--unlock` is passed, it verifies that `<build><disable/></build>` is present in the project metadata before temporarily unlocking, applying changes, and re-locking. Optionally locks unlocked build-disabled projects via `--lock`.
- **Logging & Summary:** Outputs clean console progress while saving timestamped execution details to `obs_setup_special_projects_<timestamp>.log`, concluding with an overview of declined requests and skipped projects.

### Usage

~~~
usage: obs_setup_special_projects.py [-h] [-A APIURL] [-p BASE_PROJECT]
                                     [-g GROUP] [--decline-msg DECLINE_MSG]
                                     [--reject-text REJECT_TEXT]
                                     [--log-file LOG_FILE] [--unlock] [--lock]
                                     [--lock-msg LOCK_MSG]
                                     [--unlock-msg UNLOCK_MSG]

Automate OBS project cleanup: declines delete requests, assigns group roles,
and sets RejectRequests attributes.

optional arguments:
  -h, --help            show this help message and exit
  -A APIURL, --apiurl APIURL
                        OBS API URL (default: https://api.opensuse.org)
  -p BASE_PROJECT, --base-project BASE_PROJECT
                        Base project name to search for subprojects (default: systemsmanagement:Uyuni:Snapshots:)
  -g GROUP, --group GROUP
                        Group ID to add as maintainer and reviewer (default: uyuni-maintainers)
  --decline-msg DECLINE_MSG
                        Message to use when declining delete requests
  --reject-text REJECT_TEXT
                        Text for the OBS:RejectRequests attribute
  --log-file LOG_FILE   Path to the log file (default:
                        obs_setup_special_projects_<timestamp>.log)
  --unlock              Attempt to safely unlock and process locked projects
                        (only if build is disabled)
  --lock                Lock the project after all operations are complete (only if build is disabled)
  --lock-msg LOCK_MSG   Comment passed when locking a project
  --unlock-msg UNLOCK_MSG
                        Comment passed when unlocking a project

Examples:
  # Run against all Uyuni Snapshot subprojects (skips locked projects)
  obs_setup_special_projects.py

  # Target a specific subproject and safely unlock/re-lock it if build-disabled
  obs_setup_special_projects.py -p systemsmanagement:Uyuni:Snapshots:2026.08 --unlock

  # Process a project and lock it afterwards (only if builds are disabled)
  obs_setup_special_projects.py -p systemsmanagement:Uyuni:Snapshots:2026.10 --lock
~~~

## compare-uyuni-repos.sh

This script is handful for checking the "release-version" of the packages that we have in our "Master" repositories and compare them with their "Stable" counterparts to verify that packages in "Master" have always an equal or higher "version-release" number than what it has been already released in "Stable" repositories, ensuring it is safe to release the packages in "Master".

~~~
Usage: compare-uyuni-repos.sh <master_repo_url>

# Example:
# compare_uyuni_repos.sh https://download.opensuse.org/repositories/systemsmanagement:/Uyuni:/Master:/SLE15-Uyuni-Client-Tools/SLE_15/
~~~

## process_trackers_release_notes.py

This script processes text files containing CVE references and SUSE Bugzilla/FATE IDs, standardizing them into a clean, uniform AsciiDoc list format suitable for release notes.

It queries the SUSE Bugzilla REST API to fetch missing Bug IDs for given CVEs, and performs reverse-lookups to find missing CVEs for given Bug IDs. It requires the `requests` and `keyring` python libraries to run.

Key Features:
- **AsciiDoc Formatting:** Validates SUSE CVE URLs (checking for 404s) and applies proper AsciiDoc links. Formats `fate#` and groups multiple trailing Bugzilla references into a single block.
- **Tracker Normalization:** Automatically converts `boo#` and `bnc#` to `bsc#`.
- **Deduplication:** Automatically drops identical entries to keep the list clean.
- **Secure Credentials:** Prompts for your SUSE Bugzilla API token on first run and securely stores it in the system keyring.
- **Tracker Summary:** Always generates a final wrapped summary block of all CVEs and bugs at the bottom of the output.

### Usage

~~~
Usage: process_trackers_release_notes.py [-h] [-o OUTPUT] [-t TOKEN] [-b] input_file

Examples:
  # Process a list of CVEs and generate 'input_with_bsc.txt' in the same directory
  process_trackers_release_notes.py input.txt

  # Save to a specific output file
  process_trackers_release_notes.py input.txt -o /path/to/formatted_notes.txt

  # Tracker Summary Mode: Extract only the wrapped bug/CVE/FATE tracker summary, skipping the formatted text
  process_trackers_release_notes.py input.txt -b
~~~

## uyuni_obs_diff.py

Compares two OBS/IBS projects for Uyuni and SUSE Multi-Linux Manager (MLM) release and patch notes automation, outputting raw JSON, Markdown, and an editorial AsciiDoc (`.adoc`) draft.

Delegates all OBS/IBS API calls to `osc -A <api_url> api ...` using the agent's configured `osc` setup, with atomic disk caching and per-binary `flock` guards.

Key Features:
- **Direct Source Diffs:** Compares `verifymd5` hashes and extracts added `.changes` / `debian.changelog` lines, matching trackers dynamically from `/issue_trackers/` (with `CVE#` -> `CVE-` audit findings).
- **Container SPDX SBOM Diffs:** Downloads cached or refreshed `*.spdx.json(.gz)` SBOMs (including asymmetric `base:target` repo pairs such as `containerfile:images`), groups by scope (`Server`, `Proxy`, `Server & Proxy`, `Monitoring / Other`), maps subpackages to parent SRPMs via `disturl`/`purl`, classifies transitions (`version`/`checkin`/`rebuild`), and flags downgrades.
- **Client Tools & Debian/Ubuntu Coverage:** Supports RPM-only/non-container projects (`--container-repo none`) and optional `.deb` binary diffs (`--include-deb`).
- **Cross-Architecture Drift:** Emits per-architecture JSON reports and a Markdown container-presence divergence summary when multiple `--arches` are passed.
- **Deduplicated AsciiDoc Drafts:** Generates CVE highlights, cross-section deduplication, `-aggregate` omission, and link hygiene, plus non-publishing reviewer follow-up comments.

### Usage

~~~
uyuni_obs_diff.py [-h] [--base-project BASE_PROJECT] [--target-project TARGET_PROJECT] [--api-url API_URL] [--oscrc OSCRC] [--container-repo CONTAINER_REPO] [--container-repo-candidates CONTAINER_REPO_CANDIDATES] [--build-repo BUILD_REPO]
                         [--build-repo-priority BUILD_REPO_PRIORITY] [--build-repo-fallback BUILD_REPO_FALLBACK] [--non-rpm-repos NON_RPM_REPOS] [--include-deb] [--arches ARCHES] [--container-filter CONTAINER_FILTER] [--include-internal-issues] [--show-base-only]
                         [--workers WORKERS] [--request-delay REQUEST_DELAY] [--cache-root CACHE_ROOT] [--cache-ttl CACHE_TTL] [--meta-cache-ttl META_CACHE_TTL] [--tracker-cache-ttl TRACKER_CACHE_TTL] [--refresh-cache] [--output-dir OUTPUT_DIR] [--run-id RUN_ID]
                         [--release-title RELEASE_TITLE] [--base-version BASE_VERSION] [--target-version TARGET_VERSION] [--release-intro RELEASE_INTRO] [--update-note UPDATE_NOTE] [--section-title SECTION_TITLE] [--section-lead SECTION_LEAD]
                         [--cve-min-year CVE_MIN_YEAR]

Compare two OBS/IBS projects for Uyuni and SUSE Multi-Linux Manager (MLM)
release notes automation. Outputs raw JSON, Markdown, and an editorial
AsciiDoc (.adoc) draft covering container SPDX diffs, direct source/RPM
changes, and optional Debian/Ubuntu .deb binary diffs.

options:
  -h, --help            show this help message and exit

Projects & OBS/IBS connection:
  --base-project BASE_PROJECT
                        Baseline OBS/IBS project name (default: systemsmanagement:Uyuni:Stable).
  --target-project TARGET_PROJECT
                        Target OBS/IBS project name to compare against base (default: systemsmanagement:Uyuni:Master).
  --api-url API_URL     OBS/IBS API URL passed to osc (default: $OBS_API_URL or https://api.opensuse.org).
  --oscrc OSCRC         Path to osc config file (default: $OSC_CONFIG or osc's standard config).

Repositories & artifact modes:
  --container-repo CONTAINER_REPO
                        Container SPDX repo(s): 'auto', comma-separated names, 'base:target' pair, or 'none' (default: auto).
  --container-repo-candidates CONTAINER_REPO_CANDIDATES
                        Candidate container repo names probed in 'auto' mode (default: containerfile,containers).
  --build-repo BUILD_REPO
                        Build/package repo(s) for RPM/client-tool diffs: 'auto', comma-separated names, or 'none' (default: auto).
  --build-repo-priority BUILD_REPO_PRIORITY
                        Repo name prefixes preferred when --build-repo=auto (default: openSUSE_Leap_16,SLE_15_SP7,SUSE_SLES-15-SP7,openSUSE_Tumbleweed,standard).
  --build-repo-fallback BUILD_REPO_FALLBACK
                        Fallback repos if no shared/OS-matched repo is found (default: openSUSE_Leap_16.0,openSUSE_Tumbleweed).
  --non-rpm-repos NON_RPM_REPOS
                        Repo names excluded from default RPM repo selection (default: containerfile,containers,containerkiwi,images,product,charts).
  --include-deb         Compare .deb binary versions across shared repos/archs (slow on RPM-only projects).
  --arches ARCHES       Comma-separated architectures to inspect (default: x86_64).
  --container-filter CONTAINER_FILTER
                        Regex filter applied to container/SPDX package names.

Diffing, trackers & cache:
  --include-internal-issues
                        Include internal OBS issue trackers (e.g., ijsc, iptf) in report metadata.
  --show-base-only      Include base-only (unbranched/removed) source packages in Markdown output.
  --workers WORKERS     Thread pool size for osc API fetches (default: 4).
  --request-delay REQUEST_DELAY
                        Sleep seconds before uncached osc API calls to reduce throttling (default: 0.05).
  --cache-root CACHE_ROOT
                        Directory for cached API responses, trackers, _meta, and binaries (default: $WORKSPACE/.cache/uyuni_obs_diff).
  --cache-ttl CACHE_TTL
                        TTL in seconds for cached API payloads (default: 900).
  --meta-cache-ttl META_CACHE_TTL
                        TTL in seconds for cached project _meta repo/arch listings (default: 3600).
  --tracker-cache-ttl TRACKER_CACHE_TTL
                        TTL in seconds for cached /issue_trackers/ XML (default: 86400).
  --refresh-cache       Bypass cache reads and re-fetch fresh data from OBS/IBS.

Output & AsciiDoc (.adoc) copy:
  --output-dir OUTPUT_DIR
                        Directory for .json, .md, and .adoc outputs (default: ./reports).
  --run-id RUN_ID       Optional suffix appended to output filenames (default: $BUILD_TAG).
  --release-title RELEASE_TITLE
                        Heading text for the .adoc draft (default: Security and dependency update).
  --base-version BASE_VERSION
                        Display base version for .adoc copy (falls back to --base-project).
  --target-version TARGET_VERSION
                        Display target version for .adoc copy (falls back to --target-project).
  --release-intro RELEASE_INTRO
                        Override the .adoc intro paragraph (supports {base_version}, {target_version}, {version_span}, {arch}).
  --update-note UPDATE_NOTE
                        Optional update/pull instruction paragraph inserted after the .adoc intro.
  --section-title SECTION_TITLE
                        Subheading for the main updates section in .adoc (default: Container and Runtime Dependency Updates).
  --section-lead SECTION_LEAD
                        Override the lead-in sentence above the .adoc package bullets.
  --cve-min-year CVE_MIN_YEAR
                        Minimum CVE year included in .adoc Security and CVE Highlights (0 to disable, default: 2025).

Examples:
  # MLM 5.2 Update vs CR:ToTest (asymmetric container/images repos, fresh IBS fetch)
  ./uyuni_obs_diff.py \
    --base-project SUSE:SLE-15-SP7:Update:Products:MultiLinuxManager52:Update \
    --target-project SUSE:SLE-15-SP7:Update:Products:MultiLinuxManager52:Update:CR:ToTest \
    --api-url https://api.suse.de --container-repo containerfile:images \
    --include-internal-issues --refresh-cache --workers 2 --request-delay 0.25 \
    --base-version Update --target-version CR:ToTest --run-id mlm52-cr-totest

  # SLE15 Uyuni Client Tools (RPM/client-tools only, skip container SPDX probing)
  ./uyuni_obs_diff.py \
    --base-project systemsmanagement:Uyuni:Stable:SLE15-Uyuni-Client-Tools \
    --target-project systemsmanagement:Uyuni:Master:SLE15-Uyuni-Client-Tools \
    --container-repo none --build-repo auto --include-internal-issues \
    --base-version Stable --target-version Master --run-id uyuni-sle15-client-tools

  # Uyuni Stable vs Master (shared containerfile/SPDX + direct sources)
  ./uyuni_obs_diff.py \
    --base-project systemsmanagement:Uyuni:Stable \
    --target-project systemsmanagement:Uyuni:Master \
    --container-repo auto --include-internal-issues \
    --base-version Stable --target-version Master --run-id uyuni-stable-master

AsciiDoc copy placeholders: {base_version}, {target_version}, {version_span}, {arch}
~~~
