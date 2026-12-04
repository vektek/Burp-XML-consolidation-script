# Burp-XML-consolidation-script
# burp_consolidate

Consolidate Burp Suite XML findings into **one reportable vulnerability per issue type**, then export the result as a consolidated Burp-style XML file and/or SaltMiner engagement JSON.

This is consolidation, not simple deduplication. For each issue type, one original Burp finding (the **canonical** finding) is kept exactly as Burp exported it: title, description, remediation, severity, confidence, issue detail, evidence extracts, and every HTTP request/response. Every other occurrence of that issue type is folded into the canonical finding as affected URLs, insertion points, serial numbers, and per-occurrence severity and confidence, so nothing is thrown away and every value can be traced back to its original Burp record.

```
30 original Burp findings  ──►  13 consolidated findings
  Frameable response x5    ──►  1 finding, 5 affected URLs, 5 serial numbers
  Cacheable HTTPS x5       ──►  1 finding, 5 affected URLs, 5 serial numbers
  ...
```

---

## Contents

- [Requirements](#requirements)
- [Quick start](#quick-start)
- [How consolidation works](#how-consolidation-works)
- [Choosing the canonical finding](#choosing-the-canonical-finding)
- [Output: consolidated XML](#output-consolidated-xml)
- [Output: SaltMiner JSON](#output-saltminer-json)
- [Command-line reference](#command-line-reference)
- [Examples](#examples)
- [Exporting from Burp](#exporting-from-burp)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)
- [Repository hygiene](#repository-hygiene)

---

## Requirements

- Python 3.8 or later
- Nothing else: the script uses only the Python standard library.

```bash
git clone <this-repo>
cd burp_consolidate
python3 burp_consolidate.py --version
```

---

## Quick start

```bash
# 1. Check what Burp supplied and how findings will group
python3 burp_consolidate.py scan.xml --audit
python3 burp_consolidate.py scan.xml --list

# 2. Write both outputs
python3 burp_consolidate.py scan.xml \
  --xml-out scan-consolidated.xml \
  --json-out scan-saltminer.json \
  --app-version 1.0 \
  --asset-name "Client Web App" \
  --missing-text
```

A summary is printed to stderr:

```
[ok] consolidated XML -> scan-consolidated.xml
[ok] SaltMiner JSON (13 issues) -> scan-saltminer.json
[summary] 30 original findings -> 13 consolidated (method: best-evidence, group-by: type)
  High        Cross-site scripting (reflected)             x1   urls=1   canonical=211891667569159168
  Medium      TLS certificate                              x1   urls=1   canonical=207231120452747264
  Low         Strict transport security not enforced       x1   urls=1   canonical=4242833095139566592
  Information Cacheable HTTPS response                     x5   urls=5   canonical=6744343088767830016
  Information Frameable response (potential Clickjacking)  x5   urls=5   canonical=4026072829458840576
  ...
```

---

## How consolidation works

### Grouping

Findings are grouped by **Burp issue type** (the numeric `<type>` id).

| Situation | Grouping |
|---|---|
| Normal Burp issues | One group per issue type |
| `--group-by type-host` | One group per issue type **per host** (useful for multi-host scans) |
| Extension-generated issues (type `134217728`) | Grouped by type **and name**, because Burp gives every extension issue the same type id |
| Findings marked "False positive" in Burp | Skipped by default. With `--include-false-positives` they form their own group and are never merged into a real finding |

### Consolidation rules

| Field | Behavior |
|---|---|
| Finding title | Preserved from the canonical finding |
| Burp issue type | Primary grouping key |
| Description (`issueBackground`) | Preserved from the canonical finding |
| Remediation (`remediationBackground`) | Preserved from the canonical finding |
| Severity | Canonical severity preserved; highest severity across all occurrences tracked separately |
| Confidence | Every occurrence's confidence preserved individually |
| Proof of concept | All proofs from the canonical finding preserved |
| HTTP requests | Canonical requests preserved in full |
| HTTP responses | Canonical responses preserved in full |
| Evidence extracts (`issueDetailItems`) | Canonical extracts preserved; all unique extracts across occurrences merged, each traced to its serial number |
| Affected URLs | All unique URLs appended |
| Affected parameters | All unique insertion points appended (from Burp's `location`, e.g. `[query parameter]`, `[Referer HTTP header]`, `[session cookie]`) |
| CWE / CAPEC / CVE references | Preserved and merged (unique) |
| Additional evidence | Distinct evidence from other occurrences is referenced by serial number (default) or embedded in full (`--retain-evidence`) |
| Occurrence count | Total number of original findings recorded |
| Burp serial numbers | Every serial number preserved for traceability |

### Fields missing from the canonical finding

If the canonical finding lacks a background field that another occurrence of the same issue type has (`issueBackground`, `remediationBackground`, `remediationDetail`, `references`, `vulnerabilityClassifications`), the value is taken from that occurrence:

- **XML:** the canonical `<issue>` is left untouched; the value is added under `<consolidation><inheritedFields>` with its `sourceSerialNumber`.
- **JSON:** the value is used in the matching SaltMiner field.

### Distinct vs. duplicate evidence

Each occurrence's instance-specific content (issue detail, remediation detail, evidence extracts, requests/responses, Collaborator / DOM / static-analysis evidence) is fingerprinted. Occurrences whose evidence is identical to one already kept are marked `duplicate` with a `sameAs` serial. Distinct evidence is either:

- **referenced** (default): small, readable items are kept (issue detail, remediation detail, a one-line summary of DOM/static/Collaborator evidence) and full request/response pairs are referenced by serial number; or
- **retained** (`--retain-evidence`): all evidence elements are copied in full.

---

## Choosing the canonical finding

Set with `--select-method`:

| Method | Behavior | Tie-break |
|---|---|---|
| `first` | First occurrence in the Burp file | — |
| `highest-confidence` | Certain > Firm > Tentative | best evidence, then first |
| `best-evidence` *(default)* | Most complete supporting evidence | confidence, then first |
| `manual` | The serial number(s) you supply with `--serial` | Issue types with no `--serial` use `--manual-fallback` (default `best-evidence`) |

**Evidence score** (used by `best-evidence`, shown by `--list`):

| Evidence | Points |
|---|---|
| Request present (per request/response pair) | 3 |
| Response present (per request/response pair) | 3 |
| Collaborator or Infiltrator interaction (each) | 6 |
| Static analysis or prototype pollution (each) | 4 |
| DOM (dynamic) analysis (each) | 4, plus 3 if it has a PoC |
| Issue detail present | 2 |
| Each evidence extract | 1 |
| Remediation detail present | 1 |

### Manual selection workflow

```bash
# 1. List groups; '*' marks the current canonical choice
python3 burp_consolidate.py scan.xml --list
```

```
[Information] Email addresses disclosed  (type 6291968, 3 occurrence(s); canonical 2903499643421641728 via best-evidence)
     7143003186816582656  Information Certain   evidence=9   https://example.com/swagger/properties.json
  *  2903499643421641728  Information Certain   evidence=12  https://example.com/swagger/swagger-ui-bundle.js
     2773581343370195968  Information Certain   evidence=10  https://example.com/swagger/swagger-ui-standalone-preset.js
```

```bash
# 2. Pick the serials you want as canonical (repeat --serial or comma-separate)
python3 burp_consolidate.py scan.xml --select-method manual \
  --serial 7143003186816582656 \
  --serial 8329057268273635328,8886672941516728320 \
  --xml-out scan-consolidated.xml --json-out scan-saltminer.json
```

Unknown serial numbers produce a warning; issue types without a supplied serial fall back to `--manual-fallback`, and the XML/JSON records that (`manual (no serial supplied; fell back to best-evidence)`).

---

## Output: consolidated XML

`--xml-out PATH`

- Root `<issues>` keeps Burp's `burpVersion` and `exportTime`, and adds `consolidated="true"`, `originalIssueCount`, `consolidatedIssueCount`, `selectionMethod` and `groupBy`.
- Each `<issue>` is the canonical Burp finding, **copied exactly as exported**, with one extra child, `<consolidation>`, at the end.
- Request/response bodies are written as CDATA, like Burp's own export.
- Output is XML 1.0 (Burp declares 1.1); no DOCTYPE is written.

Example `<consolidation>` block (abridged):

```xml
<consolidation toolVersion="1.2.0">
  <groupingKey>5245344</groupingKey>
  <issueType>5245344</issueType>
  <occurrenceCount>5</occurrenceCount>
  <selectionMethod>best-evidence</selectionMethod>
  <canonicalSerialNumber>4026072829458840576</canonicalSerialNumber>
  <canonicalSeverity>Information</canonicalSeverity>
  <highestSeverity serialNumber="4026072829458840576">Information</highestSeverity>
  <canonicalConfidence>Firm</canonicalConfidence>
  <highestConfidence>Firm</highestConfidence>
  <affectedUrls count="5">
    <url>https://example.com/</url>
    <url>https://example.com/bank/main.jsp</url>
    ...
  </affectedUrls>
  <affectedLocations count="5">...</affectedLocations>
  <affectedParameters count="1">
    <parameter url="https://example.com/search.jsp" serialNumber="...">query parameter</parameter>
  </affectedParameters>
  <vulnerabilityClassifications>
    <classification id="CWE-1021" url="https://cwe.mitre.org/data/definitions/1021.html">CWE-1021: Improper Restriction of Rendered UI Layers or Frames</classification>
    <classification id="CAPEC-103" url="https://capec.mitre.org/data/definitions/103.html">CAPEC-103: Clickjacking</classification>
  </vulnerabilityClassifications>
  <references>
    <reference url="https://portswigger.net/web-security/clickjacking">Web Security Academy: Clickjacking</reference>
  </references>
  <inheritedFields note="...">           <!-- only if the canonical finding lacked a field -->
    <remediationBackground sourceSerialNumber="...">...</remediationBackground>
  </inheritedFields>
  <evidenceExtracts count="2">            <!-- only if Burp supplied extracts -->
    <extract serialNumbers="111,222">https://github.com/AppSecDev/AltoroJ/</extract>
  </evidenceExtracts>
  <occurrences>
    <occurrence serialNumber="4026072829458840576" canonical="true" originalIndex="21">
      <url>https://example.com/</url>
      <host>https://example.com</host>
      <path>/</path>
      <location>/</location>
      <ip>203.0.113.10</ip>
      <severity>Information</severity>
      <confidence>Firm</confidence>
      <evidence fingerprint="bdf0809c3976ba47" score="8">requestresponse=1</evidence>
    </occurrence>
    <occurrence serialNumber="7438235338638327808" canonical="false" originalIndex="22">
      ...
      <evidenceStatus note="...">referenced</evidenceStatus>
      <requestResponseReference>1 request/response pair(s) in Burp serial 7438235338638327808</requestResponseReference>
    </occurrence>
  </occurrences>
</consolidation>
```

`evidenceStatus` is one of `referenced`, `retained` (with `--retain-evidence`) or `duplicate` (with a `sameAs` serial).

**Importers that ignore `<consolidation>`:** add `--append-locations-to-detail` to also append an "affected locations" list to the canonical `issueDetail`. This is the only option that changes a canonical field, which is why it's off by default.

---

## Output: SaltMiner JSON

`--json-out PATH`

The output is a JSON array with one `{ "Issue": {...}, "Asset": {...} }` object per consolidated finding, following the SaltMiner engagement template. The script has the template's field layout built in. Pass `--template engagement-template.json` to use your own copy instead; `//` and `/* */` comments in the template are allowed. Fields in your template that the script doesn't set keep their template default values.

### Issue field mapping

| SaltMiner field | Value |
|---|---|
| `AppVersion` | `--app-version` (default `1.0`) |
| `Name` | Burp issue name |
| `Severity` | Highest severity across occurrences (`--json-severity canonical` to use the canonical finding's). Burp `Information` → `Info` |
| `FoundDate` | Burp `exportTime` converted to UTC, format `YYYY-MM-DDTHH:MM:SS.ffffff` (`--found-date` to override) |
| `TestStatus` | `Found` |
| `IsSuppressed` | `true` only for false-positive groups (`--include-false-positives`) |
| `Location` | Canonical URL (host + path) |
| `LocationFull` | Canonical URL + insertion point, e.g. `https://example.com/search.jsp [query parameter]` |
| `ReportId` | `BURP-<type>` (prefix via `--report-id-prefix`); stays the same between runs. Extension issues, `type-host` grouping and false positives get a suffix to keep it unique |
| `Category` | List of CWE ids, e.g. `["CWE-79", "CWE-80"]` (falls back to `["Burp: <name>"]`) |
| `Classification` | All CWE / CAPEC / CVE ids, comma-separated |
| `Description` | `issueBackground`, converted to plain text |
| `Enumeration` | Every affected location (URL + insertion point), one per line |
| `Proof` | Canonical request(s) and response(s) in full, plus any Collaborator, Infiltrator, DOM, static-analysis and prototype-pollution evidence. `--json-all-proofs` adds distinct proofs from other occurrences |
| `TestingInstructions` | Replay instruction for the canonical serial number and method/URL |
| `Details` | Canonical `issueDetail`; all evidence extracts with serial numbers; distinct details from other occurrences; DOM/static/Collaborator summaries from other occurrences; consolidation summary (count, canonical serial, selection method, canonical vs highest severity, every occurrence with severity and confidence) |
| `Recommendation` | `remediationBackground` + every distinct `remediationDetail` (labelled by serial when there is more than one) |
| `References` | Burp references + CWE/CAPEC pages, one per line as `Title - URL` (`--refs-urls-only`, `--no-classification-refs`) |
| `Reference` | Primary CWE URL (else first reference) |
| `Vendor` / `Product` | `PortSwigger` / `Burp Suite Professional` (`--vendor`, `--product`) |
| `Base`, `Environmental`, `Temporal`, `ScoreVersion` | Template defaults: Burp does not produce CVSS scores |
| `Implication` | Empty: Burp has no separate implication field; impact is described in `issueBackground` (Description) |
| `Audited`, `Auditor`, `LastAudit`, `RemovedDate` | Template defaults (SaltMiner workflow fields) |

`Attributes` (all values are strings):

| Key | Example |
|---|---|
| `BurpIssueType` | `5245344` |
| `BurpCanonicalSerial` | `4026072829458840576` |
| `BurpSerialNumbers` | `4026...,7438...,3367...` |
| `OccurrenceCount` | `5` |
| `CanonicalSeverity` / `HighestSeverity` | `Information` / `Medium` |
| `SeverityByOccurrence` | `4026...:Information,7438...:Medium` |
| `CanonicalConfidence` | `Firm` |
| `ConfidenceByOccurrence` | `4026...:Firm,7438...:Tentative` |
| `SelectionMethod` | `best-evidence` |
| `AffectedUrlCount` | `5` |
| `AffectedParameters` | `query parameter,content parameter` |
| `AffectedHosts` / `HostIp` | `https://example.com` / `203.0.113.10` |
| `BurpVersion` / `BurpExportTime` | `2026.11.1` / `Wed Dec 02 17:00:08 CST 2026` |

### Asset field mapping

| SaltMiner field | Value |
|---|---|
| `AppVersion` | `--app-version` |
| `Name` | `--asset-name` (default: scanned hostname) |
| `Description` | `--asset-description` |
| `VersionId` / `Version` | `--asset-version-id` / `--asset-version` (default: `--app-version`) |
| `Host`, `Schema`, `Port`, `Ip` | Parsed from the canonical finding's Burp host, e.g. `example.com`, `https`, `443`, `203.0.113.10` |
| `SourceId` | `--source-id` |

`Name`, `VersionId` and `Version` must all be set for SaltMiner to use this asset instead of its default asset.

### Text formatting

Burp HTML is converted to plain text by default: lists become `- ` bullets, links become `text (URL)`, and `<pre>` code blocks keep their indentation. Use `--keep-html` to send Burp's original HTML instead.

---

## Command-line reference

```
python3 burp_consolidate.py BURP_XML [options]
```

At least one of `--xml-out`, `--json-out`, `--list` or `--audit` is required.

### General

| Option | Default | Description |
|---|---|---|
| `--select-method` | `best-evidence` | `first`, `highest-confidence`, `best-evidence`, `manual` |
| `--serial SERIAL` | | Canonical serial for `manual` (repeatable, or comma-separated) |
| `--manual-fallback` | `best-evidence` | Method for issue types without a `--serial` |
| `--group-by` | `type` | `type` or `type-host` |
| `--sort` | `severity` | `severity` (highest first) or `original` (file order) |
| `--include-false-positives` | off | Keep Burp false positives as separate, suppressed findings |
| `--list` | | Print groups, candidate serials and evidence scores, then exit |
| `--audit` | | Show which background fields Burp supplied per issue type, then exit |
| `--version` | | Print version |

### Consolidated XML

| Option | Default | Description |
|---|---|---|
| `--xml-out PATH` | | Write consolidated XML |
| `--retain-evidence` | off | Copy distinct evidence from other occurrences in full instead of referencing it |
| `--append-locations-to-detail` | off | Also append affected locations to the canonical `issueDetail` |

### SaltMiner JSON

| Option | Default | Description |
|---|---|---|
| `--json-out PATH` | | Write SaltMiner JSON |
| `--template PATH` | built-in | Engagement template (comments allowed) |
| `--app-version` | `1.0` | Issue and Asset `AppVersion` |
| `--asset-name` | hostname | Asset `Name` |
| `--asset-description` | | Asset `Description` |
| `--asset-version` | `--app-version` | Asset `Version` |
| `--asset-version-id` | `--app-version` | Asset `VersionId` |
| `--source-id` | | Asset `SourceId` |
| `--vendor` | `PortSwigger` | Issue `Vendor` |
| `--product` | `Burp Suite Professional` | Issue `Product` |
| `--found-date` | Burp export time (UTC) | `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SS` |
| `--json-severity` | `highest` | `highest` or `canonical` |
| `--report-id-prefix` | `BURP-` | Prefix for `ReportId` |
| `--proof-max-bytes N` | `0` (no limit) | Truncate each response in `Proof` to N bytes, with a note pointing to the Burp serial |
| `--json-all-proofs` | off | Also add distinct request/response evidence from other occurrences to `Proof` |
| `--keep-html` | off | Keep Burp HTML markup in text fields |
| `--refs-urls-only` | off | `References` as bare URLs |
| `--no-classification-refs` | off | Don't add CWE/CAPEC links to `References` |
| `--missing-text` | off | Write an explanatory sentence instead of null when Burp gives no remediation or references for an issue type |

---

## Examples

**Both outputs, default settings**

```bash
python3 burp_consolidate.py scan.xml \
  --xml-out scan-consolidated.xml \
  --json-out scan-saltminer.json \
  --app-version 1.0 --asset-name "Client Web App"
```

**SaltMiner JSON only, using your own template and a fixed asset**

```bash
python3 burp_consolidate.py scan.xml \
  --json-out scan-saltminer.json \
  --template engagement-template.json \
  --app-version 2.3 \
  --asset-name "Client Portal" --asset-version 2.3 --asset-version-id portal-2.3 \
  --source-id ENG-2026-114 --missing-text
```

**Prefer Burp's most confident occurrence and send the canonical severity**

```bash
python3 burp_consolidate.py scan.xml --select-method highest-confidence \
  --json-severity canonical --json-out scan-saltminer.json
```

**Full evidence archive (every distinct proof kept in both outputs)**

```bash
python3 burp_consolidate.py scan.xml \
  --retain-evidence --json-all-proofs \
  --xml-out scan-consolidated-full.xml --json-out scan-saltminer-full.json
```

**Smaller JSON when responses are large**

```bash
python3 burp_consolidate.py scan.xml --json-out scan-saltminer.json --proof-max-bytes 20000
```

**Multi-host scan, one finding per issue type per host**

```bash
python3 burp_consolidate.py scan.xml --group-by type-host \
  --xml-out scan-consolidated.xml --json-out scan-saltminer.json
```

**Consolidated XML for another Burp XML importer**

```bash
python3 burp_consolidate.py scan.xml --append-locations-to-detail --xml-out scan-consolidated.xml
```

**Process a folder of exports**

```bash
for f in exports/*.xml; do
  case "$f" in *-consolidated*.xml) continue ;; esac   # skip earlier output
  base="${f%.xml}"
  python3 burp_consolidate.py "$f" \
    --xml-out "${base}-consolidated.xml" \
    --json-out "${base}-saltminer.json" \
    --app-version 1.0 --missing-text
done
```

---

## Exporting from Burp

In Burp Suite Professional: select the issues → **Report selected issues** → **XML**. In the report options, tick everything you want carried through:

- Issue background, Remediation background
- Issue detail, Remediation detail
- References, Vulnerability classifications
- Requests and responses (**base64-encoded** recommended: see Troubleshooting)

Anything not exported from Burp can't appear in either output. Run `--audit` to check:

```
issue type                                          desc        remed  remedDetail         refs          cwe
Cross-site scripting (reflected)                       Y            Y            -            Y            Y
TLS certificate                                        Y            -            -            Y            Y
Input returned in response (reflected)                 Y            -            -            -            Y

Y = in canonical finding   i = inherited from another occurrence   - = Burp supplied nothing for this issue type
```

A `-` on a few rows is normal: Burp has no remediation or references for some issue types (for example TLS certificate, Credit card numbers disclosed, Input returned in response). A `-` on **every** row means that section was unticked when the report was exported.

---

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `[warn] strict XML parse failed ... replacing illegal control characters` | Burp exported raw NULL or control bytes inside requests/responses, which XML 1.0 parsers reject. The script replaces them with `U+FFFD` and continues. To keep bodies byte-exact, export again with **base64-encoded** requests and responses; the script decodes them for the JSON and leaves them as-is in the XML. |
| Remediation or References empty | Run `--audit`. Either Burp has no such content for that issue type (use `--missing-text`), or the export had those sections unticked. |
| `[warn] serial number(s) not in the file` | A `--serial` value doesn't match any finding. Use `--list` to copy the exact serials. False positives are skipped unless `--include-false-positives` is set. |
| `[info] skipped N finding(s) marked 'False positive'` | Expected. Add `--include-false-positives` to keep them as separate suppressed findings. |
| SaltMiner uses its default asset | Set `--asset-name`, `--asset-version` and `--asset-version-id`. |
| JSON file is very large | Responses are kept in full by default; use `--proof-max-bytes`. |
| `FoundDate` time is wrong | The Burp export time zone abbreviation wasn't recognized (a warning is printed). Pass `--found-date`. |

---

## Limitations

- **Highest severity:** severity is compared per occurrence as Burp exported it. Severity or confidence changes you made in Burp are respected only if they were exported.
- **SaltMiner JSON with `--group-by type`:** for scans with several hosts, the `Asset` block describes the canonical finding's host. All hosts are listed in `Enumeration` and `Attributes.AffectedHosts`. Use `--group-by type-host` for one finding per host.
- **XML output:** Burp's DOCTYPE isn't reproduced, and the extra `<consolidation>` element isn't in Burp's DTD. Parsers that don't validate against the DTD (most importers) ignore it.
- **Field coverage:** Burp has no CVSS scores or separate implication text, so those SaltMiner fields stay empty.

---

## Repository hygiene

Burp exports and the generated files contain client hostnames, IP addresses, full HTTP traffic, and possibly credentials, session tokens or personal data. **Don't commit them.** Suggested `.gitignore`:

```gitignore
# Burp exports and generated output: client data
*.xml
*-saltminer*.json
*-consolidated*.xml
exports/
output/
```

---

## Version history

| Version | Changes |
|---|---|
| 1.2.0 | Extension-generated issues grouped by name; false-positive handling; links and code blocks kept in text conversion; nested Collaborator/SMTP/static-analysis evidence included in Proof; all distinct remediation details kept; DOM/static summaries for non-canonical occurrences; titled references; CVE detection; `--json-all-proofs`; new Attributes |
| 1.1.0 | Background fields taken from other occurrences when the canonical finding lacks them; CWE/CAPEC links added to References; tolerant link parsing; `--audit`; `--missing-text` |
| 1.0.0 | Initial release: consolidation, four selection methods, consolidated XML, SaltMiner JSON |
