#!/usr/bin/env python3
"""
burp_consolidate.py - Consolidate (not just deduplicate) Burp Suite XML findings.

Produces ONE reportable vulnerability per Burp issue type. One original occurrence
(the "canonical" finding) is kept byte-for-byte: title, description, remediation,
severity, confidence, issue detail, evidence extracts, every request/response pair,
and any collaborator / DOM / static analysis evidence. Every other occurrence of
that issue type is folded into a <consolidation> block, which records:

  * every affected URL and insertion point (unique, in order of first appearance)
  * every Burp serial number, with that occurrence's severity and confidence
  * the highest severity observed, next to the canonical severity
  * merged unique CWE / CAPEC / CVE classifications and reference links
  * merged unique evidence extracts (issueDetailItems), each traced to its serial
  * distinct evidence from non-canonical occurrences, either referenced by serial
    number (default) or kept in full (--retain-evidence)

Outputs: consolidated Burp-style XML and/or SaltMiner engagement JSON.

Canonical selection methods (--select-method):
  first               first original occurrence in the file
  highest-confidence  Certain > Firm > Tentative (ties -> best-evidence -> first)
  best-evidence       most complete supporting evidence (ties -> confidence -> first)
  manual              the serial numbers given with --serial; any issue type
                      without one falls back to --manual-fallback

Examples
  # see the groups and the candidate serial numbers before choosing
  python3 burp_consolidate.py scan.xml --list

  # consolidated XML plus SaltMiner JSON
  python3 burp_consolidate.py scan.xml --xml-out consolidated.xml \\
      --json-out saltminer.json --template engagement-template.json \\
      --app-version 1.0 --asset-name "Altoro Mutual" --select-method best-evidence

  # pick specific canonical findings by Burp serial number
  python3 burp_consolidate.py scan.xml --select-method manual \\
      --serial 4026072829458840576 --serial 3036839349893531648 --xml-out out.xml

Python 3.8+, standard library only.
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import html
import json
import re
import sys
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from typing import Dict, List, Optional
import xml.etree.ElementTree as ET

__version__ = "1.2.0"

EXTENSION_ISSUE_TYPE = "134217728"   # Burp shares this type id across ALL extension issues
SEVERITY_RANK = {"false positive": -1, "information": 0, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIDENCE_RANK = {"tentative": 1, "firm": 2, "certain": 3}
SALTMINER_SEVERITY = {"false positive": "Info", "information": "Info", "info": "Info", "low": "Low",
                      "medium": "Medium", "high": "High", "critical": "Critical"}
# Evidence-bearing Burp children (anything Burp may attach as proof)
EVIDENCE_TAGS = ("requestresponse", "collaboratorEvent", "infiltratorEvent",
                 "staticAnalysis", "dynamicAnalysis", "prototypePollution")
TZ_OFFSETS = {"UTC": 0, "GMT": 0, "EST": -5, "EDT": -4, "CST": -6, "CDT": -5,
              "MST": -7, "MDT": -6, "PST": -8, "PDT": -7, "BST": 1, "CET": 1,
              "CEST": 2, "IST": 5.5, "AEST": 10, "AEDT": 11}


def log(msg: str) -> None:
    print(msg, file=sys.stderr)


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #
_ILLEGAL_RAW = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_ILLEGAL_REF = re.compile(r"&#(?:x0*(?:[0-8bcef]|1[0-9a-f])|0*(?:[0-8]|1[124-9]|2[0-9]|3[01]));", re.I)


def load_burp(path: str) -> ET.Element:
    """Parse a Burp XML export. Burp declares XML 1.1 and may emit NULL / control
    bytes that XML 1.0 parsers reject; if the strict parse fails, those characters
    are replaced with U+FFFD and a warning is printed (export with base64-encoded
    requests/responses to avoid any loss)."""
    with open(path, "rb") as fh:
        raw = fh.read()
    try:
        return ET.fromstring(raw)
    except ET.ParseError as exc:
        log(f"[warn] strict XML parse failed ({exc}); replacing illegal control characters. "
            "Re-export from Burp with base64-encoded requests/responses for lossless output.")
        text = raw.decode("utf-8", errors="replace")
        text = re.sub(r'^<\?xml[^>]*\?>', '<?xml version="1.0"?>', text.lstrip())
        text = _ILLEGAL_REF.sub("�", _ILLEGAL_RAW.sub("�", text))
        return ET.fromstring(text.encode("utf-8"))


def txt(el: Optional[ET.Element], tag: str, default: str = "") -> str:
    v = el.findtext(tag) if el is not None else None
    return v if v is not None else default


class Occurrence:
    """One original Burp <issue>, untouched."""

    def __init__(self, el: ET.Element, index: int):
        self.el = el
        self.index = index
        self.serial = txt(el, "serialNumber").strip()
        self.type = txt(el, "type").strip()
        self.name = txt(el, "name").strip()
        host_el = el.find("host")
        self.host = (host_el.text or "").strip() if host_el is not None else ""
        self.ip = host_el.get("ip", "") if host_el is not None else ""
        self.path = txt(el, "path")
        self.location = txt(el, "location")
        self.severity = txt(el, "severity").strip()
        self.confidence = txt(el, "confidence").strip()

    @property
    def url(self) -> str:
        return self.host.rstrip("/") + self.path

    @property
    def insertion_point(self) -> Optional[str]:
        # Burp: "/search.jsp [query parameter]", "/x [Referer HTTP header]",
        #       "/x [session cookie]", "/x [URL path filename]"
        m = re.search(r"\[([^\[\]]+)\]\s*$", self.location or "")
        return m.group(1).strip() if m else None

    @property
    def sev_rank(self) -> int:
        return SEVERITY_RANK.get(self.severity.lower(), -1)

    @property
    def conf_rank(self) -> int:
        return CONFIDENCE_RANK.get(self.confidence.lower(), 0)

    def evidence_score(self) -> int:
        """Completeness of supporting evidence (higher is better)."""
        s = 0
        for rr in self.el.findall("requestresponse"):
            if rr.find("request") is not None and (rr.findtext("request") or "").strip():
                s += 3
            if rr.find("response") is not None and (rr.findtext("response") or "").strip():
                s += 3
        s += 6 * len(self.el.findall("collaboratorEvent"))
        s += 6 * len(self.el.findall("infiltratorEvent"))
        for tag in ("staticAnalysis", "prototypePollution"):
            s += 4 * len(self.el.findall(tag))
        for da in self.el.findall("dynamicAnalysis"):
            s += 4 + (3 if (da.findtext("poc") or "").strip() else 0)
        if txt(self.el, "issueDetail").strip():
            s += 2
        s += len(self.el.findall("issueDetailItems/issueDetailItem"))
        if txt(self.el, "remediationDetail").strip():
            s += 1
        return s

    def evidence_counts(self) -> Dict[str, int]:
        c = {t: len(self.el.findall(t)) for t in EVIDENCE_TAGS}
        c["issueDetailItem"] = len(self.el.findall("issueDetailItems/issueDetailItem"))
        return {k: v for k, v in c.items() if v}

    def evidence_fingerprint(self) -> str:
        """Hash of everything instance-specific, used to detect distinct evidence."""
        h = hashlib.sha256()
        for tag in ("issueDetail", "remediationDetail"):
            h.update(txt(self.el, tag).encode("utf-8", "replace"))
        for it in self.el.findall("issueDetailItems/issueDetailItem"):
            h.update((it.text or "").encode("utf-8", "replace"))
        for tag in EVIDENCE_TAGS:
            for e in self.el.findall(tag):
                h.update(ET.tostring(e))
        return h.hexdigest()[:16]


# --------------------------------------------------------------------------- #
# Classification / reference helpers
# --------------------------------------------------------------------------- #
_LINK_RE = re.compile(r"""<a\s+[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""", re.I | re.S)
_BARE_URL_RE = re.compile(r"""https?://[^\s<>"']+""", re.I)
_ID_RE = re.compile(r"\b(CWE|CAPEC|CVE)-(\d+(?:-\d+)?)\b", re.I)


def parse_links(html_text: str) -> List[Dict[str, str]]:
    links = [{"url": html.unescape(u), "title": html.unescape(re.sub(r"<[^>]+>", "", t)).strip()}
             for u, t in _LINK_RE.findall(html_text or "")]
    # URLs written as plain text rather than <a href> links
    rest = _LINK_RE.sub("", html_text or "")
    for u in _BARE_URL_RE.findall(html.unescape(rest)):
        u = u.rstrip(".,;)")
        if all(l["url"] != u for l in links):
            links.append({"url": u, "title": u})
    return links


def parse_classifications(html_text: str) -> List[Dict[str, str]]:
    out = []
    for link in parse_links(html_text):
        m = _ID_RE.search(link["title"]) or _ID_RE.search(link["url"])
        ident = f"{m.group(1).upper()}-{m.group(2)}" if m else link["title"]
        out.append({"id": ident, **link})
    # CVE / CWE ids appearing as plain text (outside links)
    plain = re.sub(r"<a\s[^>]*>.*?</a>", "", html_text or "", flags=re.S | re.I)
    for m in _ID_RE.finditer(plain):
        out.append({"id": f"{m.group(1).upper()}-{m.group(2)}", "url": "", "title": ""})
    return out


class _TextExtractor(HTMLParser):
    BLOCK = {"p", "div", "br", "ul", "ol", "table", "tr", "h1", "h2", "h3", "h4", "h5", "pre"}
    PRE_OPEN, PRE_CLOSE = "\x02", "\x03"     # protect preformatted text from reflow

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: List[str] = []
        self.href: List[Optional[str]] = []
        self.link_text: List[str] = []
        self.pre = 0

    def handle_starttag(self, tag, attrs):
        if tag == "li":
            self.parts.append("\n- ")
        elif tag in ("td", "th"):
            self.parts.append(" | ")
        elif tag == "pre":
            self.parts.append("\n" + self.PRE_OPEN); self.pre += 1
        elif tag in self.BLOCK:
            self.parts.append("\n")
        if tag == "a":
            self.href.append(dict(attrs).get("href")); self.link_text.append("")

    def handle_endtag(self, tag):
        if tag == "a" and self.href:
            href, label = self.href.pop(), self.link_text.pop().strip()
            if href and href.startswith(("http://", "https://")) and href not in label:
                self.parts.append(f" ({href})")
        elif tag == "pre":
            self.parts.append(self.PRE_CLOSE + "\n"); self.pre = max(0, self.pre - 1)
        elif tag in self.BLOCK:
            self.parts.append("\n")

    def handle_data(self, data):
        if self.link_text:
            self.link_text[-1] += data
        self.parts.append(data)


def html_to_text(s: Optional[str]) -> Optional[str]:
    if not s:
        return s
    p = _TextExtractor()
    p.feed(s)
    p.close()
    raw = "".join(p.parts)
    out = []
    # reflow everything except <pre> blocks
    for i, chunk in enumerate(re.split(r"[\x02\x03]", raw)):
        if i % 2:                       # inside <pre>
            out.append("\n" + chunk.strip("\n") + "\n")
            continue
        t = re.sub(r"[ \t]*\n[ \t]*", "\n", chunk)
        t = re.sub(r"[ \t]{2,}", " ", t)
        t = re.sub(r"(?m)^ \| ", "| ", t)
        out.append(t)
    return re.sub(r"\n{3,}", "\n\n", "".join(out)).strip()


def flatten(el: ET.Element, indent: str = "") -> List[str]:
    """Every non-empty value inside an evidence element, nested ones included."""
    lines = []
    for ch in el:
        if ch.tag in ("request", "response"):
            v = body_text(ch)
            if v.strip():
                lines.append(f"{indent}{ch.tag}:\n{v}")
        elif len(ch):
            sub_lines = flatten(ch, indent + "  ")
            if sub_lines:
                lines.append(f"{indent}{ch.tag}:")
                lines.extend(sub_lines)
        elif (ch.text or "").strip():
            v = ch.text.strip()
            lines.append(f"{indent}{ch.tag}: " + (("\n" + v) if "\n" in v else v))
    return lines


def analysis_summary(el: ET.Element) -> str:
    """One line for DOM / static / prototype-pollution / collaborator evidence."""
    keys = ("source", "sink", "sourceValue", "sinkValue", "poc", "origin", "pollutionTechnique",
            "pollutionType", "interactionType", "originIp", "lookupType", "lookupHost", "time",
            "parameterName", "platform", "signature")
    bits = [f"{k}={el.findtext(k).strip()}" for k in keys if (el.findtext(k) or "").strip()]
    return f"{el.tag}: " + "; ".join(bits)


def body_text(el: Optional[ET.Element]) -> str:
    if el is None or el.text is None:
        return ""
    if el.get("base64", "false").lower() == "true":
        try:
            return base64.b64decode(el.text).decode("utf-8", errors="replace")
        except Exception:
            return el.text
    return el.text


# --------------------------------------------------------------------------- #
# Consolidation
# --------------------------------------------------------------------------- #
class Group:
    def __init__(self, key: str):
        self.key = key
        self.occ: List[Occurrence] = []
        self.canonical: Optional[Occurrence] = None
        self.selection_note = ""

    # ---- selection ------------------------------------------------------- #
    def select(self, method: str, manual: Dict[str, Occurrence], fallback: str) -> None:
        if method == "manual":
            picks = [o for o in self.occ if o.serial in manual]
            if picks:
                self.canonical = picks[0]
                self.selection_note = "manual"
                return
            method = fallback
            self.selection_note = f"manual (no serial supplied; fell back to {fallback})"
        else:
            self.selection_note = method
        if method == "first":
            self.canonical = self.occ[0]
        elif method == "highest-confidence":
            self.canonical = max(self.occ, key=lambda o: (o.conf_rank, o.evidence_score(), -o.index))
        elif method == "best-evidence":
            self.canonical = max(self.occ, key=lambda o: (o.evidence_score(), o.conf_rank, -o.index))
        else:
            raise ValueError(method)

    # ---- aggregates ------------------------------------------------------ #
    @property
    def highest(self) -> Occurrence:
        return max(self.occ, key=lambda o: (o.sev_rank, -o.index))

    @property
    def highest_confidence(self) -> Occurrence:
        return max(self.occ, key=lambda o: (o.conf_rank, -o.index))

    def unique(self, values):
        return list(OrderedDict.fromkeys(v for v in values if v))

    def affected_urls(self) -> List[str]:
        return self.unique(o.url for o in self.occ)

    def affected_locations(self) -> List[str]:
        return self.unique(o.host.rstrip("/") + o.location for o in self.occ)

    def affected_parameters(self) -> List[Dict[str, str]]:
        seen, out = set(), []
        for o in self.occ:
            ip = o.insertion_point
            if ip and (o.url, ip) not in seen:
                seen.add((o.url, ip))
                out.append({"url": o.url, "insertionPoint": ip, "serialNumber": o.serial})
        return out

    def unique_insertion_points(self) -> List[str]:
        return self.unique(p["insertionPoint"] for p in self.affected_parameters())

    def classifications(self) -> List[Dict[str, str]]:
        merged: "OrderedDict[str, Dict[str, str]]" = OrderedDict()
        for o in [self.canonical] + [x for x in self.occ if x is not self.canonical]:
            for c in parse_classifications(txt(o.el, "vulnerabilityClassifications")):
                if c["id"] not in merged or (not merged[c["id"]]["url"] and c["url"]):
                    merged[c["id"]] = c
        return list(merged.values())

    def references(self) -> List[Dict[str, str]]:
        merged: "OrderedDict[str, Dict[str, str]]" = OrderedDict()
        for o in [self.canonical] + [x for x in self.occ if x is not self.canonical]:
            for r in parse_links(txt(o.el, "references")):
                merged.setdefault(r["url"], r)
        return list(merged.values())

    def evidence_extracts(self) -> List[Dict[str, object]]:
        merged: "OrderedDict[str, List[str]]" = OrderedDict()
        for o in self.occ:
            for it in o.el.findall("issueDetailItems/issueDetailItem"):
                v = it.text or ""
                merged.setdefault(v, [])
                if o.serial not in merged[v]:
                    merged[v].append(o.serial)
        return [{"value": k, "serialNumbers": v} for k, v in merged.items()]

    def field(self, tag: str):
        """(text, serial) for a Burp field: canonical first, then any other occurrence."""
        for o in [self.canonical] + self.others():
            v = txt(o.el, tag)
            if v.strip():
                return v, o.serial
        return "", None

    def others(self) -> List[Occurrence]:
        return [o for o in self.occ if o is not self.canonical]


def build_groups(root: ET.Element, group_by: str, include_fp: bool = False) -> List[Group]:
    groups: "OrderedDict[str, Group]" = OrderedDict()
    skipped = 0
    for i, el in enumerate(root.findall("issue")):
        o = Occurrence(el, i)
        if o.severity.lower() == "false positive" and not include_fp:
            skipped += 1
            continue
        key = o.type or o.name
        if o.type == EXTENSION_ISSUE_TYPE:   # unrelated extension issues share one type id
            key = f"{o.type}|{o.name}"
        if group_by == "type-host":
            key = f"{key}|{o.host}"
        if o.severity.lower() == "false positive":   # never merged into a real finding
            key = f"{key}|false-positive"
        groups.setdefault(key, Group(key)).occ.append(o)
    if skipped:
        log(f"[info] skipped {skipped} finding(s) marked 'False positive' in Burp "
            "(use --include-false-positives to keep them, flagged as suppressed)")
    return list(groups.values())


# --------------------------------------------------------------------------- #
# XML output (Burp-compatible; canonical issue copied verbatim + <consolidation>)
# --------------------------------------------------------------------------- #
def sub(parent: ET.Element, tag: str, text: Optional[str] = None, **attrs) -> ET.Element:
    e = ET.SubElement(parent, tag, {k: str(v) for k, v in attrs.items() if v is not None})
    if text is not None:
        e.text = str(text)
    return e


def consolidated_issue_xml(g: Group, args) -> ET.Element:
    can = g.canonical
    issue = copy.deepcopy(can.el)          # canonical finding, unmodified
    issue.tail = None

    if args.append_locations_to_detail and len(g.occ) > 1:
        # Opt-in: makes affected locations visible to tools that only read issueDetail.
        det = issue.find("issueDetail")
        extra = ("<br><br><b>Consolidated affected locations "
                 f"({len(g.affected_locations())}):</b><ul>"
                 + "".join(f"<li>{html.escape(x)}</li>" for x in g.affected_locations()) + "</ul>")
        if det is None:
            det = ET.Element("issueDetail")
            # keep Burp's DTD order: insert after vulnerabilityClassifications/references/…
            order = ["serialNumber", "type", "name", "host", "path", "location", "severity",
                     "confidence", "issueBackground", "remediationBackground", "references",
                     "vulnerabilityClassifications"]
            pos = max([i for i, c in enumerate(issue) if c.tag in order] or [len(issue) - 1]) + 1
            issue.insert(pos, det)
            det.text = extra[len("<br><br>"):]
        else:
            det.text = (det.text or "") + extra

    hi = g.highest
    c = sub(issue, "consolidation", toolVersion=__version__)
    sub(c, "groupingKey", g.key)
    sub(c, "issueType", can.type)
    sub(c, "occurrenceCount", len(g.occ))
    sub(c, "selectionMethod", g.selection_note)
    sub(c, "canonicalSerialNumber", can.serial)
    sub(c, "canonicalSeverity", can.severity)
    sub(c, "highestSeverity", hi.severity, serialNumber=hi.serial)
    sub(c, "canonicalConfidence", can.confidence)
    sub(c, "highestConfidence", g.highest_confidence.confidence)

    urls = sub(c, "affectedUrls", count=len(g.affected_urls()))
    for u in g.affected_urls():
        sub(urls, "url", u)
    locs = sub(c, "affectedLocations", count=len(g.affected_locations()))
    for l in g.affected_locations():
        sub(locs, "location", l)
    params = sub(c, "affectedParameters", count=len(g.affected_parameters()))
    for p in g.affected_parameters():
        sub(params, "parameter", p["insertionPoint"], url=p["url"], serialNumber=p["serialNumber"])

    cls = sub(c, "vulnerabilityClassifications")
    for x in g.classifications():
        sub(cls, "classification", x["title"] or x["id"], id=x["id"], url=x["url"] or None)
    refs = sub(c, "references")
    for r in g.references():
        sub(refs, "reference", r["title"], url=r["url"])

    inh = None
    for tag in ("issueBackground", "remediationBackground", "remediationDetail",
                "references", "vulnerabilityClassifications"):
        if not txt(can.el, tag).strip():
            v, src = g.field(tag)
            if v:
                inh = inh if inh is not None else sub(c, "inheritedFields",
                    note="Fields missing from the canonical finding, taken from another occurrence")
                sub(inh, tag, v, sourceSerialNumber=src)

    ex = g.evidence_extracts()
    if ex:
        exe = sub(c, "evidenceExtracts", count=len(ex))
        for e in ex:
            sub(exe, "extract", e["value"], serialNumbers=",".join(e["serialNumbers"]))

    canon_fp = can.evidence_fingerprint()
    seen_fp = {canon_fp: can.serial}
    occs = sub(c, "occurrences")
    for o in g.occ:
        fp = o.evidence_fingerprint()
        is_can = o is can
        oe = sub(occs, "occurrence", serialNumber=o.serial,
                 canonical="true" if is_can else "false",
                 originalIndex=o.index)
        sub(oe, "url", o.url)
        sub(oe, "host", o.host)
        sub(oe, "path", o.path)
        sub(oe, "location", o.location)
        if o.ip:
            sub(oe, "ip", o.ip)
        sub(oe, "severity", o.severity)
        sub(oe, "confidence", o.confidence)
        counts = o.evidence_counts()
        sub(oe, "evidence", ", ".join(f"{k}={v}" for k, v in counts.items()) or "none",
            fingerprint=fp, score=o.evidence_score())
        if is_can:
            continue
        if fp in seen_fp:
            sub(oe, "evidenceStatus", "duplicate", sameAs=seen_fp[fp])
            continue
        seen_fp[fp] = o.serial
        if args.retain_evidence:
            sub(oe, "evidenceStatus", "retained")
            for tag in ("issueDetail", "issueDetailItems", "remediationDetail") + EVIDENCE_TAGS:
                for e in o.el.findall(tag):
                    oe.append(copy.deepcopy(e))
        else:
            sub(oe, "evidenceStatus", "referenced",
                note="Distinct evidence kept in the original Burp record with this serialNumber")
            # small, instance-specific evidence is kept even in reference mode
            for tag in ("issueDetail", "remediationDetail"):
                v = txt(o.el, tag)
                if v and v != txt(can.el, tag):
                    sub(oe, tag, v)
            for tag in ("dynamicAnalysis", "staticAnalysis", "prototypePollution",
                        "collaboratorEvent", "infiltratorEvent"):
                for e in o.el.findall(tag):
                    sub(oe, "analysisSummary", analysis_summary(e), type=tag)
            n_rr = len(o.el.findall("requestresponse"))
            if n_rr:
                sub(oe, "requestResponseReference",
                    f"{n_rr} request/response pair(s) in Burp serial {o.serial}")
    return issue


def _needs_cdata(s: str) -> bool:
    return any(ch in s for ch in "<>&") and len(s) > 0


def _cdata(s: str) -> str:
    return "<![CDATA[" + s.replace("]]>", "]]]]><![CDATA[>") + "]]>"


def _write_el(out, el: ET.Element, depth: int) -> None:
    ind = "  " * depth
    attrs = "".join(f' {k}="{html.escape(str(v), quote=True)}"' for k, v in el.attrib.items())
    if len(el) == 0:
        t = el.text
        if t is None or t == "":
            out.write(f"{ind}<{el.tag}{attrs}></{el.tag}>\n")
        else:
            body = _cdata(t) if _needs_cdata(t) else html.escape(t, quote=False)
            out.write(f"{ind}<{el.tag}{attrs}>{body}</{el.tag}>\n")
        return
    out.write(f"{ind}<{el.tag}{attrs}>\n")
    for ch in el:
        _write_el(out, ch, depth + 1)
    out.write(f"{ind}</{el.tag}>\n")


def write_xml(groups: List[Group], root: ET.Element, path: str, args) -> None:
    total = sum(len(g.occ) for g in groups)
    with open(path, "w", encoding="utf-8", newline="\n") as out:
        out.write('<?xml version="1.0" encoding="UTF-8"?>\n')
        out.write("<!-- Consolidated by burp_consolidate.py: one issue per Burp issue type. "
                  "Each <issue> is the canonical original finding copied verbatim; "
                  "the <consolidation> child lists every other occurrence. -->\n")
        rattrs = dict(root.attrib)
        rattrs.update({"consolidated": "true", "originalIssueCount": str(total),
                       "consolidatedIssueCount": str(len(groups)),
                       "selectionMethod": args.select_method, "groupBy": args.group_by})
        out.write("<issues" + "".join(f' {k}="{html.escape(v, quote=True)}"'
                                      for k, v in rattrs.items()) + ">\n")
        for g in groups:
            _write_el(out, consolidated_issue_xml(g, args), 1)
        out.write("</issues>\n")


# --------------------------------------------------------------------------- #
# SaltMiner JSON output
# --------------------------------------------------------------------------- #
def strip_jsonc(s: str) -> str:
    """Remove // and /* */ comments outside strings, then trailing commas."""
    out, i, n, in_str = [], 0, len(s), False
    while i < n:
        ch = s[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(s[i + 1]); i += 2; continue
            if ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True; out.append(ch)
        elif s.startswith("//", i):
            while i < n and s[i] != "\n":
                i += 1
            continue
        elif s.startswith("/*", i):
            j = s.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        else:
            out.append(ch)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


DEFAULT_TEMPLATE = {
    "Issue": {"AppVersion": None, "Name": None, "Severity": None, "FoundDate": None,
              "TestStatus": None, "IsSuppressed": False, "IsFiltered": False, "RemovedDate": None,
              "Location": None, "LocationFull": None, "ReportId": None, "Category": None,
              "Classification": None, "Description": None, "Audited": False, "Auditor": None,
              "LastAudit": None, "Enumeration": None, "Proof": None, "TestingInstructions": None,
              "Details": None, "Implication": None, "Recommendation": None, "References": None,
              "Reference": None, "Vendor": None, "Product": None, "Base": 0, "Environmental": 0,
              "Temporal": 0, "ScoreVersion": None, "Attributes": None},
    "Asset": {"AppVersion": None, "Name": None, "Description": None, "VersionId": None,
              "Version": None, "Host": None, "Ip": None, "Schema": None, "Port": 0,
              "SourceId": None, "Attributes": None},
}


def load_template(path: Optional[str]) -> dict:
    if not path:
        return copy.deepcopy(DEFAULT_TEMPLATE)
    with open(path, encoding="utf-8") as fh:
        data = json.loads(strip_jsonc(fh.read()))
    return copy.deepcopy(data[0] if isinstance(data, list) else data)


def saltminer_date(burp_export_time: str, override: Optional[str]) -> str:
    fmt = "%Y-%m-%dT%H:%M:%S.%f"
    if override:
        for f in (fmt, "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
            try:
                return datetime.strptime(override, f).strftime(fmt)
            except ValueError:
                pass
        raise SystemExit(f"--found-date not understood: {override!r} (use YYYY-MM-DD[THH:MM:SS])")
    # Burp: "Wed Dec 02 17:00:08 CST 2026"  -> converted to UTC
    m = re.match(r"\w{3} (\w{3}) (\d{1,2}) (\d{2}:\d{2}:\d{2}) (\w+) (\d{4})", burp_export_time or "")
    if m:
        mon, day, tm, tz, yr = m.groups()
        dt = datetime.strptime(f"{mon} {day} {tm} {yr}", "%b %d %H:%M:%S %Y")
        off = TZ_OFFSETS.get(tz.upper())
        if off is not None:
            dt = dt - timedelta(hours=off)
        else:
            log(f"[warn] unknown time zone {tz!r} in exportTime; FoundDate left in local time")
        return dt.strftime(fmt)
    log("[warn] no usable exportTime in Burp file; FoundDate set to now (UTC)")
    return datetime.now(timezone.utc).replace(tzinfo=None).strftime(fmt)


def split_host(host_url: str):
    m = re.match(r"^(https?)://([^/:]+)(?::(\d+))?", host_url or "")
    if not m:
        return None, host_url or None, 0
    scheme, host, port = m.groups()
    return scheme, host, int(port) if port else (443 if scheme == "https" else 80)


def build_proof(can: Occurrence, max_bytes: int) -> Optional[str]:
    parts = []
    rrs = can.el.findall("requestresponse")
    for n, rr in enumerate(rrs, 1):
        tag = f" {n}/{len(rrs)}" if len(rrs) > 1 else ""
        req, resp = body_text(rr.find("request")), body_text(rr.find("response"))
        if max_bytes and len(resp) > max_bytes:
            resp = resp[:max_bytes] + f"\n[... response truncated at {max_bytes} bytes by --proof-max-bytes; full response in Burp serial {can.serial} ...]"
        parts.append(f"===== REQUEST{tag} (Burp serial {can.serial}) =====\n{req}")
        parts.append(f"===== RESPONSE{tag} =====\n{resp}")
        if (rr.findtext("responseRedirected") or "").strip().lower() == "true":
            parts.append("(response followed a redirect)")
    for tag in ("collaboratorEvent", "infiltratorEvent", "dynamicAnalysis",
                "staticAnalysis", "prototypePollution"):
        for e in can.el.findall(tag):
            lines = flatten(e)
            if lines:
                parts.append(f"===== {tag.upper()} (Burp serial {can.serial}) =====\n" + "\n".join(lines))
    return "\n\n".join(parts) if parts else None


def build_other_proofs(g: "Group", max_bytes: int) -> Optional[str]:
    parts = []
    seen = {g.canonical.evidence_fingerprint()}
    for o in g.others():
        fp = o.evidence_fingerprint()
        if fp in seen:
            continue
        seen.add(fp)
        p = build_proof(o, max_bytes)
        if p:
            parts.append(p)
    return "\n\n".join(parts) if parts else None


def g_text(s: str, keep_html: bool) -> Optional[str]:
    if not s:
        return None
    return s if keep_html else html_to_text(s)


def saltminer_record(g: Group, tmpl: dict, ctx: dict, args) -> dict:
    can, hi = g.canonical, g.highest
    rec = copy.deepcopy(tmpl)
    issue, asset = rec.setdefault("Issue", {}), rec.setdefault("Asset", {})
    kh = args.keep_html
    sev_src = hi if args.json_severity == "highest" else can
    classes = g.classifications()
    cwes = [c["id"] for c in classes if c["id"].startswith("CWE-")]

    # Details: canonical detail + extracts + DOM evidence + consolidation summary
    details = []
    if txt(can.el, "issueDetail"):
        details.append(g_text(txt(can.el, "issueDetail"), kh))
    ex = g.evidence_extracts()
    if ex:
        details.append("Evidence extracts:\n" + "\n".join(
            f"- {e['value']}  (serial {', '.join(e['serialNumbers'])})" for e in ex))
    other_details = OrderedDict()
    for o in g.others():
        d = txt(o.el, "issueDetail")
        if d and d != txt(can.el, "issueDetail"):
            other_details.setdefault(d, []).append(o.serial)
    if other_details:
        details.append("Distinct detail from other occurrences:\n" + "\n".join(
            f"- [serial {', '.join(s)}] {g_text(d, kh)}" for d, s in other_details.items()))
    other_ev = []
    for o in g.others():
        for tag in ("dynamicAnalysis", "staticAnalysis", "prototypePollution",
                    "collaboratorEvent", "infiltratorEvent"):
            for e in o.el.findall(tag):
                other_ev.append(f"- [serial {o.serial}] {analysis_summary(e)}")
        n_rr = len(o.el.findall("requestresponse"))
        if n_rr and not args.json_all_proofs:
            other_ev.append(f"- [serial {o.serial}] {n_rr} request/response pair(s) kept in the "
                            "original Burp record")
    if other_ev:
        details.append("Supporting evidence from other occurrences:\n" + "\n".join(other_ev))
    details.append(
        f"Consolidated from {len(g.occ)} original Burp finding(s). Canonical serial {can.serial} "
        f"(selection: {g.selection_note}). Canonical severity {can.severity}; highest observed "
        f"{hi.severity} (serial {hi.serial}).\nOccurrences:\n" + "\n".join(
            f"- {o.serial}{' [canonical]' if o is can else ''}: {o.host.rstrip('/')}{o.location} "
            f"| severity {o.severity} | confidence {o.confidence}" for o in g.occ))

    rem_details = OrderedDict()
    for o in [can] + g.others():
        v = txt(o.el, "remediationDetail")
        if v.strip():
            rem_details.setdefault(v, []).append(o.serial)
    rem_detail_text = "\n\n".join(
        (g_text(v, kh) if len(rem_details) == 1 else f"[serial {', '.join(ss)}] {g_text(v, kh)}")
        for v, ss in rem_details.items())
    recommendation = "\n\n".join(x for x in (
        g_text(g.field("remediationBackground")[0], kh), rem_detail_text) if x) or None
    if not recommendation and args.missing_text:
        recommendation = "Burp Suite does not provide remediation guidance for this issue type."
    ref_map: "OrderedDict[str, str]" = OrderedDict()
    for r in g.references():
        ref_map.setdefault(r["url"], r["title"])
    if not args.no_classification_refs:
        for c in classes:
            if c["url"]:
                ref_map.setdefault(c["url"], c["title"])
    ref_urls = [f"{t} - {u}" if t and t != u and not args.refs_urls_only else u
                for u, t in ref_map.items()]

    enum_lines = []
    for loc in g.affected_locations():
        enum_lines.append(loc)
    params = g.unique_insertion_points()

    first_rr = can.el.find("requestresponse/request")
    method = first_rr.get("method", "") if first_rr is not None else ""
    testing = (f"Replay Burp serial {can.serial}: {method + ' ' if method else ''}"
               f"{can.host.rstrip('/')}{can.location}. Confirm the same behavior on the other "
               f"{len(g.affected_locations()) - 1} affected location(s) listed in Enumeration."
               if len(g.affected_locations()) > 1 else
               f"Replay Burp serial {can.serial}: {method + ' ' if method else ''}{can.host.rstrip('/')}{can.location}.")

    report_id = f"{args.report_id_prefix}{can.type or 'NA'}"
    if can.severity.lower() == "false positive":
        report_id += "-FP"
    if can.type == EXTENSION_ISSUE_TYPE or not can.type:
        report_id += "-" + hashlib.sha1(can.name.encode()).hexdigest()[:8]
    if args.group_by == "type-host":
        report_id += "-" + hashlib.sha1(can.host.encode()).hexdigest()[:8]

    values = {
        "AppVersion": args.app_version,
        "Name": can.name,
        "Severity": SALTMINER_SEVERITY.get(sev_src.severity.lower(), "Info"),
        "FoundDate": ctx["found_date"],
        "TestStatus": "Found",
        "IsSuppressed": all(o.severity.lower() == "false positive" for o in g.occ),
        "Location": can.url,
        "LocationFull": can.host.rstrip("/") + can.location,
        "ReportId": report_id,
        "Category": cwes or ["Burp: " + can.name],
        "Classification": ", ".join(c["id"] for c in classes) or None,
        "Description": g_text(g.field("issueBackground")[0], kh),
        "Enumeration": "\n".join(enum_lines) or None,
        "Proof": "\n\n".join(x for x in (
            build_proof(can, args.proof_max_bytes),
            build_other_proofs(g, args.proof_max_bytes) if args.json_all_proofs else None) if x) or None,
        "TestingInstructions": testing,
        "Details": "\n\n".join(d for d in details if d),
        "Recommendation": recommendation,
        "References": "\n".join(ref_urls) or (
            "No references provided by Burp Suite for this issue type." if args.missing_text else None),
        "Reference": next((c["url"] for c in classes if c["id"].startswith("CWE-") and c["url"]), None)
                     or next((r["url"] for r in g.references()), None),
        "Vendor": args.vendor,
        "Product": ctx["product"],
        "Attributes": {
            "BurpIssueType": can.type,
            "BurpCanonicalSerial": can.serial,
            "BurpSerialNumbers": ",".join(o.serial for o in g.occ),
            "OccurrenceCount": str(len(g.occ)),
            "CanonicalSeverity": can.severity,
            "HighestSeverity": hi.severity,
            "CanonicalConfidence": can.confidence,
            "ConfidenceByOccurrence": ",".join(f"{o.serial}:{o.confidence}" for o in g.occ),
            "SelectionMethod": g.selection_note,
            "AffectedUrlCount": str(len(g.affected_urls())),
            "AffectedParameters": ",".join(params),
            "BurpVersion": ctx["burp_version"],
            "BurpExportTime": ctx["export_time"],
            "AffectedHosts": ",".join(g.unique(o.host for o in g.occ)),
            "HostIp": ",".join(g.unique(o.ip for o in g.occ)),
            "SeverityByOccurrence": ",".join(f"{o.serial}:{o.severity}" for o in g.occ),
        },
    }
    for k, v in values.items():
        issue[k] = v

    scheme, host, port = split_host(can.host)
    asset_vals = {
        "AppVersion": args.app_version,
        "Name": args.asset_name or host,
        "Description": args.asset_description,
        "VersionId": args.asset_version_id or args.app_version,
        "Version": args.asset_version or args.app_version,
        "Host": host,
        "Ip": can.ip or None,
        "Schema": scheme,
        "Port": port,
        "SourceId": args.source_id,
        "Attributes": None,
    }
    for k, v in asset_vals.items():
        asset[k] = v
    return rec


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def print_list(groups: List[Group]) -> None:
    for g in groups:
        can = g.canonical
        print(f"\n[{g.highest.severity}] {can.name}  (type {can.type}, {len(g.occ)} occurrence(s); "
              f"canonical {can.serial} via {g.selection_note})")
        for o in g.occ:
            mark = "*" if o is can else " "
            print(f"  {mark} {o.serial:>20}  {o.severity:<11} {o.confidence:<9} "
                  f"evidence={o.evidence_score():<3} {o.host.rstrip('/')}{o.location}")


AUDIT_FIELDS = (("issueBackground", "desc"), ("remediationBackground", "remed"),
                ("remediationDetail", "remedDetail"), ("references", "refs"),
                ("vulnerabilityClassifications", "cwe"))


def print_audit(groups: List[Group]) -> None:
    """Show where each field comes from: Y = canonical, i = inherited from another
    occurrence, - = not present in any occurrence of this issue type."""
    w = max(len(g.canonical.name) for g in groups)
    print(f"{'issue type':<{w}}  " + "  ".join(f"{lbl:>11}" for _, lbl in AUDIT_FIELDS))
    for g in groups:
        cells = []
        for tag, _ in AUDIT_FIELDS:
            if txt(g.canonical.el, tag).strip():
                cells.append("Y")
            elif g.field(tag)[0]:
                cells.append("i")
            else:
                cells.append("-")
        print(f"{g.canonical.name:<{w}}  " + "  ".join(f"{c:>11}" for c in cells))
    print("\nY = in canonical finding   i = inherited from another occurrence   "
          "- = Burp supplied nothing for this issue type\n"
          "If 'remed' or 'refs' is '-' for every row, the Burp export likely had "
          "'Remediation background' / 'References' unticked in its report options.")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=__doc__[__doc__.find("Canonical selection"):])
    ap.add_argument("burp_xml", help="Burp Suite XML export")
    ap.add_argument("--select-method", default="best-evidence",
                    choices=["first", "highest-confidence", "best-evidence", "manual"])
    ap.add_argument("--serial", action="append", default=[], metavar="SERIAL",
                    help="canonical Burp serial number for --select-method manual (repeatable; "
                         "comma-separated also accepted)")
    ap.add_argument("--manual-fallback", default="best-evidence",
                    choices=["first", "highest-confidence", "best-evidence"],
                    help="method for issue types with no --serial in manual mode")
    ap.add_argument("--group-by", default="type", choices=["type", "type-host"],
                    help="'type' = one finding per Burp issue type (default); "
                         "'type-host' = one per issue type per host")
    ap.add_argument("--sort", default="severity", choices=["severity", "original"],
                    help="output order (default: highest severity first)")
    ap.add_argument("--include-false-positives", action="store_true",
                    help="keep findings Burp marks 'False positive' (JSON: IsSuppressed=true)")
    ap.add_argument("--list", action="store_true",
                    help="print groups and candidate serial numbers, then exit")

    x = ap.add_argument_group("consolidated XML")
    x.add_argument("--xml-out", metavar="PATH")
    x.add_argument("--retain-evidence", action="store_true",
                   help="embed distinct evidence from non-canonical occurrences in full "
                        "(default: reference it by serial number)")
    x.add_argument("--append-locations-to-detail", action="store_true",
                   help="also append the affected-location list to the canonical issueDetail, "
                        "for importers that ignore <consolidation>")

    j = ap.add_argument_group("SaltMiner JSON")
    j.add_argument("--json-out", metavar="PATH")
    j.add_argument("--template", metavar="PATH",
                   help="SaltMiner engagement template (JSON with // comments allowed)")
    j.add_argument("--app-version", default="1.0", help="Issue/Asset AppVersion (required by SaltMiner)")
    j.add_argument("--asset-name", help="Asset Name (default: scanned hostname)")
    j.add_argument("--asset-description")
    j.add_argument("--asset-version", help="Asset Version (default: --app-version)")
    j.add_argument("--asset-version-id", help="Asset VersionId (default: --app-version)")
    j.add_argument("--source-id", help="Asset SourceId")
    j.add_argument("--vendor", default="PortSwigger")
    j.add_argument("--product", default=None, help="default: 'Burp Suite Professional'")
    j.add_argument("--found-date", help="override FoundDate (default: Burp exportTime, in UTC)")
    j.add_argument("--json-severity", default="highest", choices=["highest", "canonical"],
                   help="severity sent to SaltMiner (default: highest observed)")
    j.add_argument("--report-id-prefix", default="BURP-")
    j.add_argument("--proof-max-bytes", type=int, default=0,
                   help="truncate each response in Proof to N bytes (0 = keep in full)")
    j.add_argument("--keep-html", action="store_true",
                   help="keep Burp's HTML markup in text fields instead of converting to plain text")
    j.add_argument("--no-classification-refs", action="store_true",
                   help="do not add CWE/CAPEC page links to References")
    j.add_argument("--json-all-proofs", action="store_true",
                   help="also append distinct request/response evidence from non-canonical "
                        "occurrences to Proof (default: canonical proofs only, others referenced)")
    j.add_argument("--refs-urls-only", action="store_true",
                   help="References as bare URLs (default: 'Title - URL' per line)")
    j.add_argument("--missing-text", action="store_true",
                   help="write an explanatory sentence instead of null when Burp supplies "
                        "no remediation or references for an issue type")
    ap.add_argument("--audit", action="store_true",
                    help="report which description/remediation/reference fields Burp supplied "
                         "for each issue type, then exit")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)

    if not (args.xml_out or args.json_out or args.list or args.audit):
        ap.error("nothing to do: give --xml-out and/or --json-out (or --list)")

    root = load_burp(args.burp_xml)
    groups = build_groups(root, args.group_by, args.include_false_positives)
    if not groups:
        log("No <issue> elements found.")
        return 1

    serials = {s.strip() for v in args.serial for s in v.split(",") if s.strip()}
    all_occ = {o.serial: o for g in groups for o in g.occ}
    if args.serial and args.select_method != "manual":
        log("[warn] --serial is only used with --select-method manual")
    unknown = sorted(serials - set(all_occ))
    if unknown:
        log(f"[warn] serial number(s) not in the file: {', '.join(unknown)}")
    manual = {s: all_occ[s] for s in serials if s in all_occ}
    for g in groups:
        clash = [o.serial for o in g.occ if o.serial in manual]
        if len(clash) > 1:
            log(f"[warn] several --serial values for '{g.occ[0].name}': {clash}; using {clash[0]}")
        g.select(args.select_method, manual, args.manual_fallback)

    if args.sort == "severity":
        groups.sort(key=lambda g: (-g.highest.sev_rank, g.occ[0].index))

    if args.list:
        print_list(groups)
        return 0
    if args.audit:
        print_audit(groups)
        return 0

    if args.xml_out:
        write_xml(groups, root, args.xml_out, args)
        log(f"[ok] consolidated XML -> {args.xml_out}")

    if args.json_out:
        tmpl = load_template(args.template)
        bv = root.get("burpVersion", "")
        ctx = {"found_date": saltminer_date(root.get("exportTime", ""), args.found_date),
               "product": args.product or "Burp Suite Professional",
               "burp_version": bv, "export_time": root.get("exportTime", "")}
        records = [saltminer_record(g, tmpl, ctx, args) for g in groups]
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(records, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        log(f"[ok] SaltMiner JSON ({len(records)} issues) -> {args.json_out}")

    total = sum(len(g.occ) for g in groups)
    log(f"[summary] {total} original findings -> {len(groups)} consolidated "
        f"(method: {args.select_method}, group-by: {args.group_by})")
    w = max(len(g.canonical.name) for g in groups)
    for g in groups:
        log(f"  {g.highest.severity:<11} {g.canonical.name:<{w}}  x{len(g.occ):<3} "
            f"urls={len(g.affected_urls()):<3} canonical={g.canonical.serial}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
