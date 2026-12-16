#!/usr/bin/env python3
"""
It does not parse raw evidence: run your parsers first, then point this tool at their CSV output.

  python dfir_timeline.py <folders or CSVs> -o timeline          build timeline.csv + timeline_tagged.csv
  python dfir_timeline.py --serve timeline                       full-size viewer (all rows, local web server)
  python dfir_timeline.py ... --ioc iocs.txt                     optional IOC list matching
  python dfir_timeline.py --check-rules --rules my.rules         validate your own tagging rules (see rules/README.md)
  python dfir_timeline.py -h                                     all options

Files are recognised by their CSV header columns. Anything unrecognised is listed under 'Skipped'.
See README.md for supported parsers, tags, viewer features and caveats.
"""
import argparse, codecs, collections, csv, functools, io, json, os, re, secrets, socket, sqlite3, sys, tempfile, time, webbrowser
from datetime import date, datetime, timedelta
from html import escape as html_escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

csv.field_size_limit(2**30)

HEADER = ["Timestamp_UTC", "Source", "EventType", "Object", "Details",
          "User", "Tags", "SourceFile", "SourceRow"]
TS_FMT = "%Y-%m-%d %H:%M:%S.%f"


def norm(s):
    return re.sub(r"[^a-z0-9]", "", s.lower())


# ----------------------------------------------------------------- timestamps
_ISO = re.compile(r"^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?)?")
_SLASH = re.compile(r"^(\d{1,4})[/.\-](\d{1,2})[/.\-](\d{1,4})"
                    r"(?:[ T,]+(\d{1,2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?\s*([AaPp])?\.?[Mm]?\.?)?\s*$")


def _parse(s_, order="mdy"):
    """Parse one timestamp text. Returns (datetime or None, kind) with kind 'ok', 'empty', 'old' (valid but before
    1980, e.g. 0001-01-01 placeholders) or 'bad' (not recognised). Offsets written in the text are ignored.
    order = 'dmy' or 'mdy' decides how 5/12/2026 is read; year-first dates are never ambiguous."""
    s_ = (s_ or "").strip()
    if not s_:
        return None, "empty"
    m = _ISO.match(s_)
    if m:
        y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
        h, mi, se = int(m.group(4) or 0), int(m.group(5) or 0), int(m.group(6) or 0)
        frac = int((m.group(7) or "0")[:6].ljust(6, "0"))
    else:
        m = _SLASH.match(s_)
        if not m:
            return None, "bad"
        g1, g2, g3 = m.group(1), m.group(2), m.group(3)
        if len(g1) == 4:                                   # 2026/05/12
            y, mo, d = int(g1), int(g2), int(g3)
        elif len(g3) in (2, 4):                            # 5/12/2026  or  5/12/26
            y = int(g3) + (2000 if len(g3) == 2 else 0)
            mo, d = (int(g2), int(g1)) if order == "dmy" else (int(g1), int(g2))
        else:
            return None, "bad"
        h, mi, se = int(m.group(4) or 0), int(m.group(5) or 0), int(m.group(6) or 0)
        frac = int((m.group(7) or "0")[:6].ljust(6, "0"))
        ap = (m.group(8) or "").lower()
        if ap:                                             # 12-hour clock
            if not 1 <= h <= 12:
                return None, "bad"
            h = h % 12 + (12 if ap == "p" else 0)
    try:
        dt = datetime(y, mo, d, h, mi, se, frac)
    except ValueError:
        return None, "bad"
    return (dt, "ok") if dt.year >= 1980 else (None, "old")


def parse_ts(s_, order=None):
    """Return a naive datetime (assumed UTC) or None. With order=None both day-first and month-first are tried
    (only for 'is this a date?' checks - real data is read with a per-file order, see detect_date_order)."""
    if order:
        return _parse(s_, order)[0]
    dt, kind = _parse(s_, "mdy")
    return dt if kind == "ok" else _parse(s_, "dmy")[0]


DATE_FORCE = None                       # set by --date-order dmy|mdy
DATE_NOTES, TIME_BAD = [], {}           # reported at the end of a run


def detect_date_order(path, cols):
    """Slash dates such as 5/12/2026 are ambiguous. Decide DD/MM or MM/DD for this file from the data itself:
    one value with a first number above 12 (25/12/2026) proves day-first; a second number above 12 proves month-first.
    Returns (order or None, example, slash_dates_seen)."""
    seen = dmy = mdy = 0
    ex = ""
    try:
        with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
            r = csv.reader(f)
            next(r, None)
            for n, row in enumerate(r):
                for i in cols:
                    if i >= len(row) or not row[i][:1].isdigit():
                        continue
                    m = _SLASH.match(row[i].strip())
                    if not m or len(m.group(1)) == 4:
                        continue
                    seen += 1
                    a, b = int(m.group(1)), int(m.group(2))
                    if a > 12 >= b:
                        dmy, ex = dmy + 1, ex or row[i].strip()
                    elif b > 12 >= a:
                        mdy, ex = mdy + 1, ex or row[i].strip()
                if dmy or mdy or n >= 1_000_000 or (n == 2000 and not seen):
                    break
    except OSError:
        pass
    return ("dmy" if dmy else "mdy" if mdy else None), ex, seen


def _note_bad(base, col, value):
    d = TIME_BAD.setdefault((base, col), [0, value])
    d[0] += 1


_WK_EPOCH = datetime(1601, 1, 1)


def webkit_to_dt(s):
    """Chrome/Edge timestamps: microseconds since 1601-01-01 UTC (e.g. 13437062073415249)."""
    s = (s or "").strip()
    if not s.isdigit() or int(s) <= 0:
        return None
    try:
        dt = _WK_EPOCH + timedelta(microseconds=int(s))
    except OverflowError:
        return None
    return dt if 1980 <= dt.year <= 2100 else None


# ------------------------------------------------------------- source mapping
def kv(v, *pairs):
    return "; ".join(f"{lab}={x}" for lab, col in pairs for x in [v(col)] if x)


def join_path(parent, name):
    parent = parent.lstrip(".")
    return (parent.rstrip("\\") + "\\" + name) if parent or name else ""


def fmt_labels(labs):
    """['SI - File Created','SI - File Modified','FN - File Created'] ->
       'SI - File Created, File Modified | FN - File Created'"""
    groups = {}
    for l in dict.fromkeys(labs):
        p, rest = l.split(" - ", 1) if " - " in l else ("", l)
        groups.setdefault(p, []).append(rest)
    return " | ".join((p + " - " if p else "") + ", ".join(r) for p, r in groups.items())


_BFILE = re.compile(r"^(chrome|edge|firefox|brave|opera|vivaldi)[_-](?:history|downloads?)[_-](.+?)\.csv$", re.I)
_DL_STATE = {"0": "In progress", "1": "Complete", "2": "Cancelled", "3": "Interrupted", "4": "Interrupted"}


def browser_user(v):
    """Browser and Windows user are not columns in these exports - taken from the file name
    (e.g. chrome_history_Administrator.csv -> Chrome / Administrator)."""
    m = _BFILE.match(v("_file"))
    return (m.group(1).capitalize(), m.group(2)) if m else ("", "")


def dl_det(v):
    b, _ = browser_user(v)
    st = v("state")
    parts = [("Browser=" + b) if b else "",
             ("State=" + _DL_STATE.get(st, st) + f"({st})") if st else "",
             ("From=" + v("taburl", "referrer", "siteurl")) if v("taburl", "referrer", "siteurl") else "",
             ("Size=" + v("receivedbytes") + "/" + v("totalbytes")) if v("totalbytes") else "",
             ("Danger=" + v("dangertype")) if v("dangertype") not in ("", "0") else "",
             ("InterruptReason=" + v("interruptreason")) if v("interruptreason") not in ("", "0") else "",
             ("Opened=" + v("opened")) if v("opened") not in ("", "0") else "",
             ("MIME=" + v("mimetype")) if v("mimetype") else ""]
    return "; ".join(x for x in parts if x)


def hist_det(v):
    b, _ = browser_user(v)
    return "; ".join(x for x in [("Browser=" + b) if b else "",
                                  ("Title=" + v("title")) if v("title") else "",
                                  ("Visits=" + v("visitcount")) if v("visitcount") else "",
                                  ("Typed=" + v("typedcount")) if v("typedcount") not in ("", "0") else ""] if x)


_WXT_TYPE = {"5": "Open App/File", "6": "App In Use", "10": "Clipboard", "16": "Copy/Paste"}


def wxt_label(prefix):
    def f(v):
        t = v("activitytype")
        return f"{prefix} ({_WXT_TYPE.get(t, 'Type ' + t)})" if t else prefix
    return f


def wxt_user(v):
    m = re.search(r"\d{8,14}_(.+?)_Activity\.csv$", v("_file"), re.I)
    return m.group(1) if m else ""


def wxt_det(v):
    def cut(x, n=200):
        return x if len(x) <= n else x[:n] + "..."
    pay = v("payload")
    clip = v("clipboardpayload")
    parts = [("Text=" + v("displaytext")) if v("displaytext") else "",
             ("Info=" + v("contentinfo")) if v("contentinfo") else "",
             ("Duration=" + v("duration")) if v("duration") else "",
             ("Payload=" + cut(pay)) if pay and pay != "(Binary data)" else "",
             ("Clipboard=" + cut(clip)) if clip else "",
             ("TZ=" + v("timezone")) if v("timezone") else ""]
    return "; ".join(x for x in parts if x)


def reg_label(v):
    c, d = v("category"), v("description")
    base = f"{c}: {d}" if c and d else (c or d)
    return f"{base} [key LastWrite]" if base else "Registry key LastWrite"


def reg_user(v):
    m = re.search(r"\\Users\\([^\\]+)\\", v("hivepath").replace("/", "\\"), re.I)
    return m.group(1) if m else ""


def reg_det(v):
    hp = v("hivepath").replace("/", "\\")
    hive = hp.rsplit("\\", 1)[-1]
    parts = [("Hive=" + hive) if hive else "", ("Type=" + v("hivetype")) if v("hivetype") else ""]
    for lab, col in (("Data", "valuedata"), ("Data2", "valuedata2"), ("Data3", "valuedata3"), ("Comment", "comment")):
        x = v(col)
        if x:
            parts.append(f"{lab}=" + (x if len(x) <= 500 else x[:500] + "..."))
    if "userassist" in v("keypath").lower() and v("valuename"):
        parts.append("ROT13(ValueName)=" + codecs.decode(v("valuename"), "rot_13"))
    if v("deleted").lower() == "true":
        parts.append("DELETED-KEY")
    return "; ".join(x for x in parts if x)


def evtx_label(v):
    d = v("mapdescription")
    return f"EID {v('eventid')} - {d}" if d else f"EID {v('eventid')} (no map description)"


def evtx_obj(v):
    return v("executableinfo", "payloaddata1")


_EV_IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d])")
_EV_KEY = re.compile(r'"(?:IpAddress|SourceNetworkAddress|ClientIP|ClientAddress|SourceAddress|RemoteAddress|Address)"'
                     r'\s*:\s*"([^"]*)"', re.I)


def evtx_remote(v):
    """Remote machine of the event (source IP / workstation), from the best place available:
    1) EvtxECmd's RemoteHost column  2) an IPv4 address in the payload fields  3) address keys in the raw Payload."""
    rh = re.sub(r"\s*\(\s*[-:]*\s*\)\s*$", "", v("remotehost").strip())     # "PC01 (-)" -> "PC01"
    if rh and re.search(r"[A-Za-z0-9]", rh):
        return rh
    txt = " ".join(v(f"payloaddata{i}") for i in range(1, 7)) + " " + v("executableinfo")
    ips = [x for x in dict.fromkeys(_EV_IP.findall(txt)) if x not in ("0.0.0.0", "127.0.0.1")]
    if ips:
        return ", ".join(ips[:3])
    pl = v("payload")
    if pl:
        for m in _EV_KEY.finditer(pl):
            x = m.group(1).strip()
            if x and re.search(r"[A-Za-z0-9]", x) and x not in ("::1", "127.0.0.1", "0.0.0.0"):
                return x
    return ""


def evtx_det(v):
    o = evtx_obj(v)
    rem = evtx_remote(v)
    parts = [("Host=" + v("computer")) if v("computer") else "", ("Remote=" + rem) if rem else ""] + \
            [v(f"payloaddata{i}") for i in range(1, 7)] + \
            [("Channel=" + v("channel")) if v("channel") else ""]
    return " | ".join(x for x in parts if x and x != o)


# Each source: name, sig (normalized header columns that must ALL exist),
# ts = [(normalized_column, label)] where label is text, "@column" (use that column's
# value) or callable(v); obj / det / user = callables taking getter v(*normalized_cols).
SOURCES = [
    dict(name="USN",
         sig={"updatetimestamp", "updatereasons", "parentpath"},
         ts=[("updatetimestamp", "@updatereasons")],
         obj=lambda v: join_path(v("parentpath"), v("name")),
         det=lambda v: kv(v, ("Entry", "entrynumber"), ("Attr", "fileattributes")), user=None),
    dict(name="MFT",
         sig={"entrynumber", "parentpath", "filename", "created0x10"},
         ts=[("created0x10", "SI - File Created"), ("lastmodified0x10", "SI - File Modified"),
             ("lastrecordchange0x10", "SI - MFT Record Changed"), ("lastaccess0x10", "SI - File Accessed"),
             ("created0x30", "FN - File Created"), ("lastmodified0x30", "FN - File Modified"),
             ("lastrecordchange0x30", "FN - MFT Record Changed"), ("lastaccess0x30", "FN - File Accessed")],
         obj=lambda v: join_path(v("parentpath"), v("filename")),
         det=lambda v: kv(v, ("Size", "filesize"), ("Entry", "entrynumber"),
                          ("InUse", "inuse"), ("Dir", "isdirectory"), ("ADS", "isads")),
         user=None),
    dict(name="EVTX",
         sig={"timecreated", "eventid", "provider"},
         ts=[("timecreated", evtx_label)],
         obj=evtx_obj,
         det=evtx_det,
         user=lambda v: v("username")),
    dict(name="Prefetch",
         sig={"executablename", "runcount", "lastrun"},
         ts=[("lastrun", "Executed")] + [(f"previousrun{i}", "Executed(prev)") for i in range(7)],
         obj=lambda v: v("executablename"),
         det=lambda v: kv(v, ("RunCount", "runcount"), ("PF", "sourcefilename"),
                          ("Vol", "volume0name")), user=None),
    dict(name="Amcache",
         sig={"filekeylastwritetimestamp", "sha1"},
         ts=[("filekeylastwritetimestamp", "Amcache FileKey LastWrite")],
         obj=lambda v: v("fullpath", "name"),
         det=lambda v: kv(v, ("SHA1", "sha1"), ("Product", "productname"),
                          ("Publisher", "publisher"), ("Size", "size")), user=None),
    dict(name="AmcacheProg",   # column names for this one are a best guess - verify
         sig={"programid", "keylastwritetimestamp"},
         ts=[("keylastwritetimestamp", "Amcache Program LastWrite")],
         obj=lambda v: v("name"),
         det=lambda v: kv(v, ("Ver", "version"), ("Publisher", "publisher"),
                          ("InstallDate", "installdate")), user=None),
    dict(name="ShimCache",
         sig={"cacheentryposition", "path", "lastmodifiedtimeutc"},
         ts=[("lastmodifiedtimeutc", "ShimCache FileLastModified (NOT exec time)")],
         obj=lambda v: v("path"),
         det=lambda v: kv(v, ("Executed", "executed"), ("CtrlSet", "controlset"),
                          ("Pos", "cacheentryposition")), user=None),
    dict(name="JumpList",
         sig={"appiddescription", "targetmodified"},
         ts=[("creationtime", "JL Entry Created"), ("lastmodified", "JL Entry Modified"),
             ("targetcreated", "Target Created"), ("targetmodified", "Target Modified"),
             ("targetaccessed", "Target Accessed")],
         obj=lambda v: v("localpath", "path", "commonpath"),
         det=lambda v: kv(v, ("App", "appiddescription"), ("Host", "hostname"),
                          ("Interactions", "interactioncount")), user=None),
    dict(name="LNK",
         sig={"targetcreated", "machineid", "sourcefile"},
         ts=[("sourcecreated", "LNK Created"), ("sourcemodified", "LNK Modified"),
             ("targetcreated", "Target Created"), ("targetmodified", "Target Modified"),
             ("targetaccessed", "Target Accessed")],
         obj=lambda v: v("localpath", "targetidabsolutepath", "networkpath"),
         det=lambda v: kv(v, ("LNK", "sourcefile"), ("Args", "arguments"),
                          ("Machine", "machineid"), ("Drive", "drivetype")), user=None),
    dict(name="Shellbags",
         sig={"absolutepath", "shelltype"},
         ts=[("createdon", "Folder Created"), ("modifiedon", "Folder Modified"),
             ("accessedon", "Folder Accessed"), ("lastwritetime", "Bag Key LastWrite"),
             ("firstinteracted", "First Interacted"), ("lastinteracted", "Last Interacted")],
         obj=lambda v: v("absolutepath"),
         det=lambda v: kv(v, ("Type", "shelltype"), ("Value", "value")), user=None),
    dict(name="SRUM",
         sig={"exeinfo", "timestamp"},
         ts=[("timestamp", "SRUM Record")],
         obj=lambda v: v("exeinfo"),
         det=lambda v: kv(v, ("Sent", "bytessent"), ("Recv", "bytesrecvd"),
                          ("FgCycles", "foregroundcycletime")),
         user=lambda v: v("username", "sid")),
    dict(name="RecycleBin",
         sig={"deletedon", "filename"},
         ts=[("deletedon", "Deleted (Recycle Bin)")],
         obj=lambda v: v("filename"),
         det=lambda v: kv(v, ("Size", "filesize"), ("Src", "sourcename")), user=None),
    dict(name="Browser", local=True,
         sig={"url", "visittime"},
         ts=[("visittime", "URL Visit")],
         obj=lambda v: v("url"),
         det=lambda v: kv(v, ("Title", "title"), ("Visits", "visitcount"),
                          ("Browser", "webbrowser"), ("Profile", "userprofile")),
         user=lambda v: v("userprofile")),
    dict(name="Browser", tsfmt="webkit",          # Chrome/Edge 'urls' table export
         sig={"url", "title", "visitcount", "typedcount", "lastvisittime"},
         ts=[("lastvisittime", "URL Last Visit")],
         obj=lambda v: v("url"), det=hist_det, user=lambda v: browser_user(v)[1]),
    dict(name="BrowserDownload", tsfmt="webkit",  # Chrome/Edge 'downloads' table export
         sig={"targetpath", "starttime", "receivedbytes", "dangertype"},
         ts=[("starttime", "Download Started"), ("endtime", "Download Finished"),
             ("lastaccesstime", "Download Last Accessed")],
         obj=lambda v: v("targetpath", "currentpath"), det=dl_det, user=lambda v: browser_user(v)[1]),
    dict(name="WindowsTimeline",   # WxTCmd *_Activity.csv (ActivitiesCache.db)
         sig={"activitytype", "executable", "starttime", "lastmodifiedtime"},
         ts=[("starttime", wxt_label("Activity Start")), ("endtime", wxt_label("Activity End")),
             ("lastmodifiedtime", wxt_label("Activity Modified"))],
         obj=lambda v: v("executable"), det=wxt_det, user=wxt_user),
    dict(name="Registry",      # RECmd batch output
         sig={"hivepath", "keypath", "lastwritetimestamp"},
         ts=[("lastwritetimestamp", reg_label)],
         obj=lambda v: (v("keypath") + (" :: " + v("valuename") if v("valuename") else "")),
         det=reg_det, user=reg_user),
]
SOURCE_NAMES = list(dict.fromkeys([s["name"] for s in SOURCES] + ["RegRipper", "RegPlugin"]))

# ------------------------------------------------------------------ tagging engine
HIGH_TAGS, LOW_TAGS = set(), set()          # filled from the rules' "severity" (high / context)
RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")
_RULE_KEYS = {"tag", "tags", "severity", "description", "sources", "events", "provider_contains", "any_regex",
              "object_regex", "details_regex", "file_regex", "disabled"}
_SEV_RANK = {"context": 0, "normal": 1, "high": 2}


def _items(val):
    return [x.strip() for x in re.split(r"[,\n]", val or "") if x.strip()]


def _lines(val):
    return [x.strip() for x in (val or "").splitlines() if x.strip()]


class _Rule:
    __slots__ = ("rid", "path", "tags", "sev", "sources", "events", "prov", "any", "obj", "det", "file", "cols",
                 "colgt", "pure")


class _Bucket:
    """Rules that apply to the same (source) or (event-log channel + id). Rules that only have any_regex are
    checked together behind one combined pre-filter, which keeps millions of rows fast."""
    __slots__ = ("pure", "other", "pre")

    def __init__(self):
        self.pure, self.other, self.pre = [], [], None

    def add(self, r):
        (self.pure if r.pure else self.other).append(r)

    def seal(self):
        pats = [rx.pattern for r in self.pure for rx in r.any]
        self.pre = None
        if len(pats) >= 3:
            try:
                self.pre = re.compile("|".join("(?:%s)" % x for x in pats), re.I)
            except re.error:
                self.pre = None


class RuleEngine:
    def __init__(self):
        self.rules, self.sets, self.warn, self.files = [], {}, [], 0
        self._evt, self._src, self._all = {}, {}, _Bucket()

    
    def load(self, path):
        if os.path.isdir(path):
            for fn in sorted(os.listdir(path)):
                if fn.lower().endswith(".rules"):
                    self._load_file(os.path.join(path, fn))
        elif os.path.isfile(path):
            self._load_file(path)
        else:
            self.warn.append(f"rules path not found: {path}")

    def _load_file(self, path):
        import configparser
        cp = configparser.ConfigParser(interpolation=None, delimiters=("=",), comment_prefixes=("#", ";"),
                                       inline_comment_prefixes=None, strict=True)
        try:
            cp.read(path, encoding="utf-8-sig")
        except (configparser.Error, OSError, UnicodeDecodeError) as ex:
            self.warn.append(f"{os.path.basename(path)}: cannot read ({ex})")
            return
        self.files += 1
        for sec in cp.sections():
            if sec.lower().startswith("eventset:"):
                self.sets[sec.split(":", 1)[1].strip().lower()] = _items(cp.get(sec, "events", fallback=""))
        for sec in cp.sections():
            if not sec.lower().startswith("eventset:"):
                self._add(path, sec, dict(cp.items(sec)))

    def _add(self, path, rid, o):
        where = f"{os.path.basename(path)} [{rid}]"
        if (o.get("disabled") or "").strip().lower() in ("1", "true", "yes"):
            return
        bad = [k for k in o if k not in _RULE_KEYS and not k.startswith(("column.", "column_gt."))]
        if bad:
            self.warn.append(f"{where}: unknown key(s): {', '.join(bad)} (check the spelling)")
        r = _Rule()
        r.rid, r.path = rid, os.path.basename(path)
        r.tags = _items((o.get("tag") or "") + "," + (o.get("tags") or ""))
        if not r.tags:
            self.warn.append(f"{where}: rule has no 'tag' - ignored")
            return
        r.sev = (o.get("severity") or "normal").strip().lower()
        if r.sev not in _SEV_RANK:
            self.warn.append(f"{where}: severity must be high, normal or context - using normal")
            r.sev = "normal"
        r.sources = [x.lower() for x in _items(o.get("sources"))]
        ev = []
        for it in _items(o.get("events")):
            if it.startswith("@"):
                refs = self.sets.get(it[1:].lower())
                if refs is None:
                    self.warn.append(f"{where}: unknown event set '{it}' (define it in an earlier file) - ignored")
                    return
                ev += refs
            else:
                ev.append(it)
        r.events = []
        for it in ev:
            if ":" not in it:
                self.warn.append(f"{where}: event '{it}' must look like Channel:EventID - ignored")
                return
            ch, eid = it.rsplit(":", 1)
            r.events.append((ch.strip().lower(), eid.strip()))
        if r.events and r.sources and "evtx" not in r.sources:
            self.warn.append(f"{where}: 'events' only apply to the EVTX source")
        r.prov = (o.get("provider_contains") or "").strip().lower()
        try:
            comp = lambda key: [re.compile(x, re.I) for x in _lines(o.get(key))]
            r.any, r.obj, r.det, r.file = comp("any_regex"), comp("object_regex"), comp("details_regex"), comp("file_regex")
            r.cols = {norm(k[7:]): re.compile(v.strip(), re.I) for k, v in o.items() if k.startswith("column.")}
            r.colgt = {norm(k[10:]): float(v.strip()) for k, v in o.items() if k.startswith("column_gt.")}
        except (re.error, ValueError) as ex:
            self.warn.append(f"{where}: bad pattern or number ({ex}) - rule ignored")
            return
        r.pure = bool(r.any) and not (r.prov or r.obj or r.det or r.file or r.cols or r.colgt)
        self.rules.append(r)

    
    def finalize(self):
        self._evt, self._src, self._all = {}, {}, _Bucket()
        sev = {}
        for r in self.rules:
            if r.events:
                for key in r.events:
                    self._evt.setdefault(key, _Bucket()).add(r)
            elif r.sources:
                for sname in r.sources:
                    self._src.setdefault(sname, _Bucket()).add(r)
            else:
                self._all.add(r)
            for t in r.tags:
                if t not in sev or _SEV_RANK[r.sev] > _SEV_RANK[sev[t]]:
                    sev[t] = r.sev
        for b in list(self._evt.values()) + list(self._src.values()) + [self._all]:
            b.seal()
        HIGH_TAGS.clear()
        LOW_TAGS.clear()
        HIGH_TAGS.update(t for t, x in sev.items() if x == "high")
        LOW_TAGS.update(t for t, x in sev.items() if x == "context")

    # ---- evaluation
    @staticmethod
    def _match(r, obj, det, blob, v):
        if r.prov:
            pv = v("provider").lower()
            if pv and r.prov not in pv:
                return False
        for rx in r.file:
            if not rx.search(v("_file")):
                return False
        for c, rx in r.cols.items():
            if not rx.search(v(c)):
                return False
        for c, lim in r.colgt.items():
            try:
                if float(v(c) or 0) <= lim:
                    return False
            except ValueError:
                return False
        for rx in r.obj:
            if not rx.search(obj):
                return False
        for rx in r.det:
            if not rx.search(det):
                return False
        if r.any and not any(rx.search(blob) for rx in r.any):
            return False
        return True

    def tags(self, name, obj, det, v):
        nl, bs = name.lower(), []
        if nl == "evtx":
            b = self._evt.get((v("channel").lower(), v("eventid")))
            if b:
                bs.append(b)
        b = self._src.get(nl)
        if b:
            bs.append(b)
        if self._all.pure or self._all.other:
            bs.append(self._all)
        if not bs:
            return []
        blob, out = obj + " " + det, []
        for b in bs:
            if b.pure and (b.pre is None or b.pre.search(blob)):
                for r in b.pure:
                    for rx in r.any:
                        if rx.search(blob):
                            out += r.tags
                            break
            for r in b.other:
                if self._match(r, obj, det, blob, v):
                    out += r.tags
        return list(dict.fromkeys(out)) if out else out


ENGINE = RuleEngine()


def load_rules(extra=None, use_default=True, quiet=False):
    """Load rules/ (next to this script) plus any extra folders/files, then index them."""
    global ENGINE
    ENGINE = RuleEngine()
    if use_default:
        if not os.path.isdir(RULES_DIR):
            sys.exit(f"Rules folder not found: {RULES_DIR}\n"
                     f"Keep the 'rules' folder next to dfir_timeline.py (download the whole repository), "
                     f"or point to your own rules with --rules <folder>.")
        ENGINE.load(RULES_DIR)
    for x in (extra or []):
        ENGINE.load(x)
    ENGINE.finalize()
    if not quiet:
        print(f"[rules] {len(ENGINE.rules)} rule(s) from {ENGINE.files} file(s); "
              f"{len(HIGH_TAGS)} high-severity tag(s)", file=sys.stderr)
        for w in ENGINE.warn:
            print(f"[rules] WARNING: {w}", file=sys.stderr)
    return ENGINE


def has_hi(tags):
    """True if the comma-separated Tags value contains at least one non-context tag."""
    return bool(tags) and any(x not in LOW_TAGS for x in tags.split(","))


def autotag(name, obj, det, v):
    return ENGINE.tags(name, obj, det, v)


# processing
_TLN = re.compile(r"^(\d{9,11})\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)$")


def looks_like_tln(path):
    """RegRipper timeline (TLN) text: time|source|host|user|description, time = unix epoch.
    Tolerates banner/error lines: needs 3 TLN lines within the first 200 non-empty lines."""
    try:
        seen = scanned = 0
        with open(path, encoding="utf-8-sig", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                scanned += 1
                if _TLN.match(line):
                    seen += 1
                    if seen >= 3:
                        return True
                if scanned >= 200:
                    break
        return False
    except OSError:
        return False


def tln_events(path):
    base = os.path.basename(path)
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        for n, line in enumerate(f, 1):
            m = _TLN.match(line.rstrip("\r\n"))
            if not m:
                continue
            ep, src, host, usr, desc = m.groups()
            try:
                dt = datetime(1970, 1, 1) + timedelta(seconds=int(ep))
            except (OverflowError, ValueError):
                continue
            if dt.year < 1980:
                continue
            tags = ENGINE.tags("RegRipper", desc, "", lambda *n: base if "_file" in n else "")
            yield (dt.strftime(TS_FMT), "RegRipper", src or "RegRipper", desc[:300],
                   ("Host=" + host) if host else "", usr, ",".join(tags + extra_tags(desc[:300], "")), base, n)


def read_header(path):
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
        return next(csv.reader(f), [])


def detect(hdr):
    cols = {norm(h) for h in hdr}
    for s in SOURCES:
        if s["sig"] <= cols:
            return s
    return None


def make_generic(path, name, tscol, objcol):
    hdr = read_header(path)
    skip = {norm(tscol), norm(objcol)}
    pairs = [(h, norm(h)) for h in hdr if norm(h) not in skip]
    return dict(name=name, ts=[(norm(tscol), name + " event")],
                obj=lambda v: v(norm(objcol)),
                det=lambda v: "; ".join(f"{h}={x}" for h, c in pairs for x in [v(c)] if x)[:600],
                user=None)


_TIMECOL = re.compile(r"(time|date|write|stamp|install|creat|modif|access|connect|seen|execut|run|start|first|last|"
                      r"logon|login|boot|update|change|birth|expire|delet)", re.I)
_PLUG = re.compile(r"^results_(?:kroll_)?(.+?)\.csv$", re.I)
_AUTO_OBJ = ["keypath", "path", "fullpath", "name", "valuename", "productname", "displayname", "friendlyname",
             "devicedesc", "description", "executable", "program", "filename", "servicename", "taskname", "ssid",
             "profilename", "key"]


def _plugin_name(fname):
    m = _PLUG.match(fname)
    return m.group(1) if m else re.sub(r"^\d{8,14}_", "", os.path.splitext(fname)[0])


def auto_source(path, hdr):
    """RECmd plugin result files (results_*.csv, results_kroll_*.csv) have no fixed layout:
    uses columns whose NAME looks like a time AND whose values parse as timestamps. Each time column
    becomes its own event, labelled '<plugin> - <column name>', so the meaning of every time stays visible."""
    base = os.path.basename(path)
    if not _PLUG.match(base):          # only RECmd plugin results (results_*.csv);
        return None
    cols = [norm(h) for h in hdr]
    orig = {}
    for h in hdr:
        orig.setdefault(norm(h), h)
    cand = [c for c in dict.fromkeys(cols) if c and _TIMECOL.search(c)]
    if not cand:
        return None
    pos = {c: cols.index(c) for c in cand}
    hits = set()
    try:
        with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
            r = csv.reader(f)
            next(r, None)
            for n, row in enumerate(r):
                if n >= 300:
                    break
                for c, i in pos.items():
                    if c not in hits and i < len(row) and parse_ts(row[i]) is not None:
                        hits.add(c)
    except OSError:
        return None
    tcols = [c for c in cand if c in hits]
    if not tcols:
        return None
    plugin = _plugin_name(base)
    name = "RegPlugin"
    uniq = list(dict.fromkeys(cols))

    def obj(v):
        x = v(*_AUTO_OBJ)
        if x:
            return x
        for c in uniq:
            if c and c not in tcols:
                y = v(c)
                if y:
                    return y
        return ""

    def det(v):
        parts = []
        for c in uniq:
            if c and c not in tcols:
                y = v(c)
                if y:
                    parts.append(f"{orig[c]}=" + (y if len(y) <= 200 else y[:200] + "..."))
        return "; ".join(parts)[:900]

    return dict(name=name, ts=[(c, f"{plugin} - {orig[c]}") for c in tcols], obj=obj, det=det,
                user=lambda v: v("username", "user"), auto=" (auto: time cols " + ", ".join(orig[c] for c in tcols) + ")")


# IOC matching (opt-in)
# Runs on the TEXT of each parsed row (Object + Details). It does not see file contents.
EXTRA = {"iocs": None}
EXTRA_STATS = collections.Counter()
_HASH = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})(?![0-9a-fA-F])")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
_DOMAIN = re.compile(r"(?<![a-z0-9-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?![a-z0-9-])", re.I)
_FILE_EXT = {"exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "jar", "msi", "scr", "sys", "lnk", "zip", "rar", "7z",
             "iso", "doc", "docx", "xls", "xlsx", "pdf", "txt", "tmp", "dat", "bin", "hta", "py", "sh", "log"}


def _clean_label(x):
    return re.sub(r"[,\[\]]", " ", x).strip()


def load_iocs(paths):
    """IOC list: one indicator per line; '#' starts a comment line; optional label after a TAB or ' # '.
    Types are detected: MD5/SHA1/SHA256, IPv4, domain, otherwise a case-insensitive text string."""
    hashes, ips, doms, strs = {}, {}, {}, {}
    skipped = 0
    for path in paths:
        with open(path, encoding="utf-8-sig", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = re.split(r"\t|\s+#\s+", line, maxsplit=1)
                val = parts[0].strip()
                lab = _clean_label(parts[1]).lstrip("#").strip() if len(parts) > 1 else ""
                low = val.lower()
                if re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", low):
                    hashes[low] = lab or low[:12] + "..."
                elif re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", low):
                    ips[low] = lab or low
                elif re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", low) and low.rsplit(".", 1)[1] not in _FILE_EXT:
                    doms[low] = lab or low
                elif len(low) >= 4:
                    strs[low] = lab or _clean_label(val)
                else:
                    skipped += 1
    rx = re.compile("|".join(re.escape(x) for x in sorted(strs, key=len, reverse=True)), re.I) if strs else None
    print(f"[ioc] loaded: {len(hashes)} hash, {len(ips)} IP, {len(doms)} domain, {len(strs)} string"
          + (f"  ({skipped} entries under 4 characters ignored)" if skipped else ""), file=sys.stderr)
    return dict(hashes=hashes, ips=ips, doms=doms, strs=strs, rx=rx)


@functools.lru_cache(maxsize=200000)
def _ioc_names(text):
    d, out = EXTRA["iocs"], []
    if d["hashes"]:
        out += [d["hashes"][m.lower()] for m in _HASH.findall(text) if m.lower() in d["hashes"]]
    if d["ips"]:
        out += [d["ips"][m] for m in _IPV4.findall(text) if m in d["ips"]]
    if d["doms"]:
        for m in _DOMAIN.findall(text):
            parts = m.lower().split(".")
            for i in range(len(parts) - 1):
                c = ".".join(parts[i:])
                if c in d["doms"]:
                    out.append(d["doms"][c])
                    break
    if d["rx"]:
        out += [d["strs"][m.group(0).lower()] for m in d["rx"].finditer(text)]
    return tuple(dict.fromkeys(out))


def extra_tags(obj, det):
    if not EXTRA["iocs"]:
        return []
    out = ["IOC-MATCH [%s]" % n for n in _ioc_names(obj + "\n" + det)]
    for t in out:
        EXTRA_STATS[t] += 1
    return out


def events(path, src, hdr, local_off):
    idx = {}
    for i, h in enumerate(hdr):
        idx.setdefault(norm(h), i)
    base = os.path.basename(path)
    local = src.get("local", False)
    order = "mdy"
    if src.get("tsfmt") != "webkit":
        if DATE_FORCE:
            order = DATE_FORCE
        else:
            found, ex, seen = detect_date_order(path, [idx[c] for c, _ in src["ts"] if c in idx])
            if found:
                order = found
                DATE_NOTES.append(f"{base}: dates like {ex} are read as "
                                  f"{'DD/MM/YYYY (day first)' if found == 'dmy' else 'MM/DD/YYYY (month first)'}")
            elif seen:
                DATE_NOTES.append(f"WARNING {base}: every slash date has day and month 12 or below, so DD/MM and "
                                  f"MM/DD cannot be told apart - assuming MM/DD/YYYY. If this export is day-first, "
                                  f"re-run with --date-order dmy")
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
        r = csv.reader(f)
        next(r, None)
        for n, row in enumerate(r, start=2):
            def v(*names):
                for nm in names:
                    if nm == "_file":
                        return base
                    i = idx.get(nm)
                    if i is not None and i < len(row):
                        x = row[i].strip()
                        if x:
                            return x
                return ""
            groups = {}
            for col, label in src["ts"]:
                i = idx.get(col)
                if i is None or i >= len(row):
                    continue
                if src.get("tsfmt") == "webkit":
                    dt, kind = webkit_to_dt(row[i]), "ok"
                else:
                    dt, kind = _parse(row[i], order)
                    if kind == "bad":
                        _note_bad(base, col, row[i].strip()[:40])
                if dt is None:
                    continue
                if local:
                    dt -= timedelta(hours=local_off)
                lab = label(v) if callable(label) else (v(label[1:]) if label.startswith("@") else label)
                groups.setdefault(dt, []).append(lab)
            if not groups:
                continue
            obj, det = src["obj"](v), src["det"](v)
            usr = src["user"](v) if src.get("user") else ""
            tags = ",".join(autotag(src["name"], obj, det, v) + extra_tags(obj, det))
            for dt, labs in groups.items():
                yield (dt.strftime(TS_FMT), src["name"], fmt_labels(labs),
                       obj, det, usr, tags, base, n)


class RollingWriter:
    def __init__(self, prefix, split):
        self.prefix, self.split = prefix, split
        self.part, self.n, self.f, self.w, self.files = 0, 0, None, None, []

    def _open(self):
        if self.f:
            self.f.close()
        self.part += 1
        self.n = 0
        name = f"{self.prefix}.csv" if self.part == 1 else f"{self.prefix}_part{self.part}.csv"
        self.f = open(name, "w", newline="", encoding="utf-8-sig")
        self.w = csv.writer(self.f)
        self.w.writerow(HEADER)
        self.files.append(name)

    def write(self, row):
        if self.f is None or (self.split and self.n >= self.split):
            self._open()
        self.w.writerow(row)
        self.n += 1

    def close(self):
        if self.f:
            self.f.close()


UI_CSS = r'''
:root{--bg:#f6f7f9;--panel:#fff;--text:#1d2330;--muted:#667085;--line:#e2e5ea;--accent:#2563eb;--hover:#eef3ff;--danger:#d92d20;--warn:#b54708;--dangerbg:#fee4e2;--warnbg:#fef0c7}
:root[data-theme=dark]{--bg:#0f1319;--panel:#171c24;--text:#e6e9ef;--muted:#98a2b3;--line:#2a313c;--accent:#6ea0ff;--hover:#1e2633;--danger:#ff8a80;--warn:#fdb022;--dangerbg:#4a1d1a;--warnbg:#47340f}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:13px/1.45 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
header{display:flex;align-items:center;gap:16px;padding:12px 20px;background:var(--panel);border-bottom:1px solid var(--line)}
header h1{font-size:16px;margin:0}
.meta{color:var(--muted);flex:1}
.busy{color:var(--accent);font-weight:600}
.note{background:var(--warnbg);color:var(--warn);padding:8px 20px;font-weight:600}
button,input,select{font:inherit;color:var(--text)}
.btn{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:5px 10px;cursor:pointer}
.btn:hover{border-color:var(--accent)}
.btn:disabled{opacity:.4;cursor:default}
.bar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;padding:10px 20px}
input[type=text],select{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:6px 10px}
#q{flex:1;min-width:300px}
.dt{display:inline-flex;align-items:center;gap:6px;color:var(--muted);font-size:12px}
input[type=date],input[type=number].tn{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:5px 6px;color:var(--text);color-scheme:light dark}
input.tn{width:54px;text-align:center}
.chips{padding:0 20px 8px;display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.chip{display:inline-flex;align-items:center;gap:6px;background:var(--panel);border:1px solid var(--line);border-radius:999px;padding:3px 10px;cursor:pointer;opacity:.45}
.chip.on{opacity:1;border-color:var(--accent)}
.chip i{width:9px;height:9px;border-radius:50%;display:inline-block}
.chip b{color:var(--muted);font-weight:500}
.link{background:none;border:0;color:var(--accent);cursor:pointer;padding:2px 6px}
.tog{background:none;border:0;cursor:pointer;color:var(--muted);font-size:11px;text-transform:uppercase;padding:0 6px 0 0}
.tog:hover{color:var(--accent)}
.sum{display:none;color:var(--muted);font-size:12px}
.chips.collapsed .sum,#histwrap.collapsed .sum{display:inline}
.chips.collapsed .chip,.chips.collapsed .link{display:none}
#histwrap{padding:0 20px 10px}
#histwrap.collapsed #hist,#histwrap.collapsed .axis{display:none}
#hist{display:flex;align-items:flex-end;gap:2px;height:64px;background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:4px}
#hist div{flex:1;background:var(--accent);opacity:.35;min-height:1px;cursor:pointer;border-radius:2px 2px 0 0}
#hist div:hover{opacity:.8}
.axis{display:flex;justify-content:space-between;color:var(--muted);font-size:11px;padding-top:2px}
table{table-layout:fixed;border-collapse:collapse;background:var(--panel)}
thead th{position:sticky;top:0;background:var(--panel);text-align:left;padding:7px 8px 6px;border-bottom:2px solid var(--line);z-index:2;font-weight:600}
.th{display:flex;align-items:center;justify-content:space-between;gap:4px}
.vbtn{background:none;border:1px solid transparent;border-radius:4px;cursor:pointer;color:var(--muted);padding:0 4px;font-size:11px}
.vbtn:hover{border-color:var(--accent);color:var(--accent)}
.vbtn.on{background:var(--accent);color:#fff}
.cf{display:block;width:100%;margin-top:4px;padding:3px 6px;font-size:12px;font-weight:400}
.rz{position:absolute;right:0;top:0;bottom:0;width:7px;cursor:col-resize}
.rz:hover,.rz:active{background:var(--accent);opacity:.5}
td{padding:5px 8px;border-bottom:1px solid var(--line);vertical-align:top;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
tbody tr{cursor:pointer}
tbody tr:hover{background:var(--hover)}
tr.tagged td:first-child{box-shadow:inset 3px 0 0 var(--danger)}
body.wrapon td{white-space:normal;word-break:break-word}
.ts{font-family:ui-monospace,Consolas,monospace;font-size:12px}
.src{color:#fff;border-radius:4px;padding:1px 7px;font-size:11px;font-weight:600}
.tag{display:inline-block;border-radius:4px;padding:0 6px;margin:0 4px 2px 0;font-size:11px;font-weight:600}
.tag.d{background:var(--dangerbg);color:var(--danger)}
.tag.w{background:var(--warnbg);color:var(--warn)}
mark{background:#fde047;color:#111;border-radius:2px}
.pager{display:flex;gap:8px;align-items:center;padding:10px 20px}
.empty{padding:40px;text-align:center;color:var(--muted)}
#drawer{position:fixed;top:0;right:-580px;width:560px;max-width:100vw;height:100vh;background:var(--panel);border-left:1px solid var(--line);box-shadow:-8px 0 24px rgba(0,0,0,.25);transition:right .15s;overflow:auto;z-index:10;padding:16px}
#drawer.open{right:0}
.k{color:var(--muted);font-size:11px;text-transform:uppercase;margin-top:12px}
.v{white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,Consolas,monospace;font-size:12px}
#vpop{position:absolute;z-index:30;width:340px;background:var(--panel);border:1px solid var(--line);border-radius:8px;box-shadow:0 8px 28px rgba(0,0,0,.28);padding:10px}
#vpop[hidden]{display:none}
#vpop h4{margin:0 0 6px;font-size:13px}
#vsearch{width:100%}
#vlist{max-height:260px;overflow:auto;border:1px solid var(--line);border-radius:6px;margin:8px 0}
.vi{display:flex;gap:6px;padding:3px 6px;align-items:center;cursor:pointer}
.vi:hover{background:var(--hover)}
.vi .vt{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.vi b{color:var(--muted);font-weight:500}
.vrow{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:6px}
.vhint{color:var(--muted);font-size:11px;margin-top:4px}
'''

UI_TEMPLATE = r'''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>__CSS__</style></head><body>
<header><h1 id="ttl"></h1><div class="meta" id="meta"></div><span class="busy" id="busy"></span>
<button class="btn" id="rw" title="Reset column widths">Reset widths</button>
<button class="btn" id="exp">Export filtered CSV</button><button class="btn" id="theme">Light / Dark</button></header>
<div class="note" id="note" hidden></div>
<div class="bar">
<input type="text" id="q" placeholder='Search: words (all must match), -exclude, "exact phrase", * and ? wildcards   ( / to focus, Enter = run now )'>
<span class="dt" id="from">From (UTC) <input type="date" class="d" title="calendar"><input type="number" class="tn h" min="0" max="23" placeholder="hh" title="hour 0-23">:<input type="number" class="tn m" min="0" max="59" placeholder="mm" title="minute 0-59">:<input type="number" class="tn s" min="0" max="59" placeholder="ss" title="second 0-59"></span>
<span class="dt" id="to">To (UTC) <input type="date" class="d" title="calendar"><input type="number" class="tn h" min="0" max="23" placeholder="hh" title="hour 0-23">:<input type="number" class="tn m" min="0" max="59" placeholder="mm" title="minute 0-59">:<input type="number" class="tn s" min="0" max="59" placeholder="ss" title="second 0-59"></span>
<label><input type="checkbox" id="tg"> Tagged only</label>
<label><input type="checkbox" id="wr"> Wrap text</label>
<button class="btn" id="sort">Oldest first</button>
<select id="size"><option>100</option><option selected>200</option><option>500</option><option>1000</option></select>
<button class="btn" id="clrt">Clear time</button>
<button class="btn" id="clr">Reset filters</button></div>
<div class="chips" id="srcchips"></div>
<div class="chips" id="tagchips"></div>
<div id="histwrap"><button class="tog" data-tog="histwrap" id="histtog">&#9662; Timeline</button><span class="sum" id="histsum"></span>
<div id="hist"></div>
<div class="axis"><span id="ax1"></span><span>click a bar to zoom into that period (it re-bins finer)</span><span id="ax2"></span></div></div>
<table id="tbl"><colgroup id="cg"></colgroup><thead><tr id="hr"></tr></thead><tbody id="rows"></tbody></table>
<div class="empty" id="empty" hidden>No rows match the current filters.</div>
<div class="pager"><button class="btn" id="first">&laquo;</button><button class="btn" id="prev">&lsaquo; Prev</button>
<span id="pinfo"></span><button class="btn" id="next">Next &rsaquo;</button><button class="btn" id="last">&raquo;</button></div>
<aside id="drawer"><button class="btn" id="dclose">Close (Esc)</button> <button class="btn" id="dcopy">Copy row</button><div id="dbody"></div></aside>
<div id="vpop" hidden>
<h4>Filter: <span id="vtitle"></span></h4>
<input type="text" id="vsearch" placeholder='search values  (* ? wildcards)'>
<div id="vlist"></div>
<div class="vrow"><label><input type="radio" name="vmode" value="in" checked> Include only checked</label>
<label><input type="radio" name="vmode" value="ex"> Exclude checked</label></div>
<div class="vhint" id="vcount"></div>
<div class="vrow"><button class="btn" id="vall">Check all shown</button><button class="btn" id="vnone">Uncheck all</button>
<button class="btn" id="vapply" style="background:var(--accent);color:#fff">Apply</button><button class="btn" id="vremove">Remove filter</button></div>
</div>
<script>
__COMMON__
</script>
<script>
__BACKEND__
</script>
<script>
(function(){
const COLS=[['ts','Timestamp (UTC)'],['src','Source'],['ev','Event'],['obj','Object'],['det','Details'],['usr','User'],['tags','Tags']];
const KEYS=COLS.map(c=>c[0]);
const HDR=['Timestamp_UTC','Source','EventType','Object','Details','User','Tags','SourceFile','SourceRow'];
const $=s=>document.querySelector(s);
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const PAL=['#2563eb','#7c3aed','#db2777','#ea580c','#059669','#0891b2','#ca8a04','#475569','#be123c','#4d7c0f','#9333ea','#0f766e','#b45309','#1d4ed8'];
const DANGER=new Set(__DANGER__);
const isHigh=t=>DANGER.has(t)||/^IOC-MATCH/.test(t);
const COL={srcchips:false,tagchips:false,histwrap:false};
const WEIGHTS=[190,95,230,270,420,100,210];
let META=null,SRC=[],SC={},TAGS=[],TCNT={};
const st={src:new Set(),tags:new Set(),tagged:false,q:'',from:'',to:'',page:0,size:200,desc:false,cf:['','','','','','',''],vf:{}};
let total=0,pageRows=[],re=null,seq=0,ctrl=null,curRow=-1,widths=[];
let vp={col:null,vals:new Set(),mode:'in',shown:[]};

const p2=n=>String(n).padStart(2,'0');
/* calendar + hh:mm:ss boxes <-> 'YYYY-MM-DD HH:MM:SS' (empty boxes: 00:00:00 for From, 23:59:59 for To) */
function readDT(id,isEnd){const g=c=>$('#'+id+' .'+c).value,d=g('d');if(!d)return '';
  const f=(c,def)=>{const v=g(c);return v===''?def:p2(Math.max(0,Math.min(c==='h'?23:59,+v)))};
  return d+' '+f('h',isEnd?'23':'00')+':'+f('m',isEnd?'59':'00')+':'+f('s',isEnd?'59':'00')}
function setDT(id,str){const e=$('#'+id);if(!str){e.querySelectorAll('input').forEach(i=>i.value='');return}
  e.querySelector('.d').value=str.slice(0,10);e.querySelector('.h').value=str.slice(11,13);
  e.querySelector('.m').value=str.slice(14,16);e.querySelector('.s').value=str.slice(17,19)}
function F(){const vf={};for(const k in st.vf)vf[k]={mode:st.vf[k].mode,vals:[...st.vf[k].vals]};
  return{src:st.src.size===SRC.length?null:[...st.src],tags:[...st.tags],tagged:st.tagged,q:st.q.trim(),from:st.from.trim(),to:st.to.trim(),cf:st.cf.map(x=>x.trim()),vf,desc:st.desc}}
function showErr(m){const n=$('#note');if(m){n.textContent=m;n.hidden=false}else if(!META||!META.note){n.hidden=true}}
function hl(s){if(!re)return esc(s);let out='',last=0;s.replace(re,(m,off)=>{if(!m.length)return m;out+=esc(s.slice(last,off))+'<mark>'+esc(m)+'</mark>';last=off+m.length;return m});return out+esc(s.slice(last))}
const fmt=ms=>new Date(ms).toISOString().replace('T',' ').slice(0,19);
function buildRe(){const parts=[];
  tok(st.q).forEach(t=>{if(t.neg)return;let r=t.raw;
    if(/[*?]/.test(r)){r=r.replace(/^\*+|\*+$/g,'');if(!r)return;r=r.replace(/[.+^${}()|[\]\\]/g,'\\$&').replace(/\*/g,'.*?').replace(/\?/g,'.')}
    else r=r.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
    parts.push(r)});
  re=parts.length?new RegExp(parts.join('|'),'gi'):null}
function calcTags(){TCNT={};SRC.forEach(s=>{if(!st.src.has(s))return;const m=(META.tags_by_source||{})[s]||{};for(const t in m)TCNT[t]=(TCNT[t]||0)+m[t]});
  TAGS=Object.keys(TCNT).sort((a,b)=>TCNT[b]-TCNT[a]);[...st.tags].forEach(t=>{if(!(t in TCNT))st.tags.delete(t)})}

async function apply(reset){
  if(reset)st.page=0;
  const my=++seq;if(ctrl)ctrl.abort();ctrl=new AbortController();
  $('#busy').textContent='Working...';showErr('');
  try{buildRe();const f=F();const h=await B.hist(f,ctrl.signal);if(my!==seq)return;
    total=h.total;drawHist(h);await loadRows(my,f)}
  catch(e){if(e.name!=='AbortError'){showErr(e.message);$('#busy').textContent=''}}
}
async function loadRows(my,f){
  const pages=Math.max(1,Math.ceil(total/st.size));
  if(st.page>=pages)st.page=pages-1;if(st.page<0)st.page=0;
  const d=await B.rows(f||F(),st.page*st.size,st.size,ctrl.signal);
  if(my!==seq)return;
  pageRows=d.rows;render(d.ms);$('#busy').textContent='';
}
function go(page){st.page=page;const my=++seq;if(ctrl)ctrl.abort();ctrl=new AbortController();
  $('#busy').textContent='Working...';
  loadRows(my).catch(e=>{if(e.name!=='AbortError'){showErr(e.message);$('#busy').textContent=''}})}
function drawHist(h){
  const N=h.counts.length,m=Math.max(1,...h.counts),span=h.mx-h.mn;let o='';
  for(let b=0;b<N;b++){const s=h.mn+span*b/N,e=h.mn+span*(b+1)/N,c=h.counts[b];
    o+='<div style="height:'+(c?Math.max(3,Math.round(c/m*100)):0)+'%" data-s="'+fmt(s*1000)+'" data-e="'+fmt(e*1000)+'" title="'+fmt(s*1000)+'  to  '+fmt(e*1000)+'&#10;'+c.toLocaleString()+' events"></div>'}
  $('#hist').innerHTML=o;$('#ax1').textContent=fmt(h.mn*1000);$('#ax2').textContent=fmt(h.mx*1000);
  $('#histsum').textContent=fmt(h.mn*1000)+'  to  '+fmt(h.mx*1000)+'   ('+h.total.toLocaleString()+' events)';
}
function render(ms){
  const pages=Math.max(1,Math.ceil(total/st.size)),a=st.page*st.size,b=a+pageRows.length;let h='';
  pageRows.forEach((r,i)=>{
    const tg=r[6]?r[6].split(',').map(t=>'<span class="tag '+(isHigh(t)?'d':'w')+'">'+esc(t)+'</span>').join(''):'';
    h+='<tr data-i="'+i+'"'+(r[6]?' class="tagged"':'')+'><td class="ts">'+esc(r[0])+'</td><td><span class="src" style="background:'+(SC[r[1]]||'#475569')+'">'+esc(r[1])+'</span></td><td title="'+esc(r[2])+'">'+hl(r[2])+'</td><td title="'+esc(r[3])+'">'+hl(r[3])+'</td><td title="'+esc(r[4])+'">'+hl(r[4])+'</td><td title="'+esc(r[5])+'">'+esc(r[5])+'</td><td>'+tg+'</td></tr>'});
  $('#rows').innerHTML=h;$('#empty').hidden=total>0;
  $('#pinfo').textContent=total?('Rows '+(a+1).toLocaleString()+' - '+b.toLocaleString()+' of '+total.toLocaleString()+'   (page '+(st.page+1)+'/'+pages.toLocaleString()+')'+(ms!==undefined?'   '+ms+' ms':'')):'0 rows';
  ['first','prev'].forEach(id=>$('#'+id).disabled=st.page===0);
  ['next','last'].forEach(id=>$('#'+id).disabled=st.page>=pages-1);
}
function chips(){
  calcTags();
  $('#srcchips').classList.toggle('collapsed',COL.srcchips);$('#tagchips').classList.toggle('collapsed',COL.tagchips);
  $('#histwrap').classList.toggle('collapsed',COL.histwrap);$('#histtog').textContent=(COL.histwrap?'\u25B8':'\u25BE')+' Timeline';
  $('#srcchips').innerHTML='<button class="tog" data-tog="srcchips">'+(COL.srcchips?'\u25B8':'\u25BE')+' Source</button><span class="sum">'+st.src.size+' of '+SRC.length+' selected</span>'+SRC.map(s=>'<button class="chip'+(st.src.has(s)?' on':'')+'" data-s="'+esc(s)+'"><i style="background:'+SC[s]+'"></i>'+esc(s)+' <b>'+META.sources[s].toLocaleString()+'</b></button>').join('')+'<button class="link" id="srcall">all</button><button class="link" id="srcnone">none</button>';
  $('#tagchips').innerHTML=TAGS.length?('<button class="tog" data-tog="tagchips">'+(COL.tagchips?'\u25B8':'\u25BE')+' Tags</button><span class="sum">'+(st.tags.size?st.tags.size+' selected':'none selected')+' - '+TAGS.length+' available</span>'+TAGS.map(t=>'<button class="chip'+(st.tags.has(t)?' on':'')+'" data-t="'+esc(t)+'" style="opacity:1;'+(st.tags.has(t)?'':'border-style:dashed')+'">'+esc(t)+' <b>'+TCNT[t].toLocaleString()+'</b></button>').join('')+'<button class="link" id="tagnone">clear</button>'):'';
}
function buildHead(){
  $('#hr').innerHTML=COLS.map((c,i)=>'<th><div class="th"><span>'+c[1]+'</span>'+(i>0?'<button class="vbtn" data-v="'+c[0]+'" title="Excel-style filter: include / exclude values">&#9662;</button>':'')+'</div><input class="cf" data-c="'+i+'" type="text" placeholder="filter  * ? -not"><div class="rz" data-c="'+i+'"></div></th>').join('');
}
function updateVBtns(){document.querySelectorAll('.vbtn').forEach(b=>{const v=st.vf[b.dataset.v];b.classList.toggle('on',!!v);b.title=v?((v.mode==='in'?'Including ':'Excluding ')+v.vals.size+' value(s)'):'Excel-style filter: include / exclude values'})}
/* ---- column widths ---- */
function defaultWidths(){const avail=Math.max(window.innerWidth-24,900),tot=WEIGHTS.reduce((a,b)=>a+b,0);return WEIGHTS.map(w=>Math.floor(w*avail/tot))}
function applyWidths(){$('#cg').innerHTML=widths.map(w=>'<col style="width:'+w+'px">').join('');$('#tbl').style.width=widths.reduce((a,b)=>a+b,0)+'px'}
function saveWidths(){try{localStorage.setItem('dfir_cols_v1',JSON.stringify(widths))}catch(e){}}
function initWidths(){let sv=null;try{sv=JSON.parse(localStorage.getItem('dfir_cols_v1'))}catch(e){}
  widths=(Array.isArray(sv)&&sv.length===7&&sv.every(x=>x>=40))?sv:defaultWidths();applyWidths()}
/* ---- Excel-style value popup ---- */
const pop=$('#vpop');
function closeVP(){pop.hidden=true}
async function openVP(key,btn){
  vp.col=key;const cur=st.vf[key];vp.vals=new Set(cur?cur.vals:[]);vp.mode=cur?cur.mode:'in';
  $('#vtitle').textContent=COLS[KEYS.indexOf(key)][1];$('#vsearch').value='';
  document.querySelectorAll('input[name=vmode]').forEach(r=>r.checked=r.value===vp.mode);
  const r=btn.getBoundingClientRect();
  pop.style.left=Math.max(4,Math.min(r.left+window.scrollX,window.innerWidth-360))+'px';pop.style.top=(r.bottom+window.scrollY+4)+'px';
  pop.hidden=false;await loadValues('');
}
async function loadValues(search){
  $('#vlist').innerHTML='<div class="vi">Loading...</div>';let items;
  try{if(vp.col==='tags'){const qs=tok(search).map(t=>mkTerm(t.raw));
        items=TAGS.filter(t=>qs.every(f=>f(t.toLowerCase()))).map(t=>({v:t,c:TCNT[t]}))}
      else items=await B.values(F(),vp.col,search)}
  catch(e){$('#vlist').textContent=e.message;return}
  vp.shown=items;renderVP();
}
function renderVP(){
  $('#vlist').innerHTML=vp.shown.map((it,i)=>'<label class="vi"><input type="checkbox" data-i="'+i+'"'+(vp.vals.has(it.v)?' checked':'')+'><span class="vt" title="'+esc(it.v)+'">'+(it.v===''?'(blank)':esc(it.v))+'</span><b>'+Number(it.c).toLocaleString()+'</b></label>').join('')||'<div class="vi">No values</div>';
  $('#vcount').textContent=vp.vals.size+' checked'+(vp.shown.length>=300?'  |  list limited to the top 300 - use the search box':'');
}
function openRow(i){
  const r=pageRows[i],names=['Timestamp (UTC)','Source','Event','Object','Details','User','Tags','Source file','Source row'];
  curRow=i;$('#dbody').innerHTML=names.map((n,k)=>'<div class="k">'+n+'</div><div class="v">'+esc(r[k])+'</div>').join('');
  $('#drawer').classList.add('open');
}
function copyText(t){
  if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(t);return}
  const x=document.createElement('textarea');x.value=t;document.body.appendChild(x);x.select();document.execCommand('copy');x.remove();
}
let tmr;const deb=(f,ms)=>{clearTimeout(tmr);tmr=setTimeout(f,ms||450)};
function wire(){
  $('#theme').onclick=()=>{const d=document.documentElement.dataset;d.theme=d.theme==='dark'?'light':'dark'};
  $('#rw').onclick=()=>{try{localStorage.removeItem('dfir_cols_v1')}catch(e){}widths=defaultWidths();applyWidths()};
  $('#q').addEventListener('input',e=>{st.q=e.target.value;deb(()=>apply(true))});
  $('#q').addEventListener('keydown',e=>{if(e.key==='Enter'){clearTimeout(tmr);st.q=e.target.value;apply(true)}});
  ['from','to'].forEach(id=>$('#'+id).addEventListener('input',()=>{st[id]=readDT(id,id==='to');deb(()=>apply(true),250)}));
  $('#tg').onchange=e=>{st.tagged=e.target.checked;apply(true)};
  $('#wr').onchange=e=>document.body.classList.toggle('wrapon',e.target.checked);
  $('#sort').onclick=e=>{st.desc=!st.desc;e.target.textContent=st.desc?'Newest first':'Oldest first';apply(true)};
  $('#size').onchange=e=>{st.size=+e.target.value;apply(true)};
  $('#hr').addEventListener('input',e=>{const c=e.target.dataset.c;if(c===undefined||!e.target.classList.contains('cf'))return;st.cf[+c]=e.target.value;deb(()=>apply(true))});
  $('#clrt').onclick=()=>{st.from='';st.to='';setDT('from','');setDT('to','');apply(true)};
  $('#clr').onclick=()=>{st.src=new Set(SRC);st.tags=new Set();st.tagged=false;st.q='';st.from='';st.to='';st.cf=['','','','','','',''];st.vf={};
    document.querySelectorAll('.cf').forEach(i=>i.value='');$('#q').value='';setDT('from','');setDT('to','');$('#tg').checked=false;updateVBtns();chips();apply(true)};
  $('#srcchips').addEventListener('click',e=>{const b=e.target.closest('button');if(!b||b.dataset.tog)return;
    if(b.id==='srcall')st.src=new Set(SRC);else if(b.id==='srcnone')st.src=new Set();
    else if(b.dataset.s){st.src.has(b.dataset.s)?st.src.delete(b.dataset.s):st.src.add(b.dataset.s)}
    chips();apply(true)});
  $('#tagchips').addEventListener('click',e=>{const b=e.target.closest('button');if(!b||b.dataset.tog)return;
    if(b.id==='tagnone')st.tags=new Set();
    else if(b.dataset.t){st.tags.has(b.dataset.t)?st.tags.delete(b.dataset.t):st.tags.add(b.dataset.t)}
    chips();apply(true)});
  $('#hist').addEventListener('click',e=>{const d=e.target.closest('div[data-s]');if(!d)return;
    st.from=d.dataset.s;st.to=d.dataset.e;setDT('from',st.from);setDT('to',st.to);apply(true)});
  $('#rows').addEventListener('click',e=>{const tr=e.target.closest('tr');if(tr)openRow(+tr.dataset.i)});
  $('#first').onclick=()=>go(0);$('#prev').onclick=()=>go(st.page-1);$('#next').onclick=()=>go(st.page+1);
  $('#last').onclick=()=>go(Math.max(0,Math.ceil(total/st.size)-1));
  $('#dclose').onclick=()=>$('#drawer').classList.remove('open');
  $('#dcopy').onclick=()=>{if(curRow>=0)copyText(HDR.map((h,k)=>h+': '+pageRows[curRow][k]).join('\n'))};
  $('#exp').onclick=()=>B.exportCsv(F());
  /* collapse toggles (source / tags / timeline) */
  document.addEventListener('click',e=>{
    const t=e.target.closest('.tog');if(t){COL[t.dataset.tog]=!COL[t.dataset.tog];chips();return}
    const vb=e.target.closest('.vbtn');if(vb){if(!pop.hidden&&vp.col===vb.dataset.v)closeVP();else openVP(vb.dataset.v,vb);return}
  });
  document.addEventListener('mousedown',e=>{if(!pop.hidden&&!e.target.closest('#vpop')&&!e.target.closest('.vbtn'))closeVP()});
  /* column resize */
  document.addEventListener('mousedown',e=>{const z=e.target.closest('.rz');if(!z)return;e.preventDefault();
    const c=+z.dataset.c,x0=e.pageX,w0=widths[c];
    const mv=ev=>{widths[c]=Math.max(40,w0+ev.pageX-x0);applyWidths()};
    const up=()=>{document.removeEventListener('mousemove',mv);document.removeEventListener('mouseup',up);saveWidths()};
    document.addEventListener('mousemove',mv);document.addEventListener('mouseup',up)});
  /* value popup */
  $('#vsearch').addEventListener('input',e=>deb(()=>loadValues(e.target.value),300));
  $('#vlist').addEventListener('change',e=>{const i=e.target.dataset.i;if(i===undefined)return;const v=vp.shown[+i].v;e.target.checked?vp.vals.add(v):vp.vals.delete(v);renderVPcount()});
  document.querySelectorAll('input[name=vmode]').forEach(r=>r.onchange=()=>vp.mode=r.value);
  $('#vall').onclick=()=>{vp.shown.forEach(it=>vp.vals.add(it.v));renderVP()};
  $('#vnone').onclick=()=>{vp.vals.clear();renderVP()};
  $('#vapply').onclick=()=>{if(vp.vals.size)st.vf[vp.col]={mode:vp.mode,vals:new Set(vp.vals)};else delete st.vf[vp.col];closeVP();updateVBtns();apply(true)};
  $('#vremove').onclick=()=>{delete st.vf[vp.col];closeVP();updateVBtns();apply(true)};
  document.addEventListener('keydown',e=>{
    if(e.key==='Escape'){$('#drawer').classList.remove('open');closeVP()}
    if(e.key==='/'&&document.activeElement.tagName!=='INPUT'){e.preventDefault();$('#q').focus()}});
}
function renderVPcount(){$('#vcount').textContent=vp.vals.size+' checked'+(vp.shown.length>=300?'  |  list limited to the top 300 - use the search box':'')}
document.documentElement.dataset.theme=matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light';
B.meta().then(m=>{
  META=m;SRC=Object.keys(m.sources).sort();SRC.forEach((s,i)=>SC[s]=PAL[i%PAL.length]);st.src=new Set(SRC);
  $('#ttl').textContent=m.title;document.title=m.title;
  $('#meta').textContent=(m.shown!==undefined)?('Showing '+m.shown.toLocaleString()+' of '+m.total.toLocaleString()+' timeline rows  |  generated '+m.generated):(m.total.toLocaleString()+' rows loaded from CSV  |  indexed '+m.generated);
  if(m.note){$('#note').textContent=m.note;$('#note').hidden=false}
  buildHead();initWidths();wire();chips();apply(true);
}).catch(e=>showErr('Cannot load: '+e.message));
})();
</script></body></html>
'''

UI_COMMON_JS = r'''
function tok(s){const out=[],rx=/(-?)(?:"([^"]*)"|(\S+))/g;let m;
  while((m=rx.exec(s||''))){const raw=(m[2]!==undefined?m[2]:m[3]).toLowerCase();if(raw)out.push({neg:m[1]==='-',raw})}return out}
function mkTerm(raw){
  if(/[*?]/.test(raw)){const rx=new RegExp(raw.replace(/[.+^${}()|[\]\\]/g,'\\$&').replace(/\*/g,'.*').replace(/\?/g,'.'));return h=>rx.test(h)}
  return h=>h.indexOf(raw)>=0}
const TS0='0000-01-01 00:00:00.000000',TS1='9999-12-31 23:59:59.999999';
function padT(v,tpl){v=v.trim().replace('T',' ');return v+tpl.slice(v.length)}
'''

BACKEND_SERVER = r'''
const B=(function(){
  const SEP='\x1f';
  function qs(f,extra){const p=new URLSearchParams();
    if(f.src!==null)p.set('src',f.src.join(SEP));
    if(f.tags.length)p.set('tags',f.tags.join(SEP));
    if(f.tagged)p.set('tagged','1');if(f.q)p.set('q',f.q);if(f.from)p.set('from',f.from);if(f.to)p.set('to',f.to);
    ['ts','src','ev','obj','det','usr','tags'].forEach((k,i)=>{if(f.cf[i])p.set('c_'+k,f.cf[i])});
    for(const k in f.vf){const v=f.vf[k];if(v.vals.length)p.set((v.mode==='in'?'vi_':'vx_')+k,v.vals.map(x=>'~'+x).join(SEP))}
    if(f.desc)p.set('desc','1');
    for(const k in (extra||{}))p.set(k,extra[k]);
    return p}
  async function get(path,p,signal){const r=await fetch(path+'?'+p.toString(),{signal});if(!r.ok)throw new Error(await r.text());return r.json()}
  return{
    meta:()=>fetch('/api/meta').then(r=>r.json()),
    hist:(f,sig)=>get('/api/hist',qs(f),sig),
    rows:(f,off,lim,sig)=>get('/api/rows',qs(f,{offset:off,limit:lim}),sig),
    values:(f,col,search,sig)=>get('/api/values',qs(f,{col:col,vq:search||''}),sig),
    exportCsv:f=>{window.location='/api/export?'+qs(f).toString()}
  }})();
'''

BACKEND_EMBED = r'''
const B=(function(){
  const DATA=__DATA__,M0=__META__,LOW=new Set(__LOW__);
  const KEYS=['ts','src','ev','obj','det','usr','tags'];
  const hiTag=t=>!!t&&t.split(',').some(x=>!LOW.has(x));
  const T=new Float64Array(DATA.length),HAY=new Array(DATA.length),SCNT={},TBS={};
  let mnT=Infinity,mxT=-Infinity;
  DATA.forEach((r,i)=>{
    T[i]=Date.parse(r[0].slice(0,19).replace(' ','T')+'Z')/1000;if(T[i]<mnT)mnT=T[i];if(T[i]>mxT)mxT=T[i];
    HAY[i]=(r[0]+' '+r[1]+' '+r[2]+' '+r[3]+' '+r[4]+' '+r[5]+' '+r[6]).toLowerCase();
    SCNT[r[1]]=(SCNT[r[1]]||0)+1;
    if(r[6]){const m=TBS[r[1]]||(TBS[r[1]]={});r[6].split(',').forEach(t=>m[t]=(m[t]||0)+1)}});
  const meta=Object.assign({},M0,{sources:SCNT,tags_by_source:TBS});
  const terms=s=>tok(s).map(t=>({neg:t.neg,fn:mkTerm(t.raw)}));
  function compile(f,skip){
    const srcSet=f.src===null?null:new Set(f.src),tagSet=f.tags.length?new Set(f.tags):null,qt=terms(f.q);
    const cfs=f.cf.map((x,i)=>KEYS[i]===skip?[]:terms(x));
    const vfs=[];for(const k in f.vf){if(k===skip||!f.vf[k].vals.length)continue;vfs.push([KEYS.indexOf(k),f.vf[k].mode,new Set(f.vf[k].vals)])}
    const lo=f.from?padT(f.from,TS0):'',hi=f.to?padT(f.to,TS1):'';
    return i=>{
      const r=DATA[i];
      if(srcSet&&!srcSet.has(r[1]))return false;
      if(f.tagged&&!hiTag(r[6]))return false;
      if(tagSet&&!(r[6]&&r[6].split(',').some(t=>tagSet.has(t))))return false;
      const h=HAY[i];
      for(const t of qt){if(t.fn(h)===t.neg)return false}
      for(let c=0;c<7;c++){const ts=cfs[c];if(!ts.length)continue;const hc=String(r[c]).toLowerCase();for(const t of ts){if(t.fn(hc)===t.neg)return false}}
      for(const v of vfs){const c=v[0],mode=v[1],set=v[2];
        if(c===6){const any=!!r[6]&&r[6].split(',').some(x=>set.has(x));if(mode==='in'?!any:any)return false}
        else{const has=set.has(r[c]);if(mode==='in'?!has:has)return false}}
      if(lo&&r[0]<lo)return false;if(hi&&r[0]>hi)return false;
      return true}}
  const sec=s=>Date.parse(padT(s,s.length>10?TS1:TS0).slice(0,19).replace(' ','T')+'Z')/1000;
  function csvOf(idx){
    const q=v=>'"'+String(v).replace(/"/g,'""')+'"';
    const lines=[['Timestamp_UTC','Source','EventType','Object','Details','User','Tags','SourceFile','SourceRow'].map(q).join(',')];
    idx.forEach(i=>lines.push(DATA[i].map(q).join(',')));return lines.join('\r\n')}
  return{
    meta:()=>Promise.resolve(meta),
    hist:async f=>{const ok=compile(f);let mn=f.from?sec(f.from):mnT,mx=f.to?sec(padT(f.to,TS1)):mxT;
      if(mx<=mn)mx=mn+1;const span=mx-mn,counts=new Array(80).fill(0);let total=0;
      for(let i=0;i<DATA.length;i++){if(!ok(i))continue;total++;counts[Math.max(0,Math.min(79,Math.floor((T[i]-mn)*80/span)))]++}
      return{total,counts,mn,mx}},
    rows:async(f,off,lim)=>{const ok=compile(f),t0=Date.now(),rows=[];let n=0;
      const N=DATA.length;
      for(let k=0;k<N&&rows.length<lim;k++){const i=f.desc?N-1-k:k;if(!ok(i))continue;if(n++<off)continue;rows.push(DATA[i])}
      return{rows,ms:Date.now()-t0}},
    values:async(f,key,search)=>{const ok=compile(f,key),c=KEYS.indexOf(key),cnt=new Map(),sq=terms(search);
      for(let i=0;i<DATA.length;i++){if(!ok(i))continue;const v=DATA[i][c];cnt.set(v,(cnt.get(v)||0)+1)}
      let arr=[...cnt.entries()].map(e=>({v:e[0],c:e[1]}));
      if(sq.length)arr=arr.filter(it=>{const h=String(it.v).toLowerCase();return sq.every(t=>t.fn(h)!==t.neg)});
      arr.sort((a,b)=>b.c-a.c);return arr.slice(0,300)},
    exportCsv:f=>{const ok=compile(f),idx=[];for(let k=0;k<DATA.length;k++){const i=f.desc?DATA.length-1-k:k;if(ok(i))idx.push(i)}
      const a=document.createElement('a');a.href=URL.createObjectURL(new Blob(['\ufeff'+csvOf(idx)],{type:'text/csv'}));a.download='filtered_timeline.csv';a.click()}
  }})();
'''


def _assemble(backend, title, danger_low=True):
    page = (UI_TEMPLATE.replace("__CSS__", UI_CSS).replace("__COMMON__", UI_COMMON_JS)
            .replace("__BACKEND__", backend).replace("__TITLE__", html_escape(title))
            .replace("__DANGER__", json.dumps(sorted(HIGH_TAGS))).replace("__LOW__", json.dumps(sorted(LOW_TAGS))))
    return page


def build_html(rows, path, meta):
    data = json.dumps([list(r) for r in rows], separators=(",", ":")).replace("</", "<\\/")
    metaj = json.dumps(meta).replace("</", "<\\/")
    backend = BACKEND_EMBED.replace("__META__", metaj)
    page = _assemble(backend, meta["title"]).replace("__DATA__", data)
    with open(path, "w", encoding="utf-8") as f:
        f.write(page)


# server mode
INDEX_VER = 3
_day_cache = {}
TPL_START = "0000-01-01 00:00:00.000000"
TPL_END = "9999-12-31 23:59:59.999999"
HAY = "(ts||' '||src||' '||ev||' '||obj||' '||det||' '||usr||' '||tags)"
_TIME_OK = re.compile(r"^\d{4}(-\d{2}(-\d{2}([ T]\d{2}(:\d{2}(:\d{2}(\.\d{1,6})?)?)?)?)?)?$")


def epoch_of(ts):
    """'YYYY-MM-DD HH:MM:SS[.ffffff]' (UTC) -> integer epoch seconds."""
    d = ts[:10]
    base = _day_cache.get(d)
    if base is None:
        base = (date(int(d[:4]), int(d[5:7]), int(d[8:10])).toordinal() - 719163) * 86400
        _day_cache[d] = base
    return base + int(ts[11:13]) * 3600 + int(ts[14:16]) * 60 + int(ts[17:19])


def find_csv_parts(prefix):
    base = prefix[:-4] if prefix.lower().endswith(".csv") else prefix
    files = []
    if os.path.exists(base + ".csv"):
        files.append(base + ".csv")
        k = 2
        while os.path.exists(f"{base}_part{k}.csv"):
            files.append(f"{base}_part{k}.csv")
            k += 1
    return base, files


def build_index(files, dbpath, sig):
    if os.path.exists(dbpath):
        os.remove(dbpath)
    con = sqlite3.connect(dbpath)
    con.execute("PRAGMA journal_mode=OFF")
    con.execute("PRAGMA synchronous=OFF")
    con.execute("CREATE TABLE e(id INTEGER PRIMARY KEY, ts TEXT, t INTEGER, src TEXT, ev TEXT, "
                "obj TEXT, det TEXT, usr TEXT, tags TEXT, f TEXT, n INTEGER, hi INTEGER)")
    srcs, tags = collections.Counter(), collections.Counter()
    tsrc = collections.defaultdict(collections.Counter)
    total, mn, mx, batch = 0, None, None, []
    ins = "INSERT INTO e VALUES (NULL,?,?,?,?,?,?,?,?,?,?,?)"
    for path in files:
        print(f"[index] reading {path}", file=sys.stderr)
        with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
            r = csv.reader(fh)
            next(r, None)
            for row in r:
                if len(row) < 9:
                    continue
                try:
                    t = epoch_of(row[0])
                except Exception:
                    continue
                srcs[row[1]] += 1
                if row[6]:
                    for x in row[6].split(","):
                        tags[x] += 1
                        tsrc[row[1]][x] += 1
                mn = t if mn is None or t < mn else mn
                mx = t if mx is None or t > mx else mx
                batch.append((row[0], t, row[1], row[2], row[3], row[4], row[5], row[6], row[7],
                              int(row[8]) if row[8].isdigit() else 0, 1 if has_hi(row[6]) else 0))
                if len(batch) >= 100000:
                    con.executemany(ins, batch)
                    total += len(batch)
                    batch = []
                    if total % 500000 == 0:
                        print(f"[index]   {total:,} rows", file=sys.stderr)
    if batch:
        con.executemany(ins, batch)
        total += len(batch)
    print("[index] building time index ...", file=sys.stderr)
    con.execute("CREATE INDEX ix_ts ON e(ts)")
    meta = dict(total=total, min_t=mn or 0, max_t=mx or 1, sources=dict(srcs), tags=dict(tags), tags_by_source={k: dict(c) for k, c in tsrc.items()},
                sig=sig, v=INDEX_VER, generated=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    con.execute("CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT)")
    con.execute("INSERT INTO meta VALUES ('meta', ?)", (json.dumps(meta),))
    con.commit()
    con.close()
    return meta


def _esc_like(s):
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _pad(val, tpl):
    val = val.strip().replace("T", " ")
    if not _TIME_OK.match(val):
        raise ValueError(f"Bad time '{val}'. Use e.g. 2024-05-02 or 2024-05-02 09:30:00")
    return val + tpl[len(val):]


_TOK = re.compile(r'(-?)(?:"([^"]*)"|(\S+))')
VAL_COLS = ("src", "ev", "obj", "det", "usr")


def parse_terms(s_):
    """Search grammar: words (all must match), -word (exclude), "exact phrase", * and ? wildcards."""
    out = []
    for m in _TOK.finditer(s_ or ""):
        raw = (m.group(2) if m.group(2) is not None else m.group(3)).lower()
        if raw:
            out.append((m.group(1) == "-", raw))
    return out


def like_pat(raw):
    return "%" + _esc_like(raw).replace("*", "%").replace("?", "_") + "%"


def build_where(con, q):
    g = lambda k: (q.get(k) or [None])[0]
    w, p = [], []
    if g("src") is not None:
        names = [x for x in g("src").split("\x1f") if x]
        if not names:
            return "0", [], ("", "")
        w.append("src IN (%s)" % ",".join("?" * len(names)))
        p += names
    if g("tags"):
        names = [x for x in g("tags").split("\x1f") if x]
        w.append("(" + " OR ".join(["(','||tags||',') LIKE ? ESCAPE '\\'"] * len(names)) + ")")
        p += [f"%,{_esc_like(t)},%" for t in names]
    if g("tagged") == "1":
        w.append("hi=1")
    for neg, raw in parse_terms(g("q")):
        w.append(("NOT " if neg else "") + HAY + " LIKE ? ESCAPE '\\'")
        p.append(like_pat(raw))
    for key in ("ts", "src", "ev", "obj", "det", "usr", "tags"):
        for neg, raw in parse_terms(g("c_" + key)):
            w.append(("NOT " if neg else "") + f"{key} LIKE ? ESCAPE '\\'")
            p.append(like_pat(raw))
    # Excel-style value filters: values are sent as '~value' joined by \x1f ('~' lets blank be a value)
    for key in VAL_COLS:
        for pre, op in (("vi_", "IN"), ("vx_", "NOT IN")):
            raw = g(pre + key)
            if raw:
                vals = [x[1:] for x in raw.split("\x1f") if x]
                if vals:
                    w.append(f"{key} {op} ({','.join('?' * len(vals))})")
                    p += vals
    for pre, neg in (("vi_", False), ("vx_", True)):
        raw = g(pre + "tags")
        if raw:
            vals = [x[1:] for x in raw.split("\x1f") if x]
            if vals:
                chain = "(" + " OR ".join(["(','||tags||',') LIKE ? ESCAPE '\\'"] * len(vals)) + ")"
                w.append(("NOT " if neg else "") + chain)
                p += [f"%,{_esc_like(t)},%" for t in vals]
    f = _pad(g("from"), TPL_START) if g("from") else ""
    t = _pad(g("to"), TPL_END) if g("to") else ""
    if f:
        r = con.execute("SELECT id FROM e WHERE ts>=? ORDER BY ts,id LIMIT 1", (f,)).fetchone()
        if not r:
            return "0", [], (f, t)
        w.append("id>=?")
        p.append(r[0])
    if t:
        r = con.execute("SELECT id FROM e WHERE ts<=? ORDER BY ts DESC,id DESC LIMIT 1", (t,)).fetchone()
        if not r:
            return "0", [], (f, t)
        w.append("id<=?")
        p.append(r[0])
    return (" AND ".join(w) or "1"), p, (f, t)


def api_values(con, q):
    """Distinct values (with counts) of one column under the CURRENT filters except that column's own."""
    key = (q.get("col") or [""])[0]
    if key not in VAL_COLS:
        raise ValueError("bad column")
    q2 = {k: v for k, v in q.items() if k not in (f"vi_{key}", f"vx_{key}", f"c_{key}")}
    where, params, _ = build_where(con, q2)
    for neg, raw in parse_terms((q.get("vq") or [""])[0]):
        where += (" AND NOT " if neg else " AND ") + f"{key} LIKE ? ESCAPE '\\'"
        params.append(like_pat(raw))
    cur = con.execute(f"SELECT {key}, COUNT(*) c FROM e WHERE {where} GROUP BY {key} ORDER BY c DESC LIMIT 300",
                      params)
    return [{"v": r[0], "c": r[1]} for r in cur]


def local_ip():
    """Primary LAN IPv4 address of this machine (no packet is actually sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"
    finally:
        s.close()


def make_handler(dbpath, meta, title, token=None):
    db_uri = Path(dbpath).resolve().as_uri() + "?mode=ro"
    page = _assemble(BACKEND_SERVER, title)
    meta_out = dict(title=title, total=meta["total"], sources=meta["sources"], tags=meta["tags"],
                    tags_by_source=meta.get("tags_by_source", {}),
                    generated=meta["generated"])

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/json", extra=None):
            b = body if isinstance(body, bytes) else body.encode("utf-8")
            self.send_response(code)
            for hk, hv in (extra or {}).items():
                self.send_header(hk, hv)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            u = urlparse(self.path)
            q = parse_qs(u.query, keep_blank_values=True)
            con = None
            try:
                if token:
                    ck = ""
                    for part in (self.headers.get("Cookie") or "").split(";"):
                        if part.strip().startswith("dfirk="):
                            ck = part.strip()[6:]
                    given = (q.get("k") or [""])[0]
                    if u.path == "/" and secrets.compare_digest(given, token):
                        return self._send(200, page, "text/html", {
                            "Set-Cookie": f"dfirk={token}; HttpOnly; SameSite=Strict; Path=/"})
                    if not secrets.compare_digest(ck, token):
                        return self._send(403, "Access token missing. Open the full URL printed by "
                                               "the script (it ends with ?k=...).", "text/plain")
                if u.path == "/":
                    return self._send(200, page, "text/html")
                if u.path == "/api/meta":
                    return self._send(200, json.dumps(meta_out))
                if u.path not in ("/api/hist", "/api/rows", "/api/export", "/api/values"):
                    return self._send(404, "not found", "text/plain")
                con = sqlite3.connect(db_uri, uri=True)
                if u.path == "/api/values":
                    return self._send(200, json.dumps(api_values(con, q)))
                where, params, (f, t) = build_where(con, q)
                if u.path == "/api/hist":
                    mn = epoch_of(f) if f else meta["min_t"]
                    mx = epoch_of(t) if t else meta["max_t"]
                    if mx <= mn:
                        mx = mn + 1
                    span = mx - mn
                    counts = [0] * 80
                    for b, c in con.execute(
                            f"SELECT MAX(0,MIN(79,(t-?)*80/?)) b, COUNT(*) FROM e WHERE {where} GROUP BY b",
                            [mn, span] + params):
                        counts[b] = c
                    return self._send(200, json.dumps(dict(total=sum(counts), counts=counts, mn=mn, mx=mx)))
                direction = "DESC" if (q.get("desc") or [""])[0] == "1" else "ASC"
                if u.path == "/api/rows":
                    t0 = time.time()
                    limit = max(1, min(2000, int((q.get("limit") or ["200"])[0])))
                    offset = max(0, int((q.get("offset") or ["0"])[0]))
                    rows = [list(r) for r in con.execute(
                        f"SELECT ts,src,ev,obj,det,usr,tags,f,n FROM e WHERE {where} "
                        f"ORDER BY id {direction} LIMIT ? OFFSET ?", params + [limit, offset])]
                    return self._send(200, json.dumps(dict(rows=rows, ms=int((time.time() - t0) * 1000))))
                # export
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="filtered_timeline.csv"')
                self.end_headers()
                self.wfile.write(b"\xef\xbb\xbf")
                sio = io.StringIO()
                w = csv.writer(sio)
                w.writerow(HEADER)
                cur = con.execute(f"SELECT ts,src,ev,obj,det,usr,tags,f,n FROM e WHERE {where} "
                                  f"ORDER BY id {direction}", params)
                for i, row in enumerate(cur, 1):
                    w.writerow(row)
                    if i % 5000 == 0:
                        self.wfile.write(sio.getvalue().encode("utf-8"))
                        sio.seek(0)
                        sio.truncate()
                self.wfile.write(sio.getvalue().encode("utf-8"))
            except ConnectionError:
                pass
            except ValueError as ex:
                self._send(400, str(ex), "text/plain")
            except Exception as ex:
                try:
                    self._send(500, f"{type(ex).__name__}: {ex}", "text/plain")
                except Exception:
                    pass
            finally:
                if con:
                    con.close()
    return H


def serve(prefix, port, open_browser, title, host=None, use_token=True):
    base, files = find_csv_parts(prefix)
    if not files:
        sys.exit(f"No timeline CSV found for '{prefix}'. Expected {base}.csv (and _part2.csv ...).")
    dbpath = base + "_index.db"
    sig = [[os.path.abspath(f), os.path.getsize(f), int(os.path.getmtime(f))] for f in files]
    tm = base + "_tagmeta.json"
    if os.path.exists(tm):                       # severities saved when this timeline was built
        with open(tm, encoding="utf-8") as f:
            d = json.load(f)
        HIGH_TAGS.clear(); HIGH_TAGS.update(d.get("high", []))
        LOW_TAGS.clear(); LOW_TAGS.update(d.get("low", []))
        sig.append([os.path.abspath(tm), os.path.getsize(tm), int(os.path.getmtime(tm))])
    elif os.path.isdir(RULES_DIR):
        load_rules(quiet=True)
    meta = None
    if os.path.exists(dbpath):
        try:
            c = sqlite3.connect(dbpath)
            m = json.loads(c.execute("SELECT v FROM meta WHERE k='meta'").fetchone()[0])
            c.close()
            if m.get("sig") == sig and m.get("v") == INDEX_VER:
                meta = m
                print("[index] reusing existing index (CSV files unchanged)", file=sys.stderr)
        except Exception:
            meta = None
    if meta is None:
        t0 = time.time()
        meta = build_index(files, dbpath, sig)
        print(f"[index] {meta['total']:,} rows indexed in {time.time() - t0:.0f}s -> {dbpath}", file=sys.stderr)
    host = host or local_ip()
    # a token is required whenever the server is reachable from the network
    token = secrets.token_urlsafe(9) if (use_token and host not in ("127.0.0.1", "localhost")) else None
    handler = make_handler(dbpath, meta, title or os.path.basename(base), token)
    srv = ThreadingHTTPServer((host, port), handler)
    url = f"http://{host}:{port}/" + (f"?k={token}" if token else "")
    print(f"\nViewer running at:  {url}", file=sys.stderr)
    if host in ("127.0.0.1", "localhost"):
        print("  (this machine only)", file=sys.stderr)
    else:
        print(f"  Reachable by anyone on this network who has the full URL (token included).\n"
              f"  If other PCs cannot connect, allow TCP {port} in Windows Defender Firewall.", file=sys.stderr)
    print("  Ctrl+C to stop.", file=sys.stderr)
    if open_browser:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser(description="Merge parsed Windows artifact CSVs into one timeline CSV")
    ap.add_argument("inputs", nargs="*", help="folders (searched recursively) or CSV files")
    ap.add_argument("-o", "--output", default="timeline", help="output prefix (default: timeline)")
    ap.add_argument("--start", help="UTC start, e.g. '2024-05-01' or '2024-05-01 13:00:00'")
    ap.add_argument("--end", help="UTC end (inclusive)")
    ap.add_argument("--sources", nargs="+", help=f"only these sources: {', '.join(SOURCE_NAMES)}")
    ap.add_argument("--exclude", nargs="+", default=[], help="skip these sources")
    ap.add_argument("--keyword", nargs="+", help="keep rows whose Object/Details contain any keyword")
    ap.add_argument("--local-offset", type=float, default=0.0,
                    help="UTC offset (hours) of sources exported in LOCAL time (browser CSVs). e.g. 5.5")
    ap.add_argument("--date-order", choices=["auto", "dmy", "mdy"], default="auto",
                    help="how to read dates written like 5/12/2026: dmy = day first, mdy = month first, "
                         "auto (default) = decide per file from the data")
    ap.add_argument("--split", type=int, default=1_000_000, help="rows per output file, 0 = no split")
    ap.add_argument("--generic", nargs=4, action="append", default=[],
                    metavar=("CSV", "SOURCE", "TSCOL", "OBJCOL"),
                    help="map an unknown CSV: file, source label, timestamp column, object column")
    ap.add_argument("--ignore", nargs="+", default=[], metavar="TEXT",
                    help="silently skip any CSV whose path contains one of these texts, e.g. --ignore APT-Hunter")
    ap.add_argument("--ioc", nargs="+", metavar="FILE",
                    help="IOC list(s): one hash / IP / domain / string per line. Hits are tagged IOC-MATCH [value]")
    ap.add_argument("--rules", nargs="+", metavar="PATH",
                    help="extra tagging rules: folders or .rules files, loaded after the built-in rules/ folder")
    ap.add_argument("--no-default-rules", action="store_true",
                    help="do not load the rules/ folder next to the script (use only --rules)")
    ap.add_argument("--check-rules", action="store_true",
                    help="validate the rule files, print a summary and exit")
    ap.add_argument("--no-html", action="store_true", help="do not write the HTML viewer")
    ap.add_argument("--html-max", type=int, default=100000,
                    help="max rows embedded in the HTML viewer (default 100000). If the timeline is "
                         "bigger, only tagged rows are embedded - narrow with --start/--end for more")
    ap.add_argument("--title", help="title shown in the HTML viewer")
    ap.add_argument("--serve", metavar="PREFIX",
                    help="open the full-size viewer for an existing timeline (the -o prefix used earlier, "
                         "e.g. C:\\case01\\timeline). Reads ALL rows from the CSV files, no row limit")
    ap.add_argument("--port", type=int, default=8765, help="port for --serve (default 8765)")
    ap.add_argument("--host", help="with --serve: IP to listen on. Default: this machine's LAN IP. "
                                   "Use 127.0.0.1 for this PC only")
    ap.add_argument("--no-token", action="store_true",
                    help="with --serve: do not require the access token (NOT recommended on a network)")
    ap.add_argument("--no-browser", action="store_true", help="with --serve: do not auto-open the browser")
    a = ap.parse_args()
    if a.serve:
        return serve(a.serve, a.port, not a.no_browser, a.title, a.host, not a.no_token)
    if a.check_rules:
        eng = load_rules(a.rules, not a.no_default_rules, quiet=True)
        tags = {t for r in eng.rules for t in r.tags}
        by_sev = collections.Counter(r.sev for r in eng.rules)
        print(f"{len(eng.rules)} rule(s) in {eng.files} file(s) -> {len(tags)} distinct tag(s) "
              f"(high {by_sev['high']}, normal {by_sev['normal']}, context {by_sev['context']})")
        for w in eng.warn:
            print("WARNING:", w)
        print("OK - no problems found" if not eng.warn else f"{len(eng.warn)} warning(s) - fix them before use")
        sys.exit(1 if eng.warn else 0)
    if not a.inputs:
        ap.error("give input folders/CSV files, or use --serve PREFIX to view an existing timeline")

    inc = {s.lower() for s in a.sources} if a.sources else None
    exc = {s.lower() for s in a.exclude}
    wanted = lambda n: (inc is None or n.lower() in inc) and n.lower() not in exc

    files = []
    for root in a.inputs:
        if os.path.isfile(root):
            files.append(root)
        else:
            for dp, _, fns in os.walk(root):
                files += [os.path.join(dp, x) for x in fns if x.lower().endswith((".csv", ".tln", ".txt"))]
    # only skip this run's own output files (<prefix>.csv, _partN, _tagged, _tagged_partN)
    own_out = re.compile("^" + re.escape(os.path.abspath(a.output).lower()) + r"(_tagged)?(_part\d+)?\.csv$")
    generic = {os.path.abspath(g[0]): g for g in a.generic}
    ign = [x.lower() for x in a.ignore]
    ioc_files = {os.path.abspath(x).lower() for x in (a.ioc or [])}
    files = [p for p in files if not any(x in p.lower() for x in ign) and os.path.abspath(p).lower() not in ioc_files]

    if a.ioc:
        EXTRA["iocs"] = load_iocs(a.ioc)
    global DATE_FORCE
    DATE_FORCE = None if a.date_order == "auto" else a.date_order
    load_rules(a.rules, not a.no_default_rules)
    fd, dbpath = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    con = sqlite3.connect(dbpath)
    con.execute("PRAGMA journal_mode=OFF")
    con.execute("PRAGMA synchronous=OFF")
    con.execute("CREATE TABLE e(ts TEXT, src TEXT, ev TEXT, obj TEXT, det TEXT, usr TEXT, "
                "tags TEXT, f TEXT, n INT)")
    counts, skipped = {}, []

    jobs = [(p, None) for p in files if os.path.abspath(p) not in generic]
    jobs += [(g[0], g) for g in generic.values()]
    for path, g in jobs:
        if own_out.match(os.path.abspath(path).lower()):
            continue
        if path.lower().endswith((".tln", ".txt")):      # RegRipper timeline text; other .txt ignored silently
            if wanted("RegRipper") and looks_like_tln(path):
                rows_ = list(tln_events(path))
                con.executemany("INSERT INTO e VALUES (?,?,?,?,?,?,?,?,?)", rows_)
                counts["RegRipper"] = counts.get("RegRipper", 0) + len(rows_)
                print(f"[+] RegRipper    {path}", file=sys.stderr)
            elif wanted("RegRipper"):
                skipped.append((path, "text file that is not RegRipper TLN - NOT parsed"))
            continue
        try:
            hdr = read_header(path)
            src = make_generic(path, g[1], g[2], g[3]) if g else detect(hdr)
            if src is None and hdr:
                src = auto_source(path, hdr)
        except Exception as ex:
            skipped.append((path, f"unreadable: {ex}"))
            continue
        if src is None:
            skipped.append((path, "empty file (no header)" if not hdr else
                            "no matching source signature (results_*.csv files also need a timestamp column)"))
            continue
        if not wanted(src["name"]):
            continue
        batch = []
        try:
            for ev in events(path, src, hdr, a.local_offset):
                batch.append(ev)
                if len(batch) >= 50000:
                    con.executemany("INSERT INTO e VALUES (?,?,?,?,?,?,?,?,?)", batch)
                    counts[src["name"]] = counts.get(src["name"], 0) + len(batch)
                    batch = []
            if batch:
                con.executemany("INSERT INTO e VALUES (?,?,?,?,?,?,?,?,?)", batch)
                counts[src["name"]] = counts.get(src["name"], 0) + len(batch)
        except Exception as ex:
            skipped.append((path, f"error mid-file: {ex}"))
        print(f"[+] {src['name']:<12} {path}{src.get('auto', '')}", file=sys.stderr)

    q = "SELECT ts,src,ev,obj,det,usr,tags,f,n FROM e"
    where, params = [], []
    for val, op in ((a.start, ">="), (a.end, "<=")):
        if val:
            dt = parse_ts(val if len(val) > 10 else val + " 00:00:00")
            if dt is None:
                sys.exit(f"Cannot parse time: {val}")
            if op == "<=" and len(val) <= 10:
                dt = dt.replace(hour=23, minute=59, second=59, microsecond=999999)
            where.append(f"ts {op} ?")
            params.append(dt.strftime(TS_FMT))
    if a.keyword:
        where.append("(" + " OR ".join(["obj LIKE ? OR det LIKE ?"] * len(a.keyword)) + ")")
        params += [f"%{k}%" for k in a.keyword for _ in (0, 1)]
    if where:
        q += " WHERE " + " AND ".join(where)
    q += " ORDER BY ts, src"

    full, tagged = RollingWriter(a.output, a.split), RollingWriter(a.output + "_tagged", a.split)
    total = 0
    want_html = not a.no_html
    html_all, html_tag, overflow = [], [], False
    reg_ts, reg_seen, dups = None, set(), 0
    for row in con.execute(q, params):
        if row[1] in ("Registry", "RegPlugin"):   # overlapping batches/runs: drop exact duplicates
            if row[0] != reg_ts:
                reg_ts, reg_seen = row[0], set()
            k = (row[1], "" if row[1] == "Registry" else row[2], row[3], row[4].split("; Comment=")[0])
            if k in reg_seen:
                dups += 1
                continue
            reg_seen.add(k)
        full.write(row)
        total += 1
        if has_hi(row[6]):
            tagged.write(row)
        if want_html:
            if has_hi(row[6]) and len(html_tag) < a.html_max:
                html_tag.append(row)
            if not overflow:
                if len(html_all) < a.html_max:
                    html_all.append(row)
                else:
                    overflow, html_all = True, []
    full.close()
    tagged.close()
    con.close()
    os.remove(dbpath)

    with open(a.output + "_tagmeta.json", "w", encoding="utf-8") as f:
        json.dump({"high": sorted(HIGH_TAGS), "low": sorted(LOW_TAGS)}, f)
    html_path = None
    if want_html:
        rows = html_tag if overflow else html_all
        note = (f"Timeline has {total:,} rows - too many to embed, showing TAGGED rows only. "
                f"To browse ALL rows run:  python dfir_timeline.py --serve {a.output}") if overflow else ""
        meta = dict(title=a.title or os.path.basename(a.output), total=total, shown=len(rows),
                    note=note, generated=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        html_path = a.output + "_view.html"
        build_html(rows, html_path, meta)

    print("\n=== Summary ===", file=sys.stderr)
    for k, c in sorted(counts.items(), key=lambda x: -x[1]):
        print(f"  {k:<12} {c:>10,} rows ingested", file=sys.stderr)
    print(f"  Written: {total:,} rows -> {', '.join(full.files) or '(none)'}", file=sys.stderr)
    if DATE_NOTES:
        print("\n=== Date formats ===", file=sys.stderr)
        for x in dict.fromkeys(DATE_NOTES):
            print("  " + x, file=sys.stderr)
    if TIME_BAD:
        print("\n=== WARNING: time values that could not be read (those events are NOT in the timeline) ===",
              file=sys.stderr)
        for (fn, col), (cnt, ex) in sorted(TIME_BAD.items(), key=lambda kv: -kv[1][0])[:20]:
            print(f"  {cnt:>9,}  {fn}  column '{col}'  e.g. '{ex}'", file=sys.stderr)
    if EXTRA_STATS:
        print("\n=== IOC matches (rows) ===", file=sys.stderr)
        for t, c in EXTRA_STATS.most_common(25):
            print(f"  {c:>8,}  {t}", file=sys.stderr)
    elif EXTRA["iocs"]:
        print("\n  IOC: no matches.", file=sys.stderr)
    if dups:
        print(f"  Registry/plugin duplicates removed (same time/key/data from overlapping runs): {dups:,}",
              file=sys.stderr)
    print(f"  Tagged : {tagged.n if tagged.files else 0:,} rows in last part -> "
          f"{', '.join(tagged.files) or '(none)'}", file=sys.stderr)
    if html_path:
        print(f"  Viewer : {html_path}  (open in any browser, works offline)", file=sys.stderr)
    print(f"  Full-size viewer (all rows): python dfir_timeline.py --serve {a.output}", file=sys.stderr)
    if skipped:
        print("\n=== Skipped (check these) ===", file=sys.stderr)
        for p, why in skipped:
            print(f"  {p}  [{why}]", file=sys.stderr)


if __name__ == "__main__":
    main()
