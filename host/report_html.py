"""report.html: the report as one page that opens anywhere, made from the same data as report.json.

No script, no link to anything outside the page, and a policy that forbids both. Every value may come
from the VM and is hostile: text() is the only way into the page.
"""

import html
import re
import unicodedata

import report
import threat

LONGEST = 600  # characters of one value; report.json has the rest
ROWS = 2000  # per table; report.json has them all
COLOURS = {"malicious": "bad", "suspicious": "warn", "inconclusive": "unsure", "clean": "good"}
REF = re.compile(r"#(\d{1,18})")

STYLE = """
:root{--ink:#1c2430;--soft:#5b6675;--line:#dfe4ea;--paper:#fff;--back:#f4f6f8}
*{box-sizing:border-box}
body{margin:0;background:var(--back);color:var(--ink);font:15px/1.5 system-ui,"Segoe UI",sans-serif}
main{max-width:1160px;margin:0 auto;padding:24px 16px 60px}
section{background:var(--paper);border:1px solid var(--line);border-radius:8px;padding:16px 20px;margin:0 0 16px}
h1{font-size:22px;margin:0 0 4px;overflow-wrap:anywhere}
h2{font-size:17px;margin:0 0 10px}
p{margin:6px 0}
ul{margin:6px 0;padding-left:20px}
li{margin:4px 0;overflow-wrap:anywhere}
.verdict{border-left:8px solid var(--mark)}
.verdict strong{color:var(--mark);font-size:20px}
.bad{--mark:#b3261e}.warn{--mark:#a15c00}.unsure{--mark:#4a5a9a}.good{--mark:#1d7a46}
.soft{color:var(--soft)}
.wide{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13.5px}
th,td{text-align:left;vertical-align:top;padding:5px 8px;border-bottom:1px solid var(--line);overflow-wrap:anywhere}
th{color:var(--soft);font-weight:600;white-space:nowrap}
.nowrap{white-space:nowrap;overflow-wrap:normal}
code{font:13px/1.45 ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
.tree div{padding:5px 0 5px calc(var(--depth)*24px);border-bottom:1px solid var(--line);overflow-wrap:anywhere}
.tag{display:inline-block;border:1px solid currentColor;border-radius:10px;padding:0 8px;font-size:12px;white-space:nowrap}
.Sample,.Descendant{color:#1d5fa8}.Linked{color:#8a3ea8}.Unrelated{color:#5b6675}.Unknown{color:#a15c00}
a{color:inherit;text-decoration-color:#9aa5b1}
tr:target{background:#fff3c4}
@media print{body{background:#fff}section{break-inside:auto;border:0;padding:0}}
"""


def text(value, limit=LONGEST):
    """Any value as inert text. Invisible and direction-changing characters are written out as codes."""
    value = str("–" if value is None or value == "" else value)
    extra = len(value) - limit
    shown = "".join(f"[U+{ord(c):04X}]" if unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp") and c not in "\n\t" else c
                    for c in value[:limit])
    return html.escape(shown, quote=True) + (f" … ({extra} more characters)" if extra > 0 else "")


def fixed(value):
    """A short value that stays on one line."""
    return f'<span class="nowrap">{text(value, 40)}</span>'


def linked(value, known):
    """A sentence in which #12 leads to that row of the timeline, when it is there."""
    parts = REF.split(str(value))  # odd positions hold the numbers
    return "".join(text(part, 4000) if i % 2 == 0 and part else
                   "" if i % 2 == 0 else
                   f'<a href="#e{part}">#{part}</a>' if int(part) in known else f"#{part}"
                   for i, part in enumerate(parts))


def tag(actor, known=()):
    name = actor["relationship"]
    link = f' by {linked("#" + str(actor["link_event"]), known)}' if actor.get("link_event") else ""
    return f'<span class="tag {text(name)}">{text(name)}</span>{link}'


def table(head, rows):
    shown = rows[:ROWS]
    more = f'<p class="soft">First {ROWS} of {len(rows)} rows; report.json has them all.</p>' if len(rows) > ROWS else ""
    return ('<div class="wide"><table><tr>' + "".join(f"<th>{text(h)}</th>" for h in head) + "</tr>\n"
            + "\n".join(shown) + f"</table></div>{more}")


def row(*cells, anchor=None):
    """A table row of ready HTML. Every cell must come from text(), fixed(), linked() or tag()."""
    start = f'<tr id="e{int(anchor)}">' if anchor is not None else "<tr>"
    return start + "".join(f"<td>{cell}</td>" for cell in cells) + "</tr>"


def who(actor, known):
    if actor["pid"] is None:
        return "not known"
    start = f", start {linked('#' + str(actor['start_event']), known)}" if actor["start_event"] else ""
    return f"{text(actor['name'])} <span class=\"soft\">PID {text(actor['pid'])}{start}</span>"


def page(r):
    a, run = r["analysis"], r["run"]
    known = {e["id"] for e in r["timeline"][:ROWS]}
    known |= {c["event_id"] for c in r["test_folder"]["changes"][:ROWS]}
    in_timeline = {e["id"] for e in r["timeline"][:ROWS]}
    out = []

    def section(title, *body, css=""):
        out.append(f'<section class="{css}"><h2>{text(title)}</h2>' + "\n".join(body) + "</section>")

    def bullets(lines):
        return "<ul>" + "".join(f"<li>{linked(line, known)}</li>" for line in lines) + "</ul>"

    colour = COLOURS.get(r["verdict"], "unsure")
    out.append(f'<h1>Analysis {text(a["id"])}: {text(a["file_name"], 300)}</h1>'
               f'<p class="soft">Fennec report. Event numbers (#) are ids in the sandbox database.</p>')
    out.append(f'<section class="verdict {colour}"><strong>{text(report.VERDICT_TEXT.get(r["verdict"], r["verdict"]))}</strong>'
               f'<p class="level">Threat level: <b>{text(threat.sentence(r["threat"]))}</b></p>'
               f'<p>{text(r["story"]["headline"], 4000)} {text(r["story"]["advice"], 4000)}</p>'
               f"<h2>Reasons</h2>{bullets(r['reasons'])}</section>")

    end = {"finished": "every process of the sample ended", "failed": "the analysis failed",
           **report.SHORT_REASON}.get(a["end_reason"], a["end_reason"] or a["status"])
    seconds = f" after {text(run.get('elapsed_s'))} s" if run.get("elapsed_s") is not None else ""
    running = "".join(f"<li>Still running: {text(p['name'])} PID {text(p['pid'])}, started "
                      f"{linked('#' + str(p['start_event']), known)}</li>" for p in run.get("running_at_end") or [])
    section("End of the observation and gaps", f"<p>Ended because: <b>{text(end)}</b>{seconds}. "
            f"Time limit: {text(a['timeout_s'])} s.</p>",
            f"<ul>{running}</ul>" if running else "",
            "<p>Collection gaps:</p>" + bullets(r["collection_gaps"]) if r["collection_gaps"]
            else "<p>No collection gap was recorded.</p>" if r["story"]["started"]
            else "<p>The program was never seen running, so nothing was collected.</p>",
            "<p>Limits that hold for every run on this VM:</p>" + bullets(r["stated_limits"]))

    tree = "".join(
        f'<div style="--depth:{min(int(p["depth"]), 20)}"><b>{text(p["name"], 200)}</b> PID {text(p["pid"])} '
        f'<span class="soft">(parent {text(p["ppid"])}, GUID {text(p["guid"])}, started '
        f'{linked("#" + str(p["start_event"]), known)}, '
        + (f'ended {linked("#" + str(p["end_event"]), known)}' if p["end_event"] else "still running at the end")
        + f')</span> {tag(p, known)}'
        + (f' <span class="soft">{linked(p["why"], known)}</span>' if p["relationship"] == "Linked" else "")
        + f'<br><code>{text(p["command_line"])}</code></div>' for p in r["process_tree"][:ROWS])
    section("Process tree of the sample", f'<div class="tree">{tree}</div>' if tree
            else "<p>The sample's process was not seen.</p>")

    if r["findings"]:
        section("Findings and the processes behind them", table(
            ("Severity", "Finding", "Actor", "Chain up to the sample", "Evidence"),
            [row(text(f["severity"]), text(f["title"]) + (f' <span class="soft">{text(f["mitre"])}</span>' if f["mitre"] else ""),
                 "<br>".join(f"{who(x, known)} {tag(x, known)}" for x in f["actors"][:20]) or "–",
                 "<br>".join(linked(report.chain_text(x["chain"]), known) for x in f["actors"][:20]) or "–",
                 linked(", ".join(f["events"]), known)) for f in r["findings"]]))
    if r["outside_activity"]:
        section("Activity that is not the sample's", table(
            ("Process", "Relationship", "Why", "Action", "Files", "Chain of parents", "Events"),
            [row(who(o["actor"], known), tag(o["actor"], known), linked(o["actor"]["why"], known), fixed(o["action"]),
                 text(o["count"]), linked(report.chain_text(o["chain"]), known) or "–",
                 linked(", ".join(f"#{i}" for i in o["event_ids"]), known)) for o in r["outside_activity"]]))

    section("Timeline", table(("Event", "Time (UTC)", "Process", "Relationship", "What"),
                              [row(text(e["ref"]), fixed(e["ts"]), who(e["actor"], known), tag(e["actor"], known),
                                   text(e["what"]), anchor=e["id"]) for e in r["timeline"]]))

    folder = r["test_folder"]
    count = folder["counts_by_attribution"]
    changes = [row(f"#{int(c['event_id'])}", fixed(c["ts"]), fixed(c["action"]),
                   (f"{text(c['old_path'])} → " if c["action"] == "renamed" else "") + text(c["path"]),
                   who(c["actor"], known), tag(c["actor"], known),
                   linked(f"#{c['evidence_id']}", known) if c["evidence_id"] else "–",
                   anchor=None if c["event_id"] in in_timeline else c["event_id"]) for c in folder["changes"]]
    section("Test folder", f"<p><code>{text(folder['path'])}</code>: {text(folder['files_before'])} files before the run. "
            f"{len(changes)} change(s): {count['sample']} by the sample's tree, {count['outside']} by other processes, "
            f"{count['unknown']} by a process that is not known.</p>",
            table(("Event", "Time (UTC)", "Change", "File", "Actor", "Relationship", "Evidence"), changes) if changes else "")

    if r["network"]["sample"]:
        section("Network attempts of the sample's tree", table(
            ("Event", "Process", "Relationship", "Type", "Target"),
            [row(linked(f"#{n['event_id']}", known), who(n["actor"], known), tag(n["actor"], known), text(n["type"]),
                 text(n["target"])) for n in r["network"]["sample"]]))

    network = ("none: this VM has no network" if a["no_network"] else
               "fake internet, nothing leaves the VM's network" if a["fake_net"] else "fake internet off")
    section("Sample", table(("Item", "Value"), [row(text(k), f"<code>{text(v)}</code>") for k, v in (
        ("File", a["file_name"]), ("SHA-256", a["sha256"]), ("Size in bytes", a["size"]),
        ("Rights in the VM", run.get("rights") or "not recorded"), ("Network", network),
        ("Created (UTC)", a["created_at"]), ("VM connected (UTC)", a["started_at"]), ("Ended (UTC)", a["ended_at"]))]))
    section("Versions, as recorded during the run", table(("Item", "Value"), [
        row(text(label), f"<code>{text(value)}</code>") for label, value in report.version_rows(r)]))

    proof = r["reset_proof"]
    same = {True: "identical", False: "DIFFERENT", None: "not comparable"}[proof["same_folder_as_previous"]]
    section("Proof of the VM reset", table(("Time (UTC)", "Step", "Details"), [
        row(fixed(s["ts"]), text(s["step"]), text(", ".join(f"{k}={v}" for k, v in s["detail"].items() if v is not None)))
        for s in proof["steps"]]),
        f"<p>Listing hash of the test folder before the run: <code>{text(folder['baseline_sha256'])}</code></p>",
        f"<p>Compared with analysis {text(proof['previous_analysis'])}: <b>{same}</b> "
        f"(<code>{text(proof['previous_baseline_sha256'])}</code>)</p>" if proof["previous_analysis"] else "")

    return ('<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">\n'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            f'<title>Fennec report {text(a["id"])}</title>\n<style>{STYLE}</style></head>\n<body><main>\n'
            + "\n".join(out) + f'\n<p class="soft">Built from {text(r["event_count"])} stored events.</p>\n</main></body></html>\n')
