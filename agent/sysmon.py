"""Reads new Sysmon records and turns them into sandbox events."""

import xml.etree.ElementTree as ET

import win32evtlog

LOG = "Microsoft-Windows-Sysmon/Operational"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
MAX_TEXT = 32_768  # the host refuses longer strings


def newest_record_id(log=LOG):
    """Record number of the newest event in the log, or 0 if it is empty."""
    query = win32evtlog.EvtQuery(
        log, win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection)
    newest = win32evtlog.EvtNext(query, 1)
    return parse(render(newest[0]))[0] if newest else 0


def read_after(record_id, log=LOG, limit=500, converter=None, event_ids=None):
    """Return (events, last record id) for records newer than record_id.

    Each event gets the log's record id in data.record_id, so a report can point back to
    the exact Windows event. event_ids limits the query to those event IDs.
    """
    condition = f"EventRecordID>{int(record_id)}"
    if event_ids:
        condition += " and (" + " or ".join(f"EventID={int(i)}" for i in event_ids) + ")"
    query = win32evtlog.EvtQuery(
        log, win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryForwardDirection,
        f"*[System[{condition}]]")
    events = []
    handles = win32evtlog.EvtNext(query, limit)
    for handle in handles:
        record_id, event_id, fields = parse(render(handle))
        event = (converter or convert)(event_id, fields)
        if event:
            event["data"]["record_id"] = record_id
            events.append(event)
    return events, record_id, len(handles)


def render(handle):
    return win32evtlog.EvtRender(handle, win32evtlog.EvtRenderEventXml)


def parse(xml):
    """Return (record id, event id, {field name: text}) from an event's XML."""
    root = ET.fromstring(xml)
    system = root.find(f"{NS}System")
    fields = {
        item.get("Name"): (item.text or "")[:MAX_TEXT]
        for item in root.iterfind(f"{NS}EventData/{NS}Data")
    }
    created = system.find(f"{NS}TimeCreated")
    fields["_SystemTime"] = created.get("SystemTime", "") if created is not None else ""
    return int(system.findtext(f"{NS}EventRecordID")), int(system.findtext(f"{NS}EventID")), fields


def number(text):
    try:
        return int(text)
    except (TypeError, ValueError):
        return None


def event_time(fields):
    """The event's own time, '2026-12-19T10:00:00.1234567Z', cut to milliseconds."""
    text = fields.get("_SystemTime") or ""
    return text[:23] + "Z" if len(text) >= 23 else text


def utc(text):
    """Sysmon's '2026-12-17 20:30:08.818' to ISO 8601 with a Z."""
    return text.replace(" ", "T") + "Z" if text else ""


# Rights on a process that let the holder stop it, read or write its memory or run code in it.
AGENT_DANGER = 0x1 | 0x2 | 0x8 | 0x10 | 0x20 | 0x40  # terminate, thread, vm operation/read/write, dup handle


def convert(event_id, f):
    """One Sysmon event to a sandbox event, or None for event IDs we do not use."""
    event = {"ts": utc(f.get("UtcTime")), "pid": number(f.get("ProcessId")), "ppid": None,
             "image": f.get("Image") or None}
    match event_id:
        case 1:
            event.update(kind="process_start", ppid=number(f.get("ParentProcessId")), data={
                "guid": f.get("ProcessGuid"), "parent_guid": f.get("ParentProcessGuid"),
                "command_line": f.get("CommandLine"), "parent_image": f.get("ParentImage"),
                "user": f.get("User"), "integrity": f.get("IntegrityLevel"),
                "hashes": f.get("Hashes")})
        case 5:
            event.update(kind="process_end", data={"guid": f.get("ProcessGuid")})
        case 3:
            event.update(kind="net_connect", data={
                "protocol": f.get("Protocol"), "initiated": f.get("Initiated") == "true",
                "src_ip": f.get("SourceIp"), "src_port": number(f.get("SourcePort")),
                "dst_ip": f.get("DestinationIp"), "dst_port": number(f.get("DestinationPort")),
                "dst_host": f.get("DestinationHostname")})
        case 22:
            event.update(kind="dns_query", data={
                "query": f.get("QueryName"), "status": f.get("QueryStatus"),
                "results": f.get("QueryResults")})
        case 11:
            event.update(kind="file_create", data={"path": f.get("TargetFilename")})
        case 23:
            event.update(kind="file_delete", data={"path": f.get("TargetFilename")})
        case 12 | 13 | 14:
            action = f.get("EventType", "")
            kind = "reg_value" if action in ("SetValue", "DeleteValue") else "reg_key"
            event.update(kind=kind, data={
                "action": action, "key": f.get("TargetObject"),
                "value": f.get("Details"), "new_name": f.get("NewName")})
        case 8:
            event.update(pid=number(f.get("SourceProcessId")), image=f.get("SourceImage") or None,
                         kind="remote_thread", data={
                             "target_pid": number(f.get("TargetProcessId")),
                             "target_image": f.get("TargetImage"),
                             "start_address": f.get("StartAddress")})
        case 10:  # something opened the agent's process (the Sysmon settings keep only those)
            try:
                access = int(f.get("GrantedAccess") or "0", 16)
            except ValueError:
                access = 0
            if not access & AGENT_DANGER:
                return None
            event.update(pid=number(f.get("SourceProcessId")), image=f.get("SourceImage") or None,
                         kind="sensor_status", data={"what": "agent_accessed", "access": f.get("GrantedAccess"),
                                                     "target_pid": number(f.get("TargetProcessId"))})
        case 4 | 16:  # Sysmon's own service state, or its settings, changed
            event.update(kind="sensor_status", pid=None, image=None, data={
                "what": "sysmon_state" if event_id == 4 else "sysmon_config_changed",
                "state": f.get("State")})
        case _:
            return None
    event["data"] = {k: v for k, v in event["data"].items() if v is not None}
    return event
