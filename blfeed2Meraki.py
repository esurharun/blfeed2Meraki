#!/usr/bin/env python3
"""blfeed2Meraki - sync a URL-hosted IP blocklist into Meraki MX firewall rules and
count hits from the MX's syslog. Python 3.8+, standard library only.

  blfeed2Meraki.py sync [--sleep MINUTES]
                                      fetch feed(s) -> policy objects -> object groups -> one deny rule,
                                      then wait (15 minutes by default), reload the feed and sync again,
                                      until stopped
  blfeed2Meraki.py sync --once        sync one time and exit
  blfeed2Meraki.py sync --dry-run     show what one sync would change, change nothing, and exit
  blfeed2Meraki.py listen [--debug [--verbose]]
                                      UDP syslog listener that counts denied flows per blocked IP,
                                      and uploads each hit to BLFEED2MERAKI_HITS_URL if it is set
  blfeed2Meraki.py hits [--json]      show hit counts
  blfeed2Meraki.py remove             delete the rule, groups and objects this tool manages

Each feed entry becomes an org-wide policy object (blfeed-45-61-10-7_32). Objects
are packed into object groups (blfeed-grp-01, ...), and every managed network gets
a single "[blfeed]" deny rule on top of its ruleset that references the groups.
After the first run a feed change only touches objects and groups; the firewall
rules are rewritten only when the set of groups changes.

Settings are read from blfeed2Meraki.env in the same directory as this script (see
blfeed2Meraki.env.example). A variable already set in the environment wins over the file.
"""
import argparse
import collections
import http.client
import ipaddress
import json
import os
import re
import signal
import socket
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

TAG = "[blfeed]"            # comment on the firewall rule this tool owns
OBJ_PREFIX = "blfeed-"      # policy objects this tool owns
GRP_PREFIX = "blfeed-grp-"  # object groups this tool owns
ENDPOINT = {"outbound": "l3FirewallRules", "inbound": "inboundFirewallRules"}


ENV_FILE = os.path.join(os.path.dirname(os.path.realpath(__file__)), "blfeed2Meraki.env")


def load_env_file(path=ENV_FILE):
    """KEY=VALUE per line. Blank lines, # comments, trailing ' # comments',
    optional quotes and a leading 'export ' are all accepted."""
    try:
        with open(path) as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.replace("export ", "", 1).strip()
        value = value.strip()
        if value[:1] in ("'", '"') and value.find(value[0], 1) > 0:
            value = value[1:value.find(value[0], 1)]
        else:
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
        os.environ.setdefault(key, value)


load_env_file()


def env(name, default=None):
    val = os.environ.get(name, default)
    if val is None:
        sys.exit(f"missing required setting: {name} (set it in {ENV_FILE})")
    return val


def csv(name, default=""):
    return [x.strip() for x in env(name, default).split(",") if x.strip()]


def flag(name, default):
    return env(name, default).lower() in ("1", "true", "yes")


STATE_DIR = env("BLFEED2MERAKI_STATE_DIR", "/var/lib/blfeed2Meraki")
BLOCKLIST_FILE = os.path.join(STATE_DIR, "blocklist.txt")
DB_FILE = os.path.join(STATE_DIR, "hits.db")


# ---------------------------------------------------------------- progress

def _span(seconds):
    m, sec = divmod(int(seconds), 60)
    return f"{m}m{sec:02d}s" if m else f"{sec}s"


class Progress:
    """Progress for one phase of a sync. On a terminal it draws a bar in place;
    when output is piped (systemd journal, cron) it prints a line every 10%.
    A phase with nothing to do shows nothing."""
    active = None
    WIDTH = 30

    def __init__(self, label, total):
        self.label, self.total, self.done = label, total, 0
        self.start, self.tty, self.decile = time.time(), sys.stdout.isatty(), 0

    def __enter__(self):
        if self.total:
            Progress.active = self
            self.draw()
        return self

    def line(self):
        filled = self.WIDTH * self.done // self.total
        elapsed = time.time() - self.start
        if self.done >= self.total:
            tail = f"done in {_span(elapsed)}"
        elif self.done:
            tail = f"eta {_span(elapsed / self.done * (self.total - self.done))}"
        else:
            tail = ""
        return (f"{self.label:<17} [{'#' * filled}{'-' * (self.WIDTH - filled)}] "
                f"{self.done}/{self.total} {100 * self.done // self.total:3d}%  {tail}")

    def draw(self):
        if self.tty and self.total:
            sys.stdout.write("\r\033[K" + self.line())
            sys.stdout.flush()

    def step(self):
        self.done += 1
        self.draw()
        decile = 10 * self.done // self.total
        if not self.tty and self.total >= 20 and decile > self.decile and self.done < self.total:
            self.decile = decile
            print(f"{self.label}: {self.done}/{self.total} ({10 * decile}%)", flush=True)

    def __exit__(self, exc_type, exc, tb):
        if not self.total:
            return
        Progress.active = None
        if self.tty:
            self.draw()
            sys.stdout.write("\n")
            sys.stdout.flush()
        elif exc_type is None:
            print(f"{self.label}: {self.done}/{self.total} done in "
                  f"{_span(time.time() - self.start)}", flush=True)


def log(msg):
    """Print a message without tearing an in-progress bar."""
    bar = Progress.active
    if bar and bar.tty:
        sys.stdout.write("\r\033[K")
    print(msg, flush=True)
    if bar:
        bar.draw()


# ---------------------------------------------------------------- feed

def parse_feed(text, never_block, min_prefix):
    """One IP or CIDR per line. Comments (# or ;) and trailing columns are ignored.
    Drops IPv6, non-public ranges, anything wider than min_prefix, and anything
    overlapping NEVER_BLOCK, so a bad feed can't cut off the LAN or the internet."""
    nets, skipped = [], 0
    for line in text.splitlines():
        line = line.split("#")[0].split(";")[0].strip()
        if not line:
            continue
        token = re.split(r"[\s,]+", line)[0]
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            skipped += 1
            continue
        if (net.version != 4 or net.prefixlen < min_prefix or net.is_private
                or net.is_loopback or net.is_multicast or net.is_reserved
                or net.is_link_local or net.is_unspecified
                or any(net.overlaps(n) for n in never_block)):
            skipped += 1
            continue
        nets.append(net)
    return nets, skipped


def download(url, attempts=4):
    for attempt in range(1, attempts + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "blfeed2Meraki/1.2"})
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.read(10 * 1024 * 1024).decode("utf-8", "replace")
        except (OSError, http.client.HTTPException) as e:
            if attempt == attempts:
                sys.exit(f"feed {url}: {e}; leaving Meraki untouched")
            print(f"warning: feed {url}: {e}; retry {attempt}/{attempts - 1}")
            time.sleep(2 * attempt)


def fetch_feeds(limit=0):
    """Returns the aggregated blocklist. With a limit, only the first `limit`
    usable entries are kept, in feed order (BLFEED2MERAKI_URLS order, then line order)."""
    never_block = [ipaddress.ip_network(c, strict=False) for c in csv("BLFEED2MERAKI_NEVER_BLOCK")]
    min_prefix = int(env("BLFEED2MERAKI_MIN_PREFIX", "8"))
    nets = []
    for url in csv("BLFEED2MERAKI_URLS", None):
        text = download(url)
        got, skipped = parse_feed(text, never_block, min_prefix)
        print(f"feed {url}: {len(got)} entries, {skipped} skipped")
        nets += got
    nets = list(dict.fromkeys(nets))  # drop duplicates, keep feed order
    if limit and len(nets) > limit:
        print(f"limit {limit}: syncing the first {limit} of {len(nets)} entries")
        nets = nets[:limit]
    return sorted(ipaddress.collapse_addresses(nets))


# ---------------------------------------------------------------- meraki api

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # handled by hand so PUT/POST survive
        return None


_opener = urllib.request.build_opener(_NoRedirect)


class Unconfirmed(Exception):
    """A create whose response was lost: it may or may not have been applied."""


def _call(method, path, body=None, fatal=True):
    """Returns (parsed json, response headers). Follows shard redirects, waits out
    rate limits and retries timeouts, dropped connections and 5xx responses.
    GET, PUT and DELETE are safe to repeat. A POST is not, so a POST with a lost
    response raises Unconfirmed and the caller checks what happened (see create).
    Non-fatal calls return (None, {}) on a 4xx."""
    base = env("MERAKI_BASE_URL", "https://api.meraki.com/api/v1").rstrip("/")
    url = path if path.startswith("http") else base + path
    data = json.dumps(body).encode() if body is not None else None
    timeout = float(env("BLFEED2MERAKI_API_TIMEOUT", "60"))
    tries = int(env("BLFEED2MERAKI_API_RETRIES", "6"))
    failures, hops = 0, 0
    while True:
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": "Bearer " + env("MERAKI_API_KEY"),
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "blfeed2Meraki/1.2",
        })
        try:
            with _opener.open(req, timeout=timeout) as r:
                raw = r.read()
                return (json.loads(raw) if raw else None), r.headers
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 307, 308) and e.headers.get("Location") and hops < 5:
                url, hops = urllib.parse.urljoin(url, e.headers["Location"]), hops + 1
                continue
            if e.code == 429:  # rate limited: the request was not processed
                time.sleep(int(e.headers.get("Retry-After", "2")))
                problem = "rate limited"
            elif e.code >= 500:
                problem = f"HTTP {e.code}"
                if method == "POST":
                    raise Unconfirmed(f"{method} {path}: {problem}")
            elif e.code == 404 and method == "DELETE":
                return None, {}  # already gone, e.g. deleted by an earlier attempt
            else:
                msg = (f"Meraki API {method} {path}: HTTP {e.code} "
                       f"{e.read().decode('utf-8', 'replace')[:500]}")
                if fatal:
                    sys.exit(msg)
                log("warning: " + msg)
                return None, {}
        except (OSError, http.client.HTTPException) as e:  # timeout, reset, DNS, TLS
            problem = f"{type(e).__name__}: {e}"
            if method == "POST":
                raise Unconfirmed(f"{method} {path}: {problem}")
        failures += 1
        if failures >= tries:
            sys.exit(f"Meraki API {method} {path}: gave up after {tries} attempts ({problem})")
        if problem != "rate limited":
            log(f"warning: {method} {path}: {problem}; retry {failures}/{tries - 1}")
            time.sleep(min(2 ** failures, 30))


def create(base, body):
    """POST that survives a lost response: before trying again, look for an item
    with the same name, so nothing is ever created twice."""
    tries = int(env("BLFEED2MERAKI_API_RETRIES", "6"))
    for attempt in range(1, tries + 1):
        try:
            return _call("POST", base, body)[0]
        except Unconfirmed as e:
            log(f"warning: {e}; checking whether {body['name']!r} was created")
            time.sleep(min(2 ** attempt, 30))
            for item in api_list(base):
                if item.get("name") == body["name"]:
                    return item
    sys.exit(f"Meraki API POST {base}: could not create {body['name']!r} after {tries} attempts")


def api(method, path, body=None, fatal=True):
    return _call(method, path, body, fatal)[0]


def api_list(path):
    """GET a paginated collection, following the Link: rel=next header."""
    items, url = [], path + "?perPage=1000"
    while url:
        page, headers = _call("GET", url)
        items += page or []
        m = re.search(r'<([^>]+)>;\s*rel="?next"?', headers.get("Link") or "")
        url = m.group(1) if m else None
    return items


# ---------------------------------------------------------------- policy objects

def object_name(net):
    # names may only contain letters, digits, space, dash and underscore
    return OBJ_PREFIX + str(net).replace(".", "-").replace("/", "_")


def sync_objects(org, nets, dry_run):
    """Make sure every feed entry has a policy object.
    Returns ({network: object id}, stale managed objects, number created)."""
    base = f"/organizations/{org}/policyObjects"
    managed = [o for o in api_list(base) if (o.get("name") or "").startswith(OBJ_PREFIX)]
    have = {}
    for o in managed:
        try:
            have.setdefault(ipaddress.ip_network(o.get("cidr") or "", strict=False), o)
        except ValueError:
            pass
    ids = {net: str(have[net]["id"]) for net in nets if net in have}
    missing = [net for net in nets if net not in have]
    with Progress("creating objects", 0 if dry_run else len(missing)) as bar:
        for net in missing:
            if dry_run:
                ids[net] = f"new:{net}"
                continue
            obj = create(base, {"name": object_name(net), "category": "network",
                                "type": "cidr", "cidr": str(net), "groupIds": []})
            ids[net] = str(obj["id"])
            bar.step()
    used = set(ids.values())
    stale = [o for o in managed if str(o["id"]) not in used]
    return ids, stale, len(missing)


def plan_groups(existing, want_ids, size):
    """Stable packing: members that are still wanted stay where they are, new ids
    fill free slots, extra groups are added only when everything is full.
    Returns [[existing group or None, name, member ids], ...]."""
    want, placed, plan = set(want_ids), set(), []
    for g in sorted(existing, key=lambda g: g["name"]):
        keep = [i for i in map(str, g.get("objectIds") or [])
                if i in want and i not in placed][:size]
        placed.update(keep)
        plan.append([g, g["name"], keep])
    new = [i for i in want_ids if i not in placed]
    for entry in plan:
        room = size - len(entry[2])
        entry[2] += new[:room]
        new = new[room:]
    names, n = {e[1] for e in plan}, 1
    while new:
        while f"{GRP_PREFIX}{n:02d}" in names:
            n += 1
        name = f"{GRP_PREFIX}{n:02d}"
        names.add(name)
        plan.append([None, name, new[:size]])
        new = new[size:]
    return plan


def sync_groups(org, want_ids, size, dry_run):
    """Returns (ids of groups that hold members, now-empty groups, number changed)."""
    base = f"/organizations/{org}/policyObjects/groups"
    existing = [g for g in api_list(base) if (g.get("name") or "").startswith(GRP_PREFIX)]
    plan = plan_groups(existing, want_ids, size)

    def differs(group, members):
        return set(members) != set(map(str, group.get("objectIds") or []))

    changed = sum(1 for g, _, m in plan if g is None or (m and differs(g, m)))
    live, empty = [], []
    with Progress("updating groups", 0 if dry_run else changed) as bar:
        for group, name, members in plan:
            if group is None:
                if dry_run:
                    live.append(f"new:{name}")
                    continue
                group = create(base, {"name": name, "category": "NetworkObjectGroup",
                                      "objectIds": members})
                bar.step()
            elif not members:
                empty.append(group)  # dropped from the rules first, deleted afterwards
                continue
            elif differs(group, members) and not dry_run:
                api("PUT", f"{base}/{group['id']}", {"name": name, "objectIds": members})
                bar.step()
            live.append(str(group["id"]))
    return live, empty, changed


# ---------------------------------------------------------------- firewall rules

def is_managed(rule):
    return (rule.get("comment") or "").startswith(TAG)


def build_rules(group_ids, direction, syslog):
    if not group_ids:
        return []
    refs = [f"GRP({g})" for g in group_ids]
    # one rule referencing every group; BLFEED2MERAKI_RULE_PER_GROUP=true makes one rule per group
    sets = [[r] for r in refs] if flag("BLFEED2MERAKI_RULE_PER_GROUP", "false") else [refs]
    inbound = direction == "inbound"
    return [{
        "comment": TAG if len(sets) == 1 else f"{TAG} {i + 1}/{len(sets)}",
        "policy": "deny",
        "protocol": "any",
        "srcPort": "Any",
        "srcCidr": ",".join(s) if inbound else "Any",
        "destPort": "Any",
        "destCidr": "Any" if inbound else ",".join(s),
        "syslogEnabled": syslog,
    } for i, s in enumerate(sets)]


def tokens(rules, field):
    return {t.strip() for r in rules for t in (r.get(field) or "").split(",") if t.strip()}


def apply_rules(network_id, direction, want, dry_run):
    path = f"/networks/{network_id}/appliance/firewall/{ENDPOINT[direction]}"
    field = "srcCidr" if direction == "inbound" else "destCidr"
    rules = (api("GET", path) or {}).get("rules", [])
    default = rules[-1] if rules and rules[-1].get("comment") == "Default rule" else None
    managed = [r for r in rules if is_managed(r)]
    others = [r for r in rules if not is_managed(r) and r is not default]

    in_sync = (
        tokens(managed, field) == tokens(want, field)
        and len(managed) == len(want)
        and all(m.get("syslogEnabled") == w["syslogEnabled"] and m.get("policy") == "deny"
                for m, w in zip(managed, want))
        and rules[:len(managed)] == managed  # still on top
    )
    label = f"{network_id} {direction}"
    if in_sync:
        print(f"{label}: rules unchanged")
        return False
    body = {"rules": want + others}
    if default is not None:  # keep the default rule's logging setting as it was
        body["syslogDefaultRule"] = bool(default.get("syslogEnabled"))
    summary = (f"{label}: {len(want)} managed rule(s) referencing "
               f"{len(tokens(want, field))} group(s), {len(others)} existing rules kept")
    if dry_run:
        print("[dry-run] " + summary)
        return True
    api("PUT", path, body)
    print(summary)
    return True


# ---------------------------------------------------------------- sync

def reconcile(org, network_ids, nets, dry_run):
    """One pass that moves Meraki towards the feed. Returns True if it changed
    (or, in a dry run, would change) anything."""
    size = int(env("BLFEED2MERAKI_GROUP_SIZE", "150"))
    syslog = flag("BLFEED2MERAKI_SYSLOG", "true")
    ids, stale, created = sync_objects(org, nets, dry_run)
    live, empty, changed = sync_groups(org, [ids[n] for n in nets], size, dry_run)
    print(f"{'[dry-run] ' if dry_run else ''}org {org}: {len(nets)} entries in {len(live)} "
          f"group(s); objects +{created} -{len(stale)}, groups changed {changed}, "
          f"groups removed {len(empty)}")
    touched = bool(created or stale or changed or empty)
    for network_id in network_ids:
        for direction in csv("BLFEED2MERAKI_DIRECTIONS", "outbound"):
            rules = build_rules(live, direction, syslog)
            touched = apply_rules(network_id, direction, rules, dry_run) or touched
    if dry_run:
        return touched
    # clean up only after no rule points at them: groups first, then objects
    with Progress("removing unused", len(empty) + len(stale)) as bar:
        for group in empty:
            api("DELETE", f"/organizations/{org}/policyObjects/groups/{group['id']}", fatal=False)
            bar.step()
        for obj in stale:
            api("DELETE", f"/organizations/{org}/policyObjects/{obj['id']}", fatal=False)
            bar.step()
    return touched


def verify(org, network_ids, nets):
    """Reads objects, groups and rules back from Meraki and compares them with the
    feed. Returns (errors, leftovers): errors mean the wrong set of IPs is blocked,
    leftovers are unused managed objects or groups still waiting to be deleted."""
    errors, leftovers = [], []
    size = int(env("BLFEED2MERAKI_GROUP_SIZE", "150"))
    managed = [o for o in api_list(f"/organizations/{org}/policyObjects")
               if (o.get("name") or "").startswith(OBJ_PREFIX)]
    have = {}
    for o in managed:
        try:
            have.setdefault(ipaddress.ip_network(o.get("cidr") or "", strict=False), str(o["id"]))
        except ValueError:
            pass
    missing = [n for n in nets if n not in have]
    if missing:
        errors.append(f"{len(missing)} feed entries have no policy object (e.g. {missing[0]})")
    want_ids = {have[n] for n in nets if n in have}

    groups = [g for g in api_list(f"/organizations/{org}/policyObjects/groups")
              if (g.get("name") or "").startswith(GRP_PREFIX)]
    grouped = set()
    for g in groups:
        members = set(map(str, g.get("objectIds") or []))
        if not members:
            leftovers.append(f"empty group {g['name']}")
        if len(members) > size:
            errors.append(f"group {g['name']} holds {len(members)} objects, limit is {size}")
        grouped |= members
    if grouped != want_ids:
        errors.append(f"groups hold {len(grouped)} objects, feed needs {len(want_ids)} "
                      f"({len(want_ids - grouped)} missing, {len(grouped - want_ids)} extra)")
    unused = [o for o in managed if str(o["id"]) not in want_ids | grouped]
    if unused:
        leftovers.append(f"{len(unused)} unused policy objects (e.g. {unused[0]['name']})")

    want_refs = {f"GRP({g['id']})" for g in groups if g.get("objectIds")}
    for network_id in network_ids:
        for direction in csv("BLFEED2MERAKI_DIRECTIONS", "outbound"):
            field = "srcCidr" if direction == "inbound" else "destCidr"
            path = f"/networks/{network_id}/appliance/firewall/{ENDPOINT[direction]}"
            rules = (api("GET", path) or {}).get("rules", [])
            mine = [r for r in rules if is_managed(r)]
            refs = tokens(mine, field)
            if refs != want_refs:
                errors.append(f"{network_id} {direction}: rule references {len(refs)} group(s), "
                              f"expected {len(want_refs)}")
            elif rules[:len(mine)] != mine:
                errors.append(f"{network_id} {direction}: managed rule is not on top")
            elif any(r.get("policy") != "deny" for r in mine):
                errors.append(f"{network_id} {direction}: managed rule is not a deny rule")
    return errors, leftovers


def sync_org(org, network_ids, nets, dry_run):
    """Reconcile, read everything back, and repeat until Meraki matches the feed."""
    passes = int(env("BLFEED2MERAKI_SYNC_PASSES", "3"))
    errors, leftovers = [], []
    for n in range(1, passes + 1):
        touched = reconcile(org, network_ids, nets, dry_run)
        if dry_run:
            return
        if not touched:  # the pass read everything and found nothing to change
            print(f"org {org}: consistent with the feed ({len(nets)} entries)")
            return
        errors, leftovers = verify(org, network_ids, nets)
        if not errors and not leftovers:
            print(f"org {org}: verified after pass {n}, consistent with the feed "
                  f"({len(nets)} entries)")
            return
        for problem in errors + leftovers:
            print(f"org {org}: check after pass {n}: {problem}")
        if n < passes:
            print(f"org {org}: running pass {n + 1}")
    if errors:
        sys.exit(f"org {org}: still inconsistent after {passes} passes")
    print(f"warning: org {org}: blocking is correct, but cleanup is incomplete: "
          + "; ".join(leftovers))


def run(nets, dry_run):
    orgs = {}
    for network_id in csv("MERAKI_NETWORK_IDS", None):
        org = api("GET", f"/networks/{network_id}")["organizationId"]
        orgs.setdefault(org, []).append(network_id)
    for org, network_ids in orgs.items():
        sync_org(org, network_ids, nets, dry_run)


def sync_once(dry_run):
    limit = int(env("BLFEED2MERAKI_LIMIT", "0"))
    if limit < 0:
        sys.exit("BLFEED2MERAKI_LIMIT must be 0 (no limit) or a positive number")
    nets = fetch_feeds(limit)
    max_entries = int(env("BLFEED2MERAKI_MAX_ENTRIES", "2000"))
    if not nets:
        sys.exit("feed produced 0 usable entries; leaving Meraki untouched")
    if len(nets) > max_entries:
        sys.exit(f"{len(nets)} entries after aggregation exceeds BLFEED2MERAKI_MAX_ENTRIES="
                 f"{max_entries}; leaving Meraki untouched")
    if not dry_run:
        os.makedirs(STATE_DIR, exist_ok=True)
        tmp = BLOCKLIST_FILE + ".tmp"
        with open(tmp, "w") as f:
            f.write("\n".join(str(n) for n in nets) + "\n")
        os.replace(tmp, BLOCKLIST_FILE)  # the hit counter reloads this
    run(nets, dry_run)


def cmd_sync(args):
    if args.once or args.dry_run:  # a dry run is always a single pass
        if args.sleep is not None:
            sys.exit("--sleep does not apply to a single run (--once or --dry-run)")
        return sync_once(args.dry_run)

    minutes = args.sleep if args.sleep is not None else float(env("BLFEED2MERAKI_SLEEP_MINUTES", "15"))
    if minutes <= 0:
        sys.exit("the sleep time must be greater than 0 minutes")
    # a wrong setting should stop the service at start, not fail quietly every cycle
    env("MERAKI_API_KEY"), csv("BLFEED2MERAKI_URLS", None), csv("MERAKI_NETWORK_IDS", None)
    cycle = 0
    try:
        while True:
            cycle += 1
            print(f"=== sync #{cycle} at {time.strftime('%Y-%m-%d %H:%M:%S')}")
            try:
                sync_once(args.dry_run)
            except SystemExit as e:  # a failed cycle must not end the loop
                if e.code not in (0, None):
                    print(f"sync #{cycle} failed: {e.code}")
            except Exception as e:
                print(f"sync #{cycle} failed: {type(e).__name__}: {e}")
            wake = time.strftime("%H:%M:%S", time.localtime(time.time() + minutes * 60))
            print(f"sleeping {minutes:g} min, next sync at {wake}")
            time.sleep(minutes * 60)
    except KeyboardInterrupt:
        try:
            print("\nstopped")
        except OSError:
            pass


def cmd_remove(args):
    run([], args.dry_run)


# ---------------------------------------------------------------- hit counter

FLOW = re.compile(r"(?P<fw>\S+)\s+(?:flows|firewall|cellular_firewall|vpn_firewall)\b(?P<rest>.*)")
KV = re.compile(r"(\w+)=(\S+)")


def parse_flow(line):
    """Returns (firewall, src, dst, proto, dport) for a denied flow, else None.
    Handles both MX log styles: '... firewall deny src=...' and
    '... flows src=... pattern: 1 all' / 'pattern: deny all'."""
    m = FLOW.search(line)
    if not m:
        return None
    rest = m.group("rest")
    if not (re.match(r"\s+deny\b", rest) or re.search(r"pattern:\s*(?:1|deny)\b", rest)):
        return None
    kv = dict(KV.findall(rest))
    if "src" not in kv or "dst" not in kv:
        return None
    return (m.group("fw"), kv["src"].split(":")[0], kv["dst"].split(":")[0],
            kv.get("protocol", ""), int(kv["dport"]) if kv.get("dport", "").isdigit() else 0)


class Blocklist:
    def __init__(self, path):
        self.path, self.mtime, self.by_prefix, self.count = path, 0, {}, 0

    def reload(self):
        try:
            mtime = os.stat(self.path).st_mtime
        except OSError:
            return False
        if mtime == self.mtime:
            return False
        by_prefix = {}
        with open(self.path) as f:
            for line in f:
                try:
                    net = ipaddress.ip_network(line.strip())
                except ValueError:
                    continue
                by_prefix.setdefault(net.prefixlen, set()).add(int(net.network_address))
        self.by_prefix, self.mtime = by_prefix, mtime
        self.count = sum(len(v) for v in by_prefix.values())
        return True

    def __contains__(self, ip):
        try:
            n = int(ipaddress.IPv4Address(ip))
        except ValueError:
            return False
        return any((n >> (32 - p) << (32 - p)) in s for p, s in self.by_prefix.items())


def open_db():
    os.makedirs(STATE_DIR, exist_ok=True)
    # the listener and the uploader thread each hold a connection: WAL lets one
    # read while the other writes, and the timeout waits out the other's commit
    db = sqlite3.connect(DB_FILE, timeout=30)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("""CREATE TABLE IF NOT EXISTS hits (
        blocked_ip TEXT, peer TEXT, proto TEXT, dport INTEGER, firewall TEXT,
        hits INTEGER, first_seen REAL, last_seen REAL,
        PRIMARY KEY (blocked_ip, peer, proto, dport, firewall))""")
    # hits waiting to be uploaded; a row is deleted only once the endpoint accepted it.
    # Every hit is queued, also while no upload URL is set, so hits from any session
    # are sent once BLFEED2MERAKI_HITS_URL is configured.
    db.execute("""CREATE TABLE IF NOT EXISTS hit_outbox (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, ts REAL NOT NULL)""")
    if db.execute("PRAGMA user_version").fetchone()[0] < 1:
        # hits.db from before the outbox existed: per-hit times were never stored,
        # only first_seen / last_seen per (ip, peer, proto, port, firewall), so
        # queue those, oldest first. The endpoint skips any it already has.
        db.execute("""INSERT INTO hit_outbox (ip, ts)
            SELECT ip, ts FROM (SELECT blocked_ip AS ip, first_seen AS ts FROM hits
                                UNION SELECT blocked_ip, last_seen FROM hits)
            ORDER BY ts""")
        db.execute("PRAGMA user_version = 1")
    db.commit()
    return db


def trim_outbox(db, limit):
    """Bounds the upload backlog: beyond `limit` hits, the oldest are dropped."""
    excess = db.execute("SELECT COUNT(*) FROM hit_outbox").fetchone()[0] - limit
    if excess > 0:
        db.execute("DELETE FROM hit_outbox WHERE id IN "
                   "(SELECT id FROM hit_outbox ORDER BY id LIMIT ?)", (excess,))
        db.commit()
        log(f"warning: upload backlog above BLFEED2MERAKI_HITS_QUEUE_MAX={limit}, "
            f"dropped the {excess} oldest hits")


class FloodGate:
    """Anti-flood for the upload: an IP with more than `limit` hits in the last
    `window` seconds is uploaded at most once every `interval` seconds until it
    calms down. Local counts in hits.db are not affected. limit=0 turns it off."""

    def __init__(self, limit, window, interval):
        if limit < 0 or window <= 0 or interval <= 0:
            sys.exit("BLFEED2MERAKI_FLOOD_HITS must be 0 (off) or more, and "
                     "BLFEED2MERAKI_FLOOD_WINDOW and BLFEED2MERAKI_FLOOD_INTERVAL above 0")
        self.limit, self.window, self.interval = limit, window, interval
        self.recent = {}   # ip -> deque of its latest hit times (at most limit + 1)
        self.queued = {}   # ip -> time its last hit was queued for upload
        self.flooding = set()
        self.last_prune = time.time()

    @classmethod
    def from_env(cls):
        return cls(int(env("BLFEED2MERAKI_FLOOD_HITS", "30")),
                   float(env("BLFEED2MERAKI_FLOOD_WINDOW", "30")),
                   float(env("BLFEED2MERAKI_FLOOD_INTERVAL", "30")))

    def allow(self, ip, now):
        """True if this hit should be queued for upload."""
        if not self.limit:
            return True
        q = self.recent.setdefault(ip, collections.deque(maxlen=self.limit + 1))
        q.append(now)
        while q[0] < now - self.window:  # the window includes both ends: 1 hit/s for 30s = 31
            q.popleft()
        if len(q) <= self.limit:
            self.flooding.discard(ip)
        else:
            if ip not in self.flooding:
                self.flooding.add(ip)
                log(f"flood: {ip} over {self.limit} hits in {self.window:g}s, "
                    f"uploading 1 hit per {self.interval:g}s until it calms down")
            if now - self.queued.get(ip, float("-inf")) < self.interval:
                return False
        self.queued[ip] = now
        return True

    def prune(self, now):
        """Forget IPs that have been quiet long enough not to matter any more."""
        if now - self.last_prune < 60:
            return
        self.last_prune = now
        quiet = now - max(self.window, self.interval)
        for ip in [ip for ip, q in self.recent.items() if q[-1] <= quiet]:
            del self.recent[ip]
            self.queued.pop(ip, None)
            self.flooding.discard(ip)


def record(db, blocklist, line, now, gate=None):
    """Counts the line if it is a denied flow involving a blocklisted IP, and queues
    it for upload in the same transaction as the count, unless the flood gate holds
    it back. Returns "hit", "throttled" (counted, not queued for upload),
    "unlisted" (denied flow, IP not on the list) or "ignored"."""
    flow = parse_flow(line)
    if not flow:
        return "ignored"
    fw, src, dst, proto, dport = flow
    if dst in blocklist:
        blocked, peer = dst, src
    elif src in blocklist:
        blocked, peer = src, dst
    else:
        return "unlisted"
    db.execute("""INSERT INTO hits VALUES (?,?,?,?,?,1,?,?)
        ON CONFLICT(blocked_ip, peer, proto, dport, firewall)
        DO UPDATE SET hits = hits + 1, last_seen = excluded.last_seen""",
               (blocked, peer, proto, dport, fw, now, now))
    if gate and not gate.allow(blocked, now):
        return "throttled"
    db.execute("INSERT INTO hit_outbox (ip, ts) VALUES (?, ?)", (blocked, now))
    return "hit"


# ---------------------------------------------------------------- hit upload

MAX_BATCH = 10000  # the endpoint refuses larger batches


def _retry_after(headers):
    try:
        return min(max(float(headers.get("Retry-After") or ""), 1.0), 600.0)
    except ValueError:  # missing, or an HTTP date
        return None


class HitUploader(threading.Thread):
    """Posts hits to BLFEED2MERAKI_HITS_URL as {"api_token": ..., "hits": [{"ip", "timestamp"}]}.

    Failover: the listener writes each hit to the hit_outbox table in hits.db in the
    same transaction as the local count, and a row leaves the outbox only after the
    endpoint has accepted its batch. An endpoint outage, a network failure, a restart
    or a crash therefore loses nothing; the backlog is sent, oldest first, once the
    endpoint answers again; that includes hits from past sessions and from sessions
    that ran without an upload URL. The endpoint skips (api_token, timestamp, ip) duplicates,
    so resending a batch whose response was lost never double-counts.

    A batch is sent as soon as BATCH_SIZE hits are waiting, or BATCH_SECONDS after
    the last send if at least one hit is waiting. Failures back off exponentially
    (up to 5 minutes), honouring Retry-After on 429/503."""

    def __init__(self, debug=False):
        super().__init__(name="hit-uploader", daemon=True)
        self.url = env("BLFEED2MERAKI_HITS_URL")
        self.token = env("BLFEED2MERAKI_HITS_API_TOKEN")
        self.size = int(env("BLFEED2MERAKI_HITS_BATCH_SIZE", "500"))
        self.interval = float(env("BLFEED2MERAKI_HITS_BATCH_SECONDS", "30"))
        self.timeout = float(env("BLFEED2MERAKI_HITS_TIMEOUT", "30"))
        self.max_queue = int(env("BLFEED2MERAKI_HITS_QUEUE_MAX", "1000000"))
        self.debug = debug
        if not re.match(r"https?://", self.url):
            sys.exit("BLFEED2MERAKI_HITS_URL must start with http:// or https://")
        if not self.token:
            sys.exit("BLFEED2MERAKI_HITS_API_TOKEN must be set when BLFEED2MERAKI_HITS_URL is set")
        if not 1 <= self.size <= MAX_BATCH:
            sys.exit(f"BLFEED2MERAKI_HITS_BATCH_SIZE must be between 1 and {MAX_BATCH}")
        if self.interval <= 0:
            sys.exit("BLFEED2MERAKI_HITS_BATCH_SECONDS must be greater than 0")
        self.stopping = threading.Event()
        # read by the listener's status line (plain ints/strings: safe under the GIL)
        self.sent = self.inserted = 0
        self.failing_since = self.problem = None

    def pending(self, db, cap=None):
        if cap is None:
            return db.execute("SELECT COUNT(*) FROM hit_outbox").fetchone()[0]
        return db.execute("SELECT COUNT(*) FROM (SELECT 1 FROM hit_outbox LIMIT ?)",
                          (cap,)).fetchone()[0]

    def trim(self, db):
        trim_outbox(db, self.max_queue)

    def post(self, body):
        """Returns (ok, seconds to wait before retrying or None, parsed response)."""
        headers = {"Content-Type": "application/json", "Accept": "application/json",
                   "User-Agent": "blfeed2Meraki/1.2"}
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(),
                                     method="POST", headers=headers)
        try:
            with _opener.open(req, timeout=self.timeout) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:300].strip()
            problem = f"HTTP {e.code}" + (f" {detail}" if detail else "")
            return False, _retry_after(e.headers), problem
        except (OSError, http.client.HTTPException) as e:  # timeout, reset, DNS, TLS
            return False, None, f"{type(e).__name__}: {e}"
        try:
            return True, None, json.loads(raw) if raw else {}
        except ValueError:
            return True, None, {}

    def send_batch(self, db):
        rows = db.execute("SELECT id, ip, ts FROM hit_outbox ORDER BY id LIMIT ?",
                          (self.size,)).fetchall()
        body = {"api_token": self.token, "hits": [
            {"ip": ip, "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))}
            for _, ip, ts in rows]}
        ok, wait, result = self.post(body)
        if not ok:
            return False, wait, result
        # ids only grow and only the listener inserts, so the range is exactly this batch
        db.execute("DELETE FROM hit_outbox WHERE id BETWEEN ? AND ?", (rows[0][0], rows[-1][0]))
        db.commit()
        inserted = result.get("inserted") if isinstance(result, dict) else None
        self.sent += len(rows)
        if isinstance(inserted, int):
            self.inserted += inserted
        if self.debug:
            log(f"hit upload: sent {len(rows)}, inserted {inserted if inserted is not None else '?'}, "
                f"{self.pending(db)} still queued")
        return True, None, None

    def status(self):
        """Upload part of the listener's periodic status line."""
        text = f"uploaded {self.sent} since start ({self.inserted} new at the endpoint)"
        if self.failing_since is not None:
            since = time.strftime("%H:%M:%S", time.localtime(self.failing_since))
            return f"{text}, endpoint FAILING since {since} ({self.problem})"
        return f"{text}, endpoint ok"

    def run(self):
        db = open_db()
        self.trim(db)
        backlog = self.pending(db)
        if backlog:
            log(f"hit upload: {backlog} hits queued from past sessions, sending them first")
        last_send = time.monotonic()
        failures, retry_at, last_trim = 0, 0.0, time.monotonic()
        while True:
            stopping = self.stopping.is_set()
            now = time.monotonic()
            if now - last_trim >= 60:
                self.trim(db)
                last_trim = now
            queued = self.pending(db, self.size)
            due = queued and (queued >= self.size or stopping or now - last_send >= self.interval)
            if stopping and (not queued or now < retry_at):
                return  # whatever is left stays queued for the next start
            if due and now >= retry_at:
                ok, wait, problem = self.send_batch(db)
                if ok:
                    if failures:
                        log(f"hit upload: endpoint reachable again, "
                            f"{self.pending(db)} hits still queued")
                    failures, last_send = 0, time.monotonic()
                    self.failing_since = self.problem = None
                    continue  # a full batch may be waiting already
                failures += 1
                self.problem = problem
                if self.failing_since is None:
                    self.failing_since = time.time()
                delay = wait or min(2 ** failures, 300)
                retry_at = time.monotonic() + delay
                log(f"warning: hit upload to {self.url} failed ({problem}); "
                    f"{self.pending(db)} hits kept, retry in {delay:g}s")
                if stopping:
                    return
            self.stopping.wait(1.0)

    def close(self, timeout=15):
        """Flush what is queued (within the timeout) and stop."""
        self.stopping.set()
        self.join(timeout)


LABEL = {"hit": "HIT     ", "throttled": "HIT-thr ", "unlisted": "unlisted",
         "ignored": "ignored "}


def status_line(db, counts, period, uploader):
    """One line for the listener's periodic status, e.g.
    status: 152 hits in the last 60s, 1234 since start (12 throttled), 98765 in hits.db |
    uploaded 1200 since start (1198 new at the endpoint), endpoint ok, 34 waiting"""
    recent = counts["period_hit"] + counts["period_throttled"]
    session = counts["hit"] + counts["throttled"]
    total = db.execute("SELECT COALESCE(SUM(hits), 0) FROM hits").fetchone()[0]
    waiting = db.execute("SELECT COUNT(*) FROM hit_outbox").fetchone()[0]
    line = (f"status: {recent} hits in the last {period:.0f}s, {session} since start "
            f"({counts['throttled']} throttled), {total} in hits.db | ")
    if uploader:
        return line + f"{uploader.status()}, {waiting} waiting"
    return line + f"upload off (BLFEED2MERAKI_HITS_URL not set), {waiting} waiting"


def cmd_listen(args):
    db, blocklist = open_db(), Blocklist(BLOCKLIST_FILE)
    gate = FloodGate.from_env()
    uploader = None
    if env("BLFEED2MERAKI_HITS_URL", ""):
        uploader = HitUploader(debug=args.debug or args.verbose)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((env("BLFEED2MERAKI_LISTEN_ADDR", "0.0.0.0"), int(env("BLFEED2MERAKI_LISTEN_PORT", "5514"))))
    sock.settimeout(1.0)
    # systemd stops the service with SIGTERM: exit through the finally below
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    print(f"listening on udp/{sock.getsockname()[1]}", flush=True)
    if uploader:
        print(f"uploading hits to {uploader.url} every {uploader.size} hits or "
              f"{uploader.interval:g}s", flush=True)
        uploader.start()
    else:
        print("BLFEED2MERAKI_HITS_URL not set: hits are queued in hits.db and uploaded "
              "once it is", flush=True)
    if gate.limit:
        print(f"flood protection: an IP with over {gate.limit} hits in {gate.window:g}s is "
              f"uploaded once per {gate.interval:g}s", flush=True)
    queue_max = int(env("BLFEED2MERAKI_HITS_QUEUE_MAX", "1000000"))
    status_every = float(env("BLFEED2MERAKI_STATUS_SECONDS", "60"))
    counts = collections.Counter()  # results since start, and "period_*" since the last status
    last_reload = last_commit = 0
    last_trim = last_status = time.time()
    try:
        while True:
            now = time.time()
            if status_every > 0 and now - last_status >= status_every:
                db.commit()
                print(status_line(db, counts, now - last_status, uploader), flush=True)
                for k in [k for k in counts if k.startswith("period_")]:
                    del counts[k]
                last_status = now
            if not uploader and now - last_trim > 60:  # the uploader trims when it runs
                trim_outbox(db, queue_max)
                last_trim = now
            if now - last_reload > 30:
                if blocklist.reload() and (args.debug or args.verbose):
                    print(f"blocklist loaded: {blocklist.count} entries", flush=True)
                last_reload = now
            if now - last_commit > 1:  # batch writes: at most one commit a second
                db.commit()
                last_commit = now
            gate.prune(now)
            try:
                data, sender = sock.recvfrom(8192)
            except socket.timeout:
                continue
            line = data.decode("utf-8", "replace")
            result = record(db, blocklist, line, now, gate)
            counts[result] += 1
            counts["period_" + result] += 1
            # --debug prints counted hits; adding --verbose prints every record received
            if args.verbose or (args.debug and result in ("hit", "throttled")):
                print(f"{LABEL[result]} {sender[0]}  {line.strip()}", flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        db.commit()  # nothing counted is lost, and the uploader can see the last hits
        if uploader:
            uploader.close()


def cmd_hits(args):
    db = open_db()
    rows = db.execute("""SELECT blocked_ip, SUM(hits), COUNT(DISTINCT peer), MAX(last_seen)
        FROM hits GROUP BY blocked_ip ORDER BY 2 DESC LIMIT ?""", (args.top,)).fetchall()
    total = db.execute("SELECT COALESCE(SUM(hits), 0) FROM hits").fetchone()[0]
    queued = db.execute("SELECT COUNT(*) FROM hit_outbox").fetchone()[0]
    if args.json:
        print(json.dumps({"total_hits": total, "upload_queued": queued, "top": [
            {"ip": ip, "hits": n, "peers": peers, "last_seen": int(last)}
            for ip, n, peers, last in rows]}, indent=2))
        return
    print(f"total blocked flows: {total}")
    print(f"waiting for upload:  {queued}")
    print()
    print(f"{'blocked ip':<18}{'hits':>8}{'peers':>7}  last seen")
    for ip, n, peers, last in rows:
        print(f"{ip:<18}{n:>8}{peers:>7}  {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(last))}")


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sync")
    s.add_argument("--once", action="store_true", help="sync one time and exit")
    s.add_argument("--dry-run", action="store_true",
                   help="show what one sync would change, change nothing, and exit")
    s.add_argument("--sleep", type=float, metavar="MINUTES",
                   help="minutes to wait between syncs (default: BLFEED2MERAKI_SLEEP_MINUTES, or 15)")
    s.add_argument("--forever", action="store_true", help=argparse.SUPPRESS)  # now the default
    s.set_defaults(fn=cmd_sync)
    s = sub.add_parser("remove"); s.add_argument("--dry-run", action="store_true"); s.set_defaults(fn=cmd_remove)
    s = sub.add_parser("listen")
    s.add_argument("--debug", action="store_true", help="print each counted hit")
    s.add_argument("--verbose", "-v", action="store_true",
                   help="debug output for every record received, counted or not")
    s.set_defaults(fn=cmd_listen)
    s = sub.add_parser("hits"); s.add_argument("--json", action="store_true")
    s.add_argument("--top", type=int, default=25); s.set_defaults(fn=cmd_hits)
    args = p.parse_args()
    sys.stdout.reconfigure(line_buffering=True)  # show output promptly under systemd
    args.fn(args)


if __name__ == "__main__":
    main()
