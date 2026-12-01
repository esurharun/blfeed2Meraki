# blfeed2Meraki

Keep a Cisco Meraki MX firewall blocking the IPs on a URL-hosted block list, and count how often the block is hit.

Meraki MX has no built-in way to load a block list from a URL. `blfeed2Meraki.py` does it through the Meraki Dashboard API: it downloads the list, turns it into policy objects and object groups, and keeps one deny rule on each network pointing at those groups. It then repeats on a timer.

- One Python file, standard library only (Python 3.8+).
- Leaves your own firewall rules, policy objects and groups alone.
- Safe to interrupt and re-run: every run brings Meraki back in line with the feed.

> **Status:** every feature has been tested against a mock of the Meraki API, not against a live Meraki organization. Start with `sync --dry-run` and one test network. See [Known limits](#known-limits).

## Contents

- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Install](#install)
- [Configure](#configure)
- [Run](#run)
- [Run as a service](#run-as-a-service)
- [Hit counts](#hit-counts)
- [Settings reference](#settings-reference)
- [Reliability](#reliability)
- [Known limits](#known-limits)
- [Troubleshooting](#troubleshooting)
- [Uninstall](#uninstall)

## How it works

```
feed URL(s) ──> filter + aggregate ──> policy objects ──> object groups ──> one deny rule per network
                                       blfeed-45-61-10-7_32   blfeed-grp-01      "[blfeed]", on top
```

1. **Download** each feed URL. A feed is plain text with one IPv4 address or CIDR per line. `#` and `;` start a comment, and anything after the first column is ignored.
2. **Filter** out entries that must never be blocked (see [Feed safety](#feed-safety)), drop duplicates, apply the optional limit, and merge adjacent ranges.
3. **Policy objects:** each remaining entry becomes an organization-wide policy object named after its address, for example `blfeed-45-61-10-7_32`.
4. **Object groups:** objects are packed into groups named `blfeed-grp-01`, `blfeed-grp-02`, and so on (150 per group by default).
5. **Firewall rule:** each managed network gets a single deny rule with the comment `[blfeed]`, placed first in the Layer 3 rules, whose destination is the list of groups.
6. **Verify:** after any change, the script reads the objects, groups and rules back and confirms they match the feed.
7. **Wait** 15 minutes (configurable), reload the feed and repeat.

When the feed changes, only the affected objects and groups are updated. The firewall rules are rewritten only when a group is added or removed. Entries that leave the feed are removed from their group and their objects are deleted.

The script only ever touches things it created: rules whose comment starts with `[blfeed]`, objects named `blfeed-...`, and groups named `blfeed-grp-...`.

### Feed safety

A feed is someone else's data, so entries are dropped when they are:

- not IPv4;
- private, loopback, link-local, multicast or otherwise non-public ranges;
- wider than `/8` (`BLFEED2MERAKI_MIN_PREFIX`);
- overlapping anything in `BLFEED2MERAKI_NEVER_BLOCK` (put your own public IPs there).

If a feed is unreachable, empty, or larger than `BLFEED2MERAKI_MAX_ENTRIES`, the run stops and Meraki is left exactly as it was.

## Requirements

- A Linux host with Python 3.8 or newer. No extra packages.
- Outbound HTTPS from that host to `api.meraki.com` and to the feed URL.
- A Meraki Dashboard API key from a full organization administrator. Policy objects and groups are organization-wide, so a network-only admin is not enough.
- The IDs of the MX networks to manage.
- Optional, for per-IP hit counts: the MX must be able to send syslog to this host (UDP 5514 by default).

## Install

```bash
sudo mkdir -p /opt/blfeed2Meraki /var/lib/blfeed2Meraki
sudo cp blfeed2Meraki.py /opt/blfeed2Meraki/
sudo cp blfeed2Meraki.env.example /opt/blfeed2Meraki/blfeed2Meraki.env
sudo chmod 600 /opt/blfeed2Meraki/blfeed2Meraki.env
```

Any directory works. The script reads `blfeed2Meraki.env` from the directory it lives in, so keep the two files together.

## Configure

### 1. Get an API key

In the Meraki dashboard: **Organization > Configure > API & Webhooks > API keys and access > Generate API Key**.

- Copy the key when it is shown. The dashboard does not display it again.
- The key has the same permissions as the admin account that created it.
- Admins who sign in through SAML/SSO cannot generate keys.

### 2. Find the network IDs

The ID in the dashboard URL is not the API ID. List them through the API:

```bash
export KEY=your_api_key

# organization IDs
curl -sL -H "Authorization: Bearer $KEY" https://api.meraki.com/api/v1/organizations \
  | python3 -c 'import json,sys; [print(o["id"], o["name"]) for o in json.load(sys.stdin)]'

# MX networks in one organization (replace ORG_ID)
curl -sL -H "Authorization: Bearer $KEY" "https://api.meraki.com/api/v1/organizations/ORG_ID/networks?perPage=1000" \
  | python3 -c 'import json,sys; [print(n["id"], n["name"]) for n in json.load(sys.stdin) if "appliance" in n["productTypes"]]'
```

Network IDs look like `L_123456789012345678` or `N_...`.

### 3. Edit `blfeed2Meraki.env`

The minimum:

```ini
MERAKI_API_KEY=your_api_key
MERAKI_NETWORK_IDS=L_123456789012345678,N_234567890123456789
BLFEED2MERAKI_URLS=https://example.com/blocklist.txt
BLFEED2MERAKI_NEVER_BLOCK=203.0.113.10/32
```

Everything else has a default; see the [Settings reference](#settings-reference). Networks in different organizations are handled automatically.

## Run

Always start with a dry run. It reads from Meraki, prints what a sync would change, and changes nothing:

```bash
python3 /opt/blfeed2Meraki/blfeed2Meraki.py sync --dry-run
```

To try it on a handful of addresses first, set `BLFEED2MERAKI_LIMIT=10` in `blfeed2Meraki.env`.

### Commands

| Command | What it does |
|---|---|
| `sync` | Sync, wait 15 minutes, reload the feed, sync again, until stopped |
| `sync --sleep 5` | Same, waiting 5 minutes between syncs |
| `sync --once` | Sync one time and exit |
| `sync --dry-run` | Show what one sync would change, change nothing, and exit |
| `remove` | Delete the rule, groups and objects this tool created |
| `remove --dry-run` | Show what `remove` would delete |
| `listen` | Run the syslog hit counter (see [Hit counts](#hit-counts)) |
| `hits` | Show hit counts; `--json` for machine-readable output, `--top N` for more rows |

### What a sync prints

```
=== sync #1 at 2026-11-21 13:55:49
feed https://example.com/blocklist.txt: 1832 entries, 4 skipped
creating objects  [#######-----------------------] 460/1832  25%  eta 4m10s
updating groups   [##############################] 13/13 100%  done in 9s
org 123456: 1832 entries in 13 group(s); objects +1832 -0, groups changed 13, groups removed 0
L_123456789012345678 outbound: 1 managed rule(s) referencing 13 group(s), 22 existing rules kept
org 123456: verified after pass 1, consistent with the feed (1832 entries)
sleeping 15 min, next sync at 14:16:02
```

- On a terminal, slow phases show a progress bar. When output is piped (systemd, cron), a line is printed every 10% instead.
- A sync that finds nothing to change prints `consistent with the feed` and makes no changes.
- In the loop, a failed sync prints `sync #N failed: ...` and the loop carries on after the wait. A missing API key, feed URL or network ID stops the script at start.
- `blfeed2Meraki.env` is read once at start. Restart the script after editing it.

## Run as a service

`blfeed2Meraki.service` contains two systemd units, separated by `# ---` markers:

- `blfeed2Meraki.service` runs `sync` and restarts it if it ever exits.
- `blfeed2Meraki-hits.service` runs the syslog hit counter. Skip it if you only use the dashboard's hit column.

```bash
# split blfeed2Meraki.service into /etc/systemd/system/blfeed2Meraki.service and blfeed2Meraki-hits.service,
# and fix the paths in ExecStart if you did not install to /opt/blfeed2Meraki
sudo systemctl daemon-reload
sudo systemctl enable --now blfeed2Meraki.service
sudo systemctl enable --now blfeed2Meraki-hits.service     # optional

journalctl -u blfeed2Meraki -f                             # follow the sync log
```

Do not also run `sync` from cron or a systemd timer. Two syncs working on the same organization at once will fight each other.

## Hit counts

There are two ways to see how often the block list is hit. They are independent; use either or both.

### Dashboard hit column

**Security & SD-WAN > Configure > Firewall** shows a **Hits** column for every Layer 3 rule, including the `[blfeed]` rule. This needs no setup. It gives one number for the whole rule, not a count per blocked IP.

If this is all you need, set `BLFEED2MERAKI_SYSLOG=false` and do not run the listener.

### Per-IP counts from syslog

The listener counts denied flows per blocked IP and stores them in SQLite.

1. Keep `BLFEED2MERAKI_SYSLOG=true` (the default), so the managed rule logs its hits.
2. In the dashboard, under **Network-wide > Configure > General > Reporting**, add a syslog server: this host's IP, port `5514`, role **Flows**.
3. Run `blfeed2Meraki.py listen` (or enable `blfeed2Meraki-hits.service`).

```
$ python3 /opt/blfeed2Meraki/blfeed2Meraki.py hits
total blocked flows: 148

blocked ip            hits  peers  last seen
185.220.101.77          96      3  2026-11-21 12:58:40
45.61.10.7              52      1  2026-11-21 12:58:39
```

`peers` is the number of different hosts on the other end of the blocked flows.

Notes:

- Only denied flows involving an address on the current block list are counted. The list the listener uses is written by `sync` and reloaded within 30 seconds of a change.
- Both MX log formats are understood: the older `flows` records and the `firewall` records used by firmware MX 18.101 and later.
- Counts are kept in `hits.db` under `BLFEED2MERAKI_STATE_DIR`. Delete the file to reset them (this also discards hits not yet uploaded).

### Uploading hits to an endpoint

The listener can also post every hit to a web endpoint, in addition to counting it in `hits.db`. Set the endpoint URL and the Sceptive block `api_token` the hits belong to:

```ini
BLFEED2MERAKI_HITS_URL=https://block.example.com/api/hits
BLFEED2MERAKI_HITS_API_TOKEN=client-token-123
BLFEED2MERAKI_HITS_BATCH_SIZE=500
BLFEED2MERAKI_HITS_BATCH_SECONDS=30
```

Hits are sent in batches: as soon as 500 are waiting, or 30 seconds after the last send if at least one is waiting, whichever comes first. Each batch is one `POST` with a JSON body:

```json
{"api_token": "client-token-123",
 "hits": [{"ip": "45.61.10.7", "timestamp": "2026-12-01T10:15:00Z"}, ...]}
```

`ip` is the blocked address and `timestamp` is when the listener received the log record, in UTC.

**Failover.** Every hit is first written to an outbox table in `hits.db`, in the same transaction as the local count, and leaves the outbox only after the endpoint has accepted its batch. So nothing is lost when:

- the endpoint is down, slow, or returns an error: the batch is retried with increasing waits (up to 5 minutes), and `Retry-After` on a 429 or 503 is honoured;
- the network is down: hits keep being counted locally and queue up;
- the listener is stopped, restarted or crashes: the backlog is sent, oldest first, when it starts again. On a normal stop it first tries to send what is queued.
- the upload URL was not set yet: the outbox is filled in every session, with or without `BLFEED2MERAKI_HITS_URL`, so hits from past sessions are sent once the URL is configured and the listener restarted.

Hits counted by a version of `blfeed2Meraki.py` from before the outbox existed are queued once, the first time the new version opens `hits.db`. That version kept only a count and the first and last time per blocked IP and peer, so those first and last times are what is sent; the individual hits in between cannot be recovered.

Resending is safe: the endpoint treats `(api_token, timestamp, ip)` as unique and skips duplicates, so a batch whose response was lost is never counted twice. A consequence is that several hits on the same IP within the same second count as one at the endpoint, while `hits.db` counts each.

**Flood protection.** An IP that is blocked over and over, for example once a second by a scanner or a misbehaving client, would otherwise fill the upload with near-identical records. Once an IP has more than `BLFEED2MERAKI_FLOOD_HITS` hits (30) within `BLFEED2MERAKI_FLOOD_WINDOW` seconds (30), only one of its hits is uploaded every `BLFEED2MERAKI_FLOOD_INTERVAL` seconds (30), until its rate drops back below the limit. An IP blocked every second for a minute is therefore uploaded about 31 times, not 60, and after that once every 30 seconds instead of 30 times. The listener logs `flood: <ip> over 30 hits in 30s, ...` when an IP starts flooding. Local counts in `hits.db` and the `hits` command still include every hit. The flood state is kept in memory, so it starts over when the listener restarts. Set `BLFEED2MERAKI_FLOOD_HITS=0` to upload every hit.

During a very long outage the backlog is capped at `BLFEED2MERAKI_HITS_QUEUE_MAX` hits (1,000,000 by default); beyond that the oldest are dropped, with a warning. `hits` shows how many are `waiting for upload`.

Failures are logged as `warning: hit upload to ... failed (...); N hits kept, retry in Ns`, and recovery as `hit upload: endpoint reachable again`. With `listen --debug`, every batch sent is logged too.

### Listener status

Every 60 seconds (`BLFEED2MERAKI_STATUS_SECONDS`, `0` turns it off) the listener prints one status line, with or without `--debug`:

```
status: 152 hits in the last 60s, 1234 since start (12 throttled), 98765 in hits.db | uploaded 1200 since start (1198 new at the endpoint), endpoint ok, 34 waiting
```

- **hits:** hits counted in the last period, since the listener started (with how many flood protection held back from upload), and in `hits.db` overall.
- **uploaded:** hits the endpoint accepted since the listener started, and how many of those were new to it (the rest were duplicates it already had).
- **endpoint:** `ok`, or `FAILING since <time> (<last error>)` while uploads are failing.
- **waiting:** hits queued for upload.

Without `BLFEED2MERAKI_HITS_URL`, the upload part reads `upload off (BLFEED2MERAKI_HITS_URL not set), N waiting`.

Debugging the listener:

| Command | Prints |
|---|---|
| `listen --debug` | Each record that was counted as a hit |
| `listen --debug --verbose` | Every record received, labelled `HIT`, `HIT-thr` (counted, but held back from upload by flood protection), `unlisted` (a denied flow, but the IP is not on the list) or `ignored` (anything else), with the sender's IP |

Both modes also print `blocklist loaded: N entries` whenever the list is read.

## Settings reference

Settings live in `blfeed2Meraki.env` next to `blfeed2Meraki.py`, one `KEY=VALUE` per line. `#` comments, trailing comments and quoted values are accepted. A variable already set in the environment wins over the file, which is handy for a one-off run:

```bash
BLFEED2MERAKI_LIMIT=10 python3 /opt/blfeed2Meraki/blfeed2Meraki.py sync --dry-run
```

### Required

| Setting | Meaning |
|---|---|
| `MERAKI_API_KEY` | Dashboard API key with organization-level write access |
| `MERAKI_NETWORK_IDS` | Comma-separated IDs of the MX networks to manage |
| `BLFEED2MERAKI_URLS` | Comma-separated feed URLs |

### Blocking

| Setting | Default | Meaning |
|---|---|---|
| `BLFEED2MERAKI_DIRECTIONS` | `outbound` | `outbound` stops LAN clients reaching listed IPs. `inbound` writes inbound rules instead; see [Known limits](#known-limits). Both can be given, comma-separated |
| `BLFEED2MERAKI_NEVER_BLOCK` | empty | Comma-separated IPs or CIDRs that are never blocked, whatever the feed says |
| `BLFEED2MERAKI_LIMIT` | `0` | Sync at most this many entries, taken in feed order. `0` means no limit |
| `BLFEED2MERAKI_MAX_ENTRIES` | `2000` | Stop without changing anything if the list is larger than this after merging |
| `BLFEED2MERAKI_MIN_PREFIX` | `8` | Ignore ranges wider than this prefix length |
| `BLFEED2MERAKI_GROUP_SIZE` | `150` | Policy objects per object group |
| `BLFEED2MERAKI_RULE_PER_GROUP` | `false` | `false`: one rule referencing every group. `true`: one rule per group |
| `BLFEED2MERAKI_SYSLOG` | `true` | Log hits on the managed rule to syslog |

`BLFEED2MERAKI_LIMIT` and `BLFEED2MERAKI_MAX_ENTRIES` are different. The limit trims the list and carries on; the maximum is a safety stop for a feed that has grown unexpectedly.

### Timing and reliability

| Setting | Default | Meaning |
|---|---|---|
| `BLFEED2MERAKI_SLEEP_MINUTES` | `15` | Minutes to wait between syncs. `--sleep` on the command line wins |
| `BLFEED2MERAKI_API_TIMEOUT` | `60` | Seconds to wait for one Meraki API response |
| `BLFEED2MERAKI_API_RETRIES` | `6` | Attempts per API call on timeouts, dropped connections and 5xx responses |
| `BLFEED2MERAKI_SYNC_PASSES` | `3` | How many times to sync, read back and compare before giving up |
| `MERAKI_BASE_URL` | `https://api.meraki.com/api/v1` | API base URL, for regions with a different endpoint |

### Hit counter

| Setting | Default | Meaning |
|---|---|---|
| `BLFEED2MERAKI_STATE_DIR` | `/var/lib/blfeed2Meraki` | Where `blocklist.txt` and `hits.db` are kept |
| `BLFEED2MERAKI_LISTEN_ADDR` | `0.0.0.0` | Address the syslog listener binds to |
| `BLFEED2MERAKI_LISTEN_PORT` | `5514` | UDP port the syslog listener binds to |
| `BLFEED2MERAKI_STATUS_SECONDS` | `60` | How often the listener prints a status line. `0` turns it off |

### Hit upload

| Setting | Default | Meaning |
|---|---|---|
| `BLFEED2MERAKI_HITS_URL` | empty | Endpoint the listener posts hits to. Empty: hits are queued in `hits.db` until it is set |
| `BLFEED2MERAKI_HITS_API_TOKEN` | — | Sceptive block `api_token` the hits belong to. Required when the URL is set |
| `BLFEED2MERAKI_HITS_BATCH_SIZE` | `500` | Send as soon as this many hits are waiting (1 to 10000) |
| `BLFEED2MERAKI_HITS_BATCH_SECONDS` | `30` | Send this long after the last send if any hits are waiting |
| `BLFEED2MERAKI_HITS_TIMEOUT` | `30` | Seconds to wait for the endpoint's response |
| `BLFEED2MERAKI_HITS_QUEUE_MAX` | `1000000` | Most hits kept waiting during an outage; the oldest are dropped beyond this |
| `BLFEED2MERAKI_FLOOD_HITS` | `30` | An IP with more hits than this within the flood window is throttled for upload. `0` turns flood protection off |
| `BLFEED2MERAKI_FLOOD_WINDOW` | `30` | Seconds over which an IP's hits are counted for flood protection |
| `BLFEED2MERAKI_FLOOD_INTERVAL` | `30` | While an IP is throttled, upload one of its hits per this many seconds |

## Reliability

- **Retries.** Timeouts, dropped connections and 5xx responses are retried with increasing waits. Rate-limit responses are waited out.
- **No duplicate creates.** If the response to a create is lost, the script looks for an object or group with that name before trying again.
- **Read-back check.** After any pass that changed something, the script reads everything back and checks that every feed entry has an object, the groups hold exactly those objects, and each network's rule is a deny rule, first in the list, referencing exactly those groups. If not, it runs another pass.
- **Exit status.** With `sync --once`, a run that cannot reach a consistent state exits non-zero. A run where blocking is correct but an unused object could not be deleted prints a warning and exits successfully.
- **Interruptions.** Stopping the script mid-sync is safe. The next run finishes the job.
- **Safe ordering.** Groups are removed from the rule before they are deleted, and objects are removed from groups before they are deleted, so a rule never points at something missing.

## Known limits

- **Not tested on a live organization.** All testing was against a mock API that enforces the documented rules (name format, references, pagination, rate limits).
- **Group references through the API.** The design depends on the firewall rules API accepting `GRP(id)` as a destination. Reports from Meraki users conflict on whether it does. If the rule update is rejected, the script stops and your existing rules are unchanged.
- **Several groups in one rule.** Whether one rule may reference a comma-separated list of groups through the API is unconfirmed. If it is refused, set `BLFEED2MERAKI_RULE_PER_GROUP=true`.
- **Group size.** The 150-per-group default comes from a user report, not Meraki documentation. Adjust `BLFEED2MERAKI_GROUP_SIZE` if your organization behaves differently.
- **List size.** The MX is not built for very large lists; thousands of entries are known to make the dashboard sluggish. The default ceiling is 2,000 entries.
- **First sync is slow.** Objects are created one API call at a time, so a large list takes several minutes to load. Later syncs only send the differences.
- **Inbound blocking.** On an MX in the default NAT mode, the inbound rules table is hidden and inbound traffic is controlled by port forwarding and NAT rules. Meraki Support has to enable inbound firewall rules before `BLFEED2MERAKI_DIRECTIONS=inbound` is visible in the dashboard, and it is unknown whether rules stored through the API are enforced before then. Outbound rules do not stop listed addresses from reaching your port forwards.
- **Unstable feed order with a limit.** With `BLFEED2MERAKI_LIMIT` set, a feed that lists newest entries first changes which entries are kept on every fetch, so each sync creates and deletes objects.
- **IPv4 only.**

## Troubleshooting

| Message or symptom | What to do |
|---|---|
| `missing required setting: X (set it in .../blfeed2Meraki.env)` | Add the setting to the file named in the message. The file must sit next to `blfeed2Meraki.py` |
| `feed produced 0 usable entries; leaving Meraki untouched` | Open the feed URL and check it is plain text with one IP or CIDR per line. Entries may all be filtered; see [Feed safety](#feed-safety) |
| `N entries after aggregation exceeds BLFEED2MERAKI_MAX_ENTRIES` | Raise `BLFEED2MERAKI_MAX_ENTRIES`, or set `BLFEED2MERAKI_LIMIT` to sync only the first entries |
| `warning: ... timed out; retry 1/5` | Normal on a slow API response; the call is retried |
| `gave up after N attempts` | The API did not answer. The next sync continues where this one stopped. Raise `BLFEED2MERAKI_API_TIMEOUT` if it happens often |
| `Meraki API PUT .../l3FirewallRules: HTTP 400` | The rule was rejected. Try `BLFEED2MERAKI_RULE_PER_GROUP=true`. If it still fails, the API is refusing group references |
| `HTTP 401` or `HTTP 404` on every call | Wrong API key, a key without access to that organization, or a wrong network ID |
| `still inconsistent after 3 passes` | The lines above it say what differs. Usually another tool or person is editing the same rule or groups |
| `cleanup is incomplete` | An unused `blfeed-` object could not be deleted, usually because something else references it. Blocking is unaffected |
| The `[blfeed]` rule is not on the firewall page | Check `BLFEED2MERAKI_DIRECTIONS`. Inbound rules are not shown unless Meraki Support has enabled them |
| `hits` stays at zero | Run `listen --debug --verbose`. No records at all means the MX is not sending syslog here. Only `ignored` records means logs arrive but none are denied flows: check `BLFEED2MERAKI_SYSLOG` and the **Flows** role, or nothing has been blocked yet. Only `unlisted` records, or no `blocklist loaded` line with a count above zero, means the listener has no list: `sync` has not run with the same `BLFEED2MERAKI_STATE_DIR` |

## Uninstall

```bash
sudo systemctl disable --now blfeed2Meraki.service blfeed2Meraki-hits.service
python3 /opt/blfeed2Meraki/blfeed2Meraki.py remove --dry-run     # check what will be deleted
python3 /opt/blfeed2Meraki/blfeed2Meraki.py remove               # delete the rule, groups and objects
sudo rm -r /opt/blfeed2Meraki /var/lib/blfeed2Meraki /etc/systemd/system/blfeed2Meraki*.service
```

Run `remove` with the same `BLFEED2MERAKI_DIRECTIONS` the sync used, so it finds the rule it created. Then revoke the API key in the dashboard if nothing else uses it.

## Files

| File | Purpose |
|---|---|
| `blfeed2Meraki.py` | The whole tool |
| `blfeed2Meraki.env` | Your settings, including the API key. Keep it `chmod 600` |
| `blfeed2Meraki.env.example` | Template for `blfeed2Meraki.env` |
| `blfeed2Meraki.service` | systemd units for the sync loop and the hit counter |
| `/var/lib/blfeed2Meraki/blocklist.txt` | The list last synced, read by the hit counter |
| `/var/lib/blfeed2Meraki/hits.db` | Hit counts and hits waiting for upload (SQLite) |
