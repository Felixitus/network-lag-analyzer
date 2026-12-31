# Using the analyzer

The pages of the web UI and how the analysis reaches its verdict. Back to the [README](../README.md).

## On the phone and with the keyboard

**As an app:** open the web UI on the phone and choose "Add to Home Screen" (iPhone: Safari's share
menu; Android: Chrome's menu → "Add to Home screen" or "Install app"). It then has its own icon and
opens full screen; the arrow at the top left goes back. There is no offline copy on purpose - the
page needs the Pi, and old measurements would look current. With HTTPS, trust the Pi's root
certificate on the phone first (Setup → Phone & widget; Setup guide → HTTPS). Away from home it
works over the FRITZ!Box VPN (WireGuard; with "on demand" the iPhone connects by itself).

**Widget on the iPhone:** with the free app [Scriptable](https://scriptable.app). Setup → Phone &
widget: "Copy widget script" and paste it into a new Scriptable script; "New widget key" → "Copy
setup" and run the script once - it keeps address and key in the iOS keychain. Then add a
Scriptable widget to the home or lock screen and pick the script. Small: the verdict and the
ping; medium: plus the five lights and the last incident; on the lock screen the ping or one line.

The key opens only a summary (`GET /api/widget/status`: lights, ping, loss, last incident) -
no device list, no DNS, nothing that changes anything, and not the rest of the API. Only its
SHA-256 is stored; a new key replaces the old one, "Revoke" ends it at once, and Setup shows when it
was last used. iOS refreshes widgets on its own schedule, roughly every 10-30 minutes - for live
values open the app. Without VPN or with an untrusted certificate the widget says "Pi not
reachable" instead of showing old values.

**"I just had lag" by Siri, the Action button or a tap:** Setup → Phone & widget → "New report key".
In the iPhone's Shortcuts app make a shortcut, e.g. named "Lag":

1. "Get Contents of URL" - the copied address (`…/api/widget/lag`), method **POST**, a header
   **Authorization** with the copied value (`Bearer nlar_…`). A JSON body `{"window": 60}` changes
   the 30 seconds that are analyzed (10, 30, 60 or 300).
2. "Get Dictionary Value" - key `text`.
3. "Speak Text" or "Show Notification".

"Hey Siri, Lag" then reports the moment and says what the analysis found, in one or two seconds;
the Action button (Settings → Action Button → Shortcut), a home-screen icon or the lock screen do the
same. The answer also has `url`, a link to the incident. The report key can do nothing but this - it
does not open the widget status, and the widget key cannot report. A second report within 15 seconds
is refused (a shortcut run twice is one lag).

**Shortcuts:** `?` lists them. `L` (capital) is "I just had lag" for the last 30 seconds from any
page; `g` followed by a letter opens a page: `o` overview, `l` live, `t` timeline, `i` incidents,
`d` devices, `w` line, `n` DNS usage, `g` gaming, `p` Pi, `s` setup. They do nothing while you type
in a field.

## The pages

**Overview:** one line on top: all fine and for how long, or what is wrong. Below it a tile each
for internet, router, line and devices - the last hour as a small line, the green band is what is
normal here (the middle 80 % of the last 7 days' minutes; it appears after 6 hours of data) -,
the other sources as chips, then the timeline of the last 24 hours or 7 days.

**Dashboard:** connection quality (ping, jitter, packet loss, router - each with the normal range
and a mark where the warning starts, loss with one block per minute), the line load (download and
upload against the line's rate, and the device that fills it), the big **"I just had lag"** button, live charts with the time ranges
LIVE/5 MIN/15 MIN/1 H/6 H/24 H/7 D, top devices, latest incidents, active events.
Updated via server-sent events, without reloading.

**Timeline:** ping, loss, jitter, upload, download, retransmissions and below them an
upload/download lane per device - all on **one shared time axis** with a synchronized
cursor. Incidents are red bands (clicking opens the incident), reported lag is orange,
events are ticks at the top. Below that the heatmap (devices × time).

**Incidents:** list and detail view (metrics before → peak, possible cause,
confidence, evidence, top traffic, all explanations checked, events, connections,
charts around the time, PCAP download with Deep Capture).

**Gaming:** start/stop a session, game server and packet gaps live, summaries:

```
Gaming session 19:32–22:14
Ping average 19 ms · maximum 214 ms · jitter avg 3.2 ms
Packet loss events 4 · lag events 7
Possible causes: 3× upload saturation, 2× WAN/ISP, 1× LAN/Wi-Fi, 1× unknown
```

Automatic detection: if the gaming PC has sustained (≥ 20 s) bidirectional UDP traffic
to an internet server (≥ 15 packets/s per direction), the session starts by itself.
Mark the gaming PC under **Devices** (checkbox "Gaming PC").

**Note on the game server:** many game servers (e.g. Azure/AWS for Rainbow Six Siege)
do not answer pings. Then it says "Not available" there. The connection is still
monitored via **packet gaps in the game flow**: if the server sends no packets for more
than 250 ms, a `GAME_FLOW_GAP` event is created.

---

### Reading the timeline

All panels share one time axis; only the bottom one carries the times. When hovering,
the bar at the top shows **all values at the same point in time** - ping, loss,
jitter, download, upload and retransmissions at once. This is the view for
"what was going on at 20:14?". A panel can be expanded with ▸, dragging in a chart
zooms into the time span (with a matching resolution), "Reset zoom" goes back. The bar also
names the incident or event under the cursor.

### Working with the charts

The other charts (Live, incident, line, Pi) work the same way everywhere:

- **Drag** across a chart to zoom in; the other charts of the page follow, so they keep showing
  the same moment. **Double-click** or "Reset zoom" goes back. On the Live page the zoom stays put
  while new values arrive.
- **Click an entry in the legend** to hide that line - the scale then fits the remaining ones
  (handy when one spike flattens everything else). Click again to show it.
- **Hover** for the values at that second, plus the incident and the events at that point.

Grey hatched areas are periods **without measurements** - for example because the
service was stopped. They are not drawn as zero, because that would fake a measurement.
Under "Traffic per device" the lanes can be switched to a **shared scale**; without it
every lane has its own axis and the heights are not comparable.

---

### Paid speed

On the **Line** page, enter the download and upload speed from your contract under "Paid speed".
The page then shows for 7 days up to a year how much of the time the line's rate reached it - and
90 % and 50 % of it -, the lowest and the median rate and how long there was no line at all.

The basis is the rate the FRITZ!Box negotiated with the provider: the net rate on layer 2 (what is
left for data after the DSL framing), on older values the sync rate. It is the ceiling of every
download. Whether the provider also delivers it end to end needs a speed test under load, e.g. the
official measurement of the Bundesnetzagentur. "Highest use" per day is the highest one-minute
average the Pi measured - traffic, not a speed test. Time without measurements counts nowhere,
time without DSL as "without line", never as a rate of 0.

### Monthly report for the provider

"Monthly report (CSV)" on the Line page, next to the outage report, gives one row per day of the
chosen month: minutes the Pi measured, outage minutes and outages, "DSL sync lost" and
"disconnected" from the FRITZ!Box log, incidents and your own lag reports, and the line rate
(lowest, median, share of the time at the paid speed) - with a total row. A day the Pi did not
measure stays empty instead of showing "0 minutes of outage".

### Upload by priority and DSL details (FRITZ!OS 8.5)

The FRITZ!Box's online monitor splits the upload into its priority classes: real-time and high
(what is set under Internet → Filters → Prioritization), default and low (background). The Pi reads
it every 90 seconds and keeps 5-second steps; the line page and every incident show it. A full
line with little real-time but a lot of default or low traffic is a background upload pushing the
game aside.

"DSL details" reads live from the box: profile, net rate, the box's line diagnosis and the signal
quality per frequency. The box gives the latter on its own scale without a unit, so it is shown
as such: higher is better, a narrow dip points to interference at that frequency.

## Root cause analysis - how it decides

Every rule is a separate, commented function in `backend/analysis/root_cause.py`.
The rule with the highest score wins. If a second explanation of a different category
is on par, the confidence is lowered.

| Observation | Result |
|---|---|
| Gateway ping high + internet ping high | LAN/Wi-Fi/router problem |
| Gateway normal + internet ping high (several targets) | WAN/ISP/bufferbloat |
| Gateway + internet normal, only one target abnormal | target server/routing |
| High upload of a device + ping/jitter high | upload saturation/bufferbloat (+ device) |
| High download + ping spike | download saturation/bufferbloat (+ device) |
| TCP retransmissions strongly increased | packet loss (direction is stated) |
| Several external targets with packet loss at once | WAN/ISP more likely than a single server |
| Only one external target affected | routing/target server more likely |
| Gaming PC loses pings or answers slowly, router normal | connection to the gaming PC (Wi-Fi, mesh, cable) |
| Router + internet normal, ping to the game server rises | game server/routing |
| DNS probes fail, ping normal | DNS disruption (Pi-hole or upstream) |
| All targets gone, router reachable/not reachable | internet outage or LAN connection loss |

**The gaming PC is measured too.** Once a device is marked as gaming PC (Devices page), the Pi
pings it once a second like the router. Lost or slow answers become the event "Gaming PC
connection" - but only while a gaming session runs or the PC answered within the last minute, so
a PC that is switched off or asleep is not a network problem. The way Pi → PC runs through the home
network only (Wi-Fi, mesh units, cable): if the PC loses pings while the router answers, the cause
is that way, not the line.

**Game packet gaps are context, not a trigger.** On a real line 44 % of the seconds of play had a
gap of 250 ms or more in the game's packets, while the ping and loss to the same game server were
no worse in them. A gap is recorded and shown with an incident, but opens none by itself and does
not raise the impact. What opens an incident for the game server is its own ping rising during a
session ("Game server latency").

Confidence: ≥ 80 points **High** ("likely cause"), ≥ 55 **Medium**
("possible cause"), otherwise **Low** ("temporally correlated"). A device is only named
as the cause if traffic per device was measured and the device dominates the
bottleneck (≥ 60 % of the traffic in the saturated direction).

**Line capacity:** for utilization in %, the capacity must be known. `auto`
uses the link rate of the FRITZ!Box (TR-064). If the booked rate is lower (throttling
at the provider), enter the booked rate under Setup → Measurement. That is more accurate.

### Recommendations, not just a diagnosis

Every category comes with a concrete action (`recommendation` in the analysis,
visible in the incident under "What helps now"). It also says whether you can fix it
yourself at all:

| `scope` | Meaning |
|---|---|
| `self` | in your own hands - device, router, Wi-Fi |
| `provider` | only the internet provider can change it (document and report) |
| `remote` | lies with the target server or the routing to it |
| `none` | the data is not enough for a reliable recommendation |

The direction matters, because the actions are opposite:

* **Upload saturation** - the queue sits in your own router. Prioritization in the
  FRITZ!Box really works here.
* **Download saturation** - the queue sits at the provider. Local prioritization
  cannot overtake packets that are already waiting there; the only thing that helps is
  slowing down the downloading device.

### Path measurement: where on the way?

The cause rules see whether one target or all of them suffer, and whether the router is
fine. Where the path breaks they cannot see. So when an incident starts (or a lag is
reported) the Pi measures the path to the worst targets of that moment, while the
problem is still on: every hop ten times, one round per second, probes 25 ms apart.

* Loss that begins at one hop and **lasts to the target** is located: "Losses begin at
  hop 3 (… usually your provider)".
* A hop that drops answers while later hops are fine is **not** the problem - routers
  answer traceroutes at low priority. The incident says so instead of blaming it.
* A hop that never answers is normal and says nothing.
* The segment is read from the address: RFC 1918 = your network, 100.64.0.0/10 and the
  first public hop = usually your provider, everything after = further along the path.

It needs the raw ICMP socket the service already has (`CAP_NET_RAW`). At most one
automatic measurement per target every 5 minutes, none at load guard level 2 or higher
(`traceroute` in the settings). The internet line page starts one by hand.

### Latency under load (bufferbloat)

`backend/analysis/bufferbloat.py` measures how much ping is added when the line is
full - separately per direction. Seconds are grouped by utilization and the median RTT
of the groups is compared:

* **quiet** ≤ 20 % utilization in both directions
* **under load** ≥ 70 % in one direction while the other stays < 40 %
* If both directions are full, the second is discarded - the cause could not be separated.

Each group needs at least 5 seconds, otherwise the result stays empty (no estimate).
Rating: < 30 ms "good", < 100 ms "moderate", above that "severe".

Visible in three places: as a card on the dashboard (1 h / 24 h / 7 d / 30 d), in the
incident for its analysis window and via `GET /api/bufferbloat?range=…`. So that the
history survives for weeks, maintenance writes a window into the `bufferbloat` table
every 10 minutes (9 numbers) - the 1 s raw values are only kept for one day.
Short spans are computed by the API directly from the per-second values (`source: live`),
longer ones from the stored windows (`source: windows`).

---

## DNS usage per device

The page **DNS usage** shows per device which names it looked up through Pi-hole -
queries, blocked queries, domains, categories, a timeline, an estimate of activity phases
per service, and CSV/XLSX export. Method, storage and limits: **[docs/dns-usage.md](dns-usage.md)**.

In short:

* Source is Pi-hole's query log, read incrementally and read-only; only compact counters
  are stored (about 400 KB per day on the test Pi, all of it subject to retention).
* Queries are attributed to devices by MAC only where that is sound (own IP history,
  FRITZ!Box cross-check); otherwise they stay "IP only".
* Categories are local rules (~400 domains of known services, own rules, optional UT1 lists
  with adult content, gambling, dating, VPN/DNS bypass and malware). CDNs and shared
  platforms are never attributed to a service.
* Activity phases are **estimated DNS activity, not usage time** - confidence at most
  "medium", "Not reliably determinable" where the data does not allow an estimate.
* Lookups that bypass Pi-hole (DNS over HTTPS, iCloud Private Relay, VPN, fixed DNS
  servers) are missing; the client identification check on the page lists devices that
  never ask Pi-hole.

## Your note on an incident

Every incident has a field "Your note" for what you knew and the measurement could not: "updates
were running", "the router was moved". The note shows in the list of incidents and in the copied
summary; it never changes the cause or its confidence.

## Look up a moment

Top of the **Incidents** page: choose a date and time to see the worst values within 30 seconds
of it, plus the events, incidents and devices of that time. It reads the finest resolution still
stored, so older moments are less exact. What was not measured shows as "Not available".

## Impact of an incident

Every incident in the list is rated by how much it could be felt, from the numbers stored with it:

| Impact | When |
|---|---|
| Severe | at least 5 % packet loss, or the ping 100 ms above the ping before, lasting 5 s or more |
| Noticeable | at least 1 % packet loss, the ping 40 ms above before, a gap of 500 ms in the game's packets, or you reported it |
| Minor | everything else, typically TCP retransmissions at a normal ping |
| not rated | the numbers were not measured (e.g. interrupted by a restart) - never hidden |

The list shows noticeable and severe incidents and says how many minor ones it hides; "All" shows
them. It is grouped by day, and detected incidents less than five minutes apart show as one line
that opens into them - one bad evening is one line, not twenty. Your own reports always stand alone. The rating is made when the list is read, nothing is stored or deleted.

## Network health

On the **Network health** tab of the Devices page: five checks of the home network, each with "No problem found",
"Worth a look", "Problem found" or "Not measurable" and the evidence behind it. A finding names the
device with everything that helps to find it at home (name, IP address, maker, MAC) and says
what to do about it.

| Check | Source | Finds |
|---|---|---|
| Address requests | Pi-hole's DHCP log (`pihole.log`, read-only), last 24 h | devices that keep asking for an address and rarely get one, refused addresses (another device uses them), a full address pool |
| DHCP servers | Capture | a second DHCP server, e.g. a repeater or old router with its DHCP still on |
| Address conflicts | Capture (ARP) | one IP address used by two devices at once |
| Router address | Capture (ARP) | another device answering for the router's address |
| ARP traffic | Capture (ARP) | ARP storms from a network loop; devices that scan the network are noted, not flagged |

Limits: the capture sees what passes the FRITZ!Box. DHCP answers sent straight to a device can
miss it, so a second server that only answers that way stays unseen. When Pi-hole does not hand
out the addresses, the first check is "Not measurable". The capture checks start from scratch
after a restart of the service.
