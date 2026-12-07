# `haligward-firewall` — Per-UID Seat Egress Lock Design (Dry-Run Architecture)

> **Status:** Design & Dry-Run Compiler/Validator (`internal/seatfirewall`, `cmd/haligward-firewall`).
> **Live Host Mutation:** **ZERO** live `pfctl` or Network Extension changes in this milestone.

## 1. Threat Model & Two-Layer Defense

`haligward-proxy` and `haligward-firewall` form a two-layer defense for OS-isolated Haligward seats (`/opt/haligward/seats/<seat>`, dedicated UID `hw-<seat>`):

1. **Layer 1 (`haligward-proxy` — Zero-Secret Credential Injection):**
   - The seat holds **only worthless opaque macros** (`sk-ant-oat01-HWPROXY-...`, dummy far-future JWT, dummy OAuth token).
   - Real upstream credentials exist strictly in host-side broker RAM and are substituted **only** on explicitly allowlisted provider hosts and path prefixes.
   - Non-allowlisted hosts receive pure TCP passthrough (or `403 Forbidden` with `--block-unknown`) with **zero** MITM and **zero** secret substitution.
2. **Layer 2 (`haligward-firewall` — Per-UID Seat Egress Lock):**
   - Prevents a prompt-injected or compromised seat process from bypassing `haligward-proxy` by dialing the internet directly (e.g., ignoring `HTTPS_PROXY` via raw sockets, custom DNS exfiltration, or direct IP connections).
   - Enforces that **100% of seat network egress** passes through `haligward-proxy` (either loopback TCP `127.0.0.1:<port>` or a per-seat `AF_UNIX` socket with kernel `LOCAL_PEERCRED` UID verification).

## 2. Cross-Platform `SeatFirewall` Port

`internal/seatfirewall` exposes a platform-neutral `SeatFirewall` interface:

- **macOS (`MacOSPFBackend`, implemented first — dry-run compiler/validator):** direct 1-level per-seat PF sub-anchors `com.apple/works.relux.haligward-seat-<seat>`.
- **Linux (`nftables`, deferred to a subsequent milestone):** plugs into the same `SeatFirewall` interface using `meta skuid <seat-uid>` in an isolated `inet haligward_seat_<seat>` table/chain (skipping implementation for now per phased macOS-first rollout).

## 3. Non-Negotiable macOS PF Safety Invariants

Every compiled plan and every external rule file verified by `MacOSPFBackend` enforces these mechanical safety invariants before any future apply step is permitted:

1. **Isolated Per-Seat Direct Child Sub-Anchor Only:**
   - Every seat owns exactly one dedicated direct child sub-anchor under `com.apple/*`:
     `com.apple/works.relux.haligward-seat-<seat>`
   - Seat names are restricted to `^[a-z][a-z0-9_-]{1,28}$` (no slashes, traversal, or wildcards; child anchor name is at most `56` bytes, safely within macOS `PF_ANCHOR_NAME_SIZE - 1 = 63`).
   - Apple's default `/etc/pf.conf` evaluates `anchor "com.apple/*"` via `load anchor "com.apple" from "/etc/pf.anchors/com.apple"`, which matches **only direct 1-level child anchors (`com.apple/<name>`)** and silently skips 2-level grandchildren (`com.apple/works.relux.haligward-seat/<seat>`). Using the hyphenated direct child `com.apple/works.relux.haligward-seat-<seat>` ensures PF actively enforces seat rules with **zero edits to `/etc/pf.conf`**.
2. **Mechanical `user <seat-uid>` Enforcement:**
   - `ValidateRules(seatUID, rules)` parses every non-comment PF line and **hard-refuses**:
     - Any rule missing an exact positive `user <seatUID>` clause (rejecting missing clauses, wrong UIDs, prefix traps like `5030` vs `503`, negated `!=`, or ranges).
     - Any non-`pass`/`block` directive (`set`, `scrub`, `nat`, `rdr`, `anchor`, `table`).
     - Any policy-routing override (`route-to`, `reply-to`, `dup-to`, `fastroute`, `divert-to`, `divert-reply`).
3. **Hard Refusal of Host & Operator UIDs:**
   - `ValidatePolicy` mechanically refuses `root` (`UID 0`), macOS system/daemon UIDs (`UID < 500`), the operator's `UID`, and `SUDO_UID`.
4. **Scoped Teardown & Reference-Counted PF Activation:**
   - Deleting or disabling a seat runs **only**:
     ```sh
     pfctl -a "com.apple/works.relux.haligward-seat-<seat>" -F all
     ```
   - `haligward-firewall` **never** runs `pfctl -F all`, **never** flushes parent anchors, and **never** disables host PF directly.
   - When live enforcement is enabled in a future milestone, PF activation uses `pfctl -E` / `pfctl -X <token>` reference-counted tokens so enabling/disabling a seat never turns off PF required by other host services.

## 4. Host VPN (`wave-tun` / `utun`) & `mac-firewall` Coexistence

```text
[Seat hw-<seat> (UID >= 500)]
    |-- Direct non-lo0 TCP/UDP/ICMP --> BLOCKED by PF sub-anchor (user <seat-uid>)
    |-- Loopback TCP (lo0 -> 127.0.0.1:<port>) or AF_UNIX (LOCAL_PEERCRED)
           |
           v
[Host haligward-proxy (operator/host UID)]
    |-- Uses standard OS net.Dialer (ZERO IP_BOUND_IF / ZERO route-to bypass)
           |
           v
[Host Routing Table -> wave-tun VPN utun interface]
           |
           v
[Host mac-firewall (NEFilterDataProvider: works.relux.mac-infra.netfilter.extension)]
           |
           v
[Upstream Provider APIs / Internet]
```

### Key Coexistence Properties

1. **Host VPN (`wave-tun` / `utun`) Governs 100% of Seat Outbound Traffic:**
   - `haligward-proxy` uses standard default OS socket dialing (`net.Dialer`) with **zero** `IP_BOUND_IF` interface pinning, so all upstream proxy connections naturally follow the host's active `wave-tun` `utun` routing table.
   - `MacOSPFBackend.ValidateRules` mechanically forbids `route-to` / `reply-to` / `dup-to`, guaranteeing no seat rule can ever bypass `utun`.
   - **Zero-Direct-Egress SSH & Git:** By routing seat `git` / `ssh` through `haligward-proxy` via SSH `ProxyCommand` (HTTP `CONNECT` tunnel on `127.0.0.1:<port>`, with zero credential injection on non-allowlisted hosts), per-seat PF can deny **100% of direct non-loopback egress** (or even 100% of all TCP/UDP/ICMP in `--unix-only` mode) while routing **all** seat traffic (LLM APIs, git, package fetches) cleanly through host `wave-tun`!
2. **Zero Collision with `wave-tun` PF Anchors:**
   - `wave-tun` owns its own dedicated PF anchor namespace; `haligward-firewall` operates strictly inside `com.apple/works.relux.haligward-seat-<seat>` with `user <seat-uid>` predicates, leaving `wave-tun` and operator flows untouched.
3. **Layered Coexistence with `mac-firewall` (`NEFilterDataProvider`):**
   - macOS PF runs in the BSD packet filter path before/independently of Network Extension `NEFilterDataProvider` (`works.relux.mac-infra.netfilter.extension`).
   - Blocking direct seat egress in PF (`block return out quick ... user <seat-uid>`) fails fast with `ECONNREFUSED`/`EHOSTUNREACH` on the seat side while letting `haligward-proxy`'s upstream connections be inspected and governed normally by `mac-firewall` and `wave-tun`.

## 5. Generated Per-Seat PF Ruleset (Example Dry-Run)

```pf
# haligward-firewall dry-run PF rules for seat "fleettest" (uid=503)
# Sub-anchor: com.apple/works.relux.haligward-seat-fleettest
# INVARIANT: every rule is strictly scoped to 'user 503' with zero route-to overrides.
pass out quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port 41234 user 503 keep state
block return out quick proto { tcp udp } all user 503
# LIMITATION: PF user matching covers TCP/UDP only; ICMP/ICMPv6 require OS raw-socket privilege controls.
```

In `--unix-only` mode (when the seat talks to `haligward-proxy` exclusively over an `AF_UNIX` socket verified by kernel `LOCAL_PEERCRED`), even the `lo0` TCP `pass` line is omitted so the seat has **zero** IP socket egress of any kind.
