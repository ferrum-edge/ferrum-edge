# Node Agent Security Posture

`FERRUM_MODE=node_agent` is the only Ferrum mode that loads eBPF programs and
attaches them to pod cgroups on the host kernel. It runs as a privileged
DaemonSet next to (or under) the mesh proxy, so its blast radius is the
node, not just a single container. This document is the reference for the
Linux capabilities, mounts, syscalls, seccomp/AppArmor profiles, and
Kubernetes pod-spec controls that the agent actually requires — and the
ones it does NOT, so operators can lock it down.

The kernel-facing operations and capability requirements documented here
trace to the code paths under [`src/modes/node_agent.rs`](../src/modes/node_agent.rs)
and [`src/ebpf/`](../src/ebpf/). For the capture contract surface
(BPF maps, ports, ABI) see [`docs/node_agent.md`](node_agent.md). For
mesh-mode topology see [`docs/mesh.md`](mesh.md).

## Table of Contents

1. [Threat model](#threat-model)
2. [Required Linux capabilities](#required-linux-capabilities)
3. [Required mounts and host access](#required-mounts-and-host-access)
4. [Least-privilege pod spec example](#least-privilege-pod-spec-example)
5. [Seccomp profile](#seccomp-profile)
6. [AppArmor profile](#apparmor-profile)
7. [Pod Security Standards compatibility](#pod-security-standards-compatibility)
8. [Network exposure and NetworkPolicy](#network-exposure-and-networkpolicy)
9. [CNI install lifecycle](#cni-install-lifecycle)
10. [Audit and logging](#audit-and-logging)
11. [Compromise containment](#compromise-containment)
12. [Threat-by-threat checklist](#threat-by-threat-checklist)

## Threat model

### What the node agent does

- Loads a static eBPF object (`ferrum-ebpf.o`) compiled at build time, attaches
  the programs to:
  - The **per-pod cgroup v2** for every enrolled pod on the node
    (`bind4`, `bind6`, `connect4`, `connect6`, `getpeername4`, `getpeername6` —
    `cgroup_sock_addr`).
  - The **host-side veth ingress/egress** of every enrolled pod
    (`ferrum_tc_inbound` — `sched_cls` classifier on tc ingress/egress).
  - When `FERRUM_NODE_AGENT_INGRESS_REDIRECT_IFACES` is set, one additional
    `sched_cls` classifier (`ferrum_tc_ingress_redirect`) on the tc **ingress**
    hook of each named node capture interface, plus a Ferrum-owned policy route
    (`ip rule` priority 101 / table 33134, per family). It uses
    `bpf_sk_assign()` to steer inbound TCP for enrolled workloads into the
    proxy's transparent inbound **capture** listener — never the HBONE
    listener, which terminates authenticated H2 CONNECT over mesh mTLS. It
    rewrites no addresses and adds no capability beyond the `CAP_NET_ADMIN` the
    existing tc attachments already require. Unset (the default) leaves it
    uninstalled and the kernel program inert. Redirection is scoped per packet
    to an enrolled, opted-in pod address on a declared inbound port (fragments
    excluded), so it cannot capture unenrolled traffic; an in-scope packet with
    no resolvable capture-listener socket is dropped rather than delivered.
    Captured plaintext is then admitted only where the live PeerAuthentication
    posture **of the exact destination workload** allows it — `STRICT` still
    requires verified mesh transport — and only to a workload in this
    NodeWaypoint's authorized capture destination inventory, on a port that
    workload declares, after the L4 `mesh_authz` chain. That inventory (and the
    PeerAuthentication candidates applicable to it) is resolved control-plane
    side under the CP namespace scope and the bearer `ns` claim, so a
    cross-namespace enrolled pod's own `STRICT` policy is enforced while an
    unauthorized namespace contributes nothing; a missing inventory refuses the
    connection rather than defaulting `PERMISSIVE`.
  - The **cgroup root** for global socket-ops telemetry
    (`ferrum_sock_ops` — `sock_ops`, attached once at startup).
- Pins the SOCK_OPS event/stats maps, the accept-first-byte socket map, and
  the original-destination maps (`orig_dst4`/`orig_dst6`) under
  `/sys/fs/bpf/ferrum/` so the co-located mesh proxy can open them by path.
  No additional IPC.
- Watches `pods` (`get`/`list`/`watch`) and, when proving the optional ingress
  redirect topology, maintains one bounded cluster-wide `nodes`
  (`list`/`watch`) cache via the Kubernetes API using the in-cluster
  ServiceAccount token. The pod watcher is filtered server-side to
  `spec.nodeName=$FERRUM_NODE_AGENT_NODE_NAME`; the projected Node cache retains
  only names, PodCIDRs, the Ready truth value, and InternalIP route evidence.
  For the Ambient UDP lifecycle it also reads its own Node object once (`get`)
  to learn `metadata.uid`, unless `FERRUM_K8S_NODE_UID` is supplied.
- Refuses to start on a node without eBPF support (kernel < 5.7, no cgroup v2,
  or no bpffs); it installs no host iptables rules instead
  ([`handle_fallback` in `src/modes/node_agent.rs`](../src/modes/node_agent.rs)).
  With the deprecated `FERRUM_NODE_AGENT_FALLBACK_MODE=iptables`, every start
  first runs `sh -c` commands that remove the host capture rules an earlier
  release may have left behind (`remove_stale_fallback_host_rules`). A start
  that already fails while it parses its settings, up to and including
  `NodeAgentConfig::from_env_config`, does not get that far and leaves them.
- Optionally exposes a read-only admin listener for `/metrics` and `/health`
  (loopback-only by default — see [`docs/node_agent.md`](node_agent.md)).

### Direct-delivery exceptions in the enrolled-pod guard

The IPv4 and IPv6 tc guards have three functional exceptions to the authenticated
relay path. None of them proves a mesh identity or runs the relay's
`mesh_authz` policy:

- **DNS-shaped UDP replies:** source port 53 and destination port at least 32768
  return `TC_ACT_OK`. This is a port check, with no relay-cgroup, mark,
  configured-node-source, reply-source-map, or outstanding-DNS-transaction check.
  A sender able to inject a matching datagram that reaches the enrolled pod can
  deliver it directly; a node-local raw-socket attacker is one example. Whether
  a DNS client accepts the contents still depends on its own transaction and
  response validation. The guard does not authenticate the resolver through
  this exception. Keep raw-socket and host-network access restricted and review
  the node's reachable DNS paths; the relay's sender proof does not protect them.
- **TCP probes from configured node addresses:** a source in
  `FERRUM_NODE_AGENT_NODE_IP` or `FERRUM_NODE_AGENT_NODE_IPS` may directly reach
  the destination pod's declared HTTP, TCP, or gRPC liveness/readiness/startup
  probe ports. Named ports resolve from that pod's container declarations; the
  set is sorted and deduplicated. This lane checks neither a relay mark nor the
  originating process or cgroup. A node-local process able to use a configured
  source address can reach these ports without being kubelet. Workload authors
  control the probe declarations, so treat those ports as directly exposed to
  the trusted node-address set, keep probe endpoints narrowly scoped, and
  restrict who can deploy workloads or gain host-network access. An empty
  configured node-address set grants no such TCP exception.
- **TCP connections older than the guard:** the guard checks only the first
  packet of a TCP connection (SYN without ACK). It passes every later segment
  whose TCP header it can read, from any source, because replies to connections
  that the pod opened outside capture have to return. No new connection can be
  opened this way, but one that was established before the guard was attached to
  the pod can keep delivering directly to the application, without mesh mTLS and
  `mesh_authz`, until it closes. Enrollment does not close it. IPv6 packets with
  an extension header are dropped on such a connection too, and the optional
  [ingress redirect](node_agent.md#inbound-tc-ingress-redirect-issue-3287)
  steers or drops the packets in its scope before they reach the guard. The
  exception concerns a pod that was already
  running when it was enrolled (it was opted in later, or the node-agent was
  installed on its node later), a pod that accepted a connection before the pod
  watcher enrolled it, and, on kernels below 6.6, connections opened after a
  graceful node-agent shutdown and before the pod is enrolled again. To end such
  connections, restart the pod once the node-agent is ready. With the [CNI plugin](node_agent.md#cni-plugin-install-optional)
  the replacement pod is enrolled before its containers start; without it, the
  short time until the watcher enrolls the pod remains.

These are current compatibility boundaries, not evidence that every packet to
an enrolled pod passes the relay. Requiring relay proofs on these lanes would
also reject ordinary DNS responses, kubelet probes, or replies to the pod's own
connections; narrowing them needs a
separate design and live coverage for those callers. The UDP relay's existing
three-proof admission remains required on its own lanes. The implementing
predicates are `dns_response_allowed`, `node_probe_port4_allowed`,
`node_probe_port6_allowed`, and `tcp_initial_syn` in
[`tc_inbound.rs`](../ebpf/ferrum-ebpf/src/tc_inbound.rs); probe-port collection is
`pod_probe_ports_from_spec` in [`node_agent.rs`](../src/modes/node_agent.rs).

### What it can read or modify

- **Read**: every pod's metadata and bounded Node PodCIDR/InternalIP topology via
  the API server (within ClusterRole RBAC); every cgroup path under
  `/sys/fs/cgroup`; host route state under `/proc/net/`; host network interface
  state under `/sys/class/net/`. It runs without `hostPID`, reads no
  per-process `/proc/<pid>` state, and does not read a pod's own sysfs view or
  enter pod network namespaces: that view is controlled by the workload, so it
  is not used to decide which host interface belongs to a pod.
- **Modify**: BPF maps (`FERRUM_POD_IPS*`, `FERRUM_NODE_IPS*`,
  `FERRUM_NODE_PROBE_PORTS*`, `FERRUM_POD_INBOUND_PORTS*`, `FERRUM_UDP_*`,
  `FERRUM_BYPASS_UIDS`, `FERRUM_CIDR_*`, `FERRUM_PORT_EXCLUDE`,
  `FERRUM_INCLUDE_PORTS`, `FERRUM_CAPTURE_CONFIG`, `FERRUM_WORKLOAD_IDENTITY`,
  `FERRUM_ORIG_DST4/6`, `FERRUM_SOCK_OPS_*`);
  cgroup-attached BPF program list; tc qdisc/filter list on host veth
  interfaces; the Ferrum-owned `ip rule`/`ip route` for the optional ingress
  redirect; the pod registry directory. With the deprecated
  `FERRUM_NODE_AGENT_FALLBACK_MODE=iptables` it also deletes the host
  iptables/ip6tables chains, `ip rule` and `ip route` that an earlier release
  installed; it adds no such rules.
- **Cannot read** (without additional capabilities NOT requested):
  pod memory, pod filesystems, container runtime sockets, host /etc, host
  /var/lib/docker, kernel keyring, dmesg.

### Blast radius if compromised

A compromised node agent can:

- Redirect outbound traffic from any pod on the node to a chosen
  destination by rewriting `FERRUM_POD_IPS` / `FERRUM_POD_IPS6` /
  `FERRUM_CAPTURE_CONFIG` or
  by attaching attacker-controlled cgroup programs (subject to having loaded
  programs first — see capability discussion).
- Attach arbitrary tc programs to host veth interfaces (within the
  `CAP_NET_ADMIN` boundary) — observe / drop / modify packets on the wire
  for any pod on the node.
- Read every pod's metadata from the API server within its ClusterRole.
- Pollute pinned BPF maps under `/sys/fs/bpf/ferrum/` so the
  co-located mesh proxy ingests forged telemetry.

A compromised node agent **cannot** (without operator misconfiguration):

- Read or write other pods' filesystems, container memory, or root
  filesystem (no privileged mode, no container runtime socket mount,
  `readOnlyRootFilesystem: true`).
- Write to the Kubernetes API beyond the read-only `pods`/`nodes` ClusterRole.
- Mutate other nodes' state (the watcher is field-scoped to its own node).
- Escalate to host root via container escape unless the kernel itself has
  a separate vulnerability — running as UID 0 inside the container is
  required for BPF attach, but with `allowPrivilegeEscalation: false`
  there is no setuid path out.

## Required Linux capabilities

The node agent runs as UID 0 inside the container because the kernel
checks capabilities via the effective UID's credentials. Every requested
capability traces to a specific kernel API used by the code.

| Capability | Required for | Kernel API | Code site |
|---|---|---|---|
| `CAP_BPF` | Loading BPF programs and creating BPF maps. Available on kernel **≥ 5.8** — split out of `CAP_SYS_ADMIN`. | `bpf(BPF_PROG_LOAD)`, `bpf(BPF_MAP_CREATE)`, `bpf(BPF_BTF_LOAD)`, `bpf(BPF_*_ELEM)` | `AyaEbpfBackend::load_programs` (aya `EbpfLoader`, including BTF load) in [`src/ebpf/loader.rs`](../src/ebpf/loader.rs); map updates in [`src/ebpf/maps.rs`](../src/ebpf/maps.rs) |
| `CAP_NET_ADMIN` | Attaching BPF programs to cgroups (`BPF_PROG_ATTACH` for `BPF_CGROUP_INET_*`/`BPF_CGROUP_SOCK_OPS` types); attaching tc classifiers (incl. the opt-in `ferrum_tc_ingress_redirect` on node capture interfaces); managing host veth qdiscs; the Ferrum-owned `ip rule`/`ip route` policy route for redirect local delivery; binding the single `IP_TRANSPARENT` inbound capture listener (no other listener is transparent); removing stale host iptables/ip6tables rules of an earlier release with the deprecated `FERRUM_NODE_AGENT_FALLBACK_MODE=iptables`. | `bpf(BPF_PROG_ATTACH)` for cgroup hooks; `tc` netlink (`RTM_NEWTFILTER`); `iptables`/`ip6tables` commands for that removal. | `attach_cgroup`, `attach_tc`, `attach_sock_ops` in [`src/ebpf/loader.rs`](../src/ebpf/loader.rs); `execute_iptables_commands` in [`src/modes/node_agent.rs`](../src/modes/node_agent.rs) |
| `CAP_PERFMON` | Reading BPF program / map info from the kernel (prog info, map info) on kernel **≥ 5.8**. Split out of `CAP_SYS_ADMIN`. Loading BTF (`BPF_BTF_LOAD`) is gated by `CAP_BPF`, not `CAP_PERFMON`. | `bpf(BPF_OBJ_GET_INFO_BY_FD)` | Program/map info queries; map iteration in [`src/ebpf/loader.rs`](../src/ebpf/loader.rs) |
| `CAP_SYS_ADMIN` | Kernel-backcompat for BPF on kernel **< 5.8** only. The chart drops `SYS_ADMIN` in every proxy mode, `node_waypoint` included (`nodeAgent.security.dropCapSysAdmin=true`, the default; set it `false` on kernels < 5.8). `node_waypoint` used to add it so veth discovery could `setns()` into pod network namespaces; veth resolution now reads only host route tables and host sysfs, and the operations `node_waypoint` adds (SOCK_OPS cgroup attach, the tc ingress redirect, sock_ops map pinning) need only `CAP_BPF` + `CAP_NET_ADMIN`, the same as `local_pod`'s cgroup/tc attach and orig-dst map pinning. | Older-kernel BPF operations. | Same as `CAP_BPF` / `CAP_PERFMON` |
| `CAP_SYS_PTRACE` | Ambient proxy only (NodeWaypoint, or the Ambient UDP lifecycle; see below), never the node-agent DaemonSet. With `hostPID: true`, Linux still applies `ptrace_may_access` checks to `/proc/{pid}/ns/net`; workloads running with different UIDs or dumpability can otherwise return `EACCES` before the proxy can enter the pod netns. This is not used for `PTRACE_ATTACH`. | `stat`/`open` of `/proc/{pid}/ns/net` for enrolled pod PIDs. | `netns_inode_for_cgroup` and `NetnsGuard::enter` in [`src/proxy/netns_capture.rs`](../src/proxy/netns_capture.rs) |

When `nodeAgent.proxyMode=node_waypoint`, the ambient mesh proxy is part of the
same capture data path. The chart also grants that proxy `CAP_BPF`,
`CAP_PERFMON`, `CAP_SYS_ADMIN`, and `CAP_SYS_PTRACE`: it opens the
node-agent-pinned BPF maps by path, reads SOCK_OPS/orig-dst records, resolves
registered pod PIDs through host `/proc`, and enters each enrolled pod's
network namespace with `setns(CLONE_NEWNET)` to bind the pod-loopback capture
listener.

The Ambient UDP lifecycle grants the regular `ambient` topology the same
setns privileges. When `ambient.enabled=true` and `nodeAgent.enabled=true`, the
chart renders `hostPID: true`, `runAsUser: 0`, and adds `SYS_ADMIN` and
`SYS_PTRACE` to the ambient proxy (`$ambientSetnsCapture` in
[`charts/ferrum-mesh/templates/ambient-daemonset.yaml`](../charts/ferrum-mesh/templates/ambient-daemonset.yaml)).
This happens **even while UDP capture is off**, because the disabled-capture
cleanup manager enters pod network namespaces to remove predecessor UDP rules.
The exception is the host-network UDP placement
(`FERRUM_MESH_CAPTURE_UDP_HOST_NETNS_ENABLED=true`) in every phase except a
`cleanup` migration away from `pod-netns` or `disabled` capture. There the
steady-state proxy still runs as root but adds only `NET_ADMIN`/`NET_RAW` and
gets no `hostPID`, `SYS_ADMIN`, or `SYS_PTRACE`. In the settled `stable` phase,
`SYS_ADMIN`/`SYS_PTRACE` plus a read-only host `/proc` mount are confined to the
one-shot `ferrum-udp-node-preflight` init container; the `finalize` phase
renders no preflight.
With the lifecycle, the chart's ambient image is the tools-capable
`:<tag>-ebpf-tools` variant (shell, iproute2, iptables), because the lifecycle
runs generated `sh -c` scripts.

`CAP_SYS_PTRACE` is intentionally scoped to the ambient proxy (NodeWaypoint, or
the Ambient UDP lifecycle as described above), not the node-agent DaemonSet. It is broader than the Ferrum code path that uses it:
Ferrum does not call `ptrace(2)`, but a compromised proxy process with that
capability should be treated as capable of same-node process inspection unless
an LSM profile blocks those syscalls.

### Host-network UDP capture drops the setns privilege set (issue #3288)

Ambient UDP capture has two placements, and they have materially different
privilege footprints:

| Placement | `FERRUM_MESH_CAPTURE_UDP_HOST_NETNS_ENABLED` | Proxy capabilities | Host access |
|---|---|---|---|
| Per-pod-netns producer (default) | `false` | `NET_ADMIN`, `NET_RAW`, `SYS_ADMIN`, `SYS_PTRACE` | `hostNetwork`, `hostPID`, host cgroup (ro), registry hostPath |
| Host-network capture (steady-state) | `true` | `NET_ADMIN`, `NET_RAW` | `hostNetwork`, host cgroup (ro), registry hostPath; no `hostPID` |

The host placement installs its `mangle` rules and binds its transparent socket
in the proxy's own namespace, so the running producer never calls
`setns(CLONE_NEWNET)` or opens another workload's `/proc/{pid}/ns/net`. That is
the main reason to choose it: the steady-state container no longer needs
`SYS_ADMIN`/`SYS_PTRACE`. The chart derives this narrowing automatically. The
one-shot preflight init container that settled host placement adds is described
below.

The narrowing happens only after the enforced UDP placement migration completes.
An explicit `cleanup` release from `pod-netns` or `disabled` to `host-netns`
retains `hostPID`, `SYS_ADMIN`, and `SYS_PTRACE` so it can retire exact
Ferrum-owned rules inside every predecessor pod netns. The incoming host
producer does not start in that release. `finalize` is admitted only after the
node-local durable proof exists, and only then does the chart drop
`SYS_ADMIN`/`SYS_PTRACE` and pod-wide `hostPID` from the running container. See
the [Ambient UDP migration procedure](node_agent.md#ambient-udp-placement-migration-enforced-hard-upgrade-guard).

Once that migration has completed, a node with no node-local durable record —
one that joined the cluster afterwards, or whose registry directory was
recreated by a reboot — still needs the chart-rendered
`FERRUM_MESH_CAPTURE_UDP_PLACEMENT_ESTABLISHED` attestation, which the chart
derives only from the already-installed placement ConfigMap. That attestation is
release **desired state** and is no longer sufficient on its own
([#3809](https://github.com/ferrum-edge/ferrum-edge/issues/3809)): the node must
also carry node-specific proof bound to its immutable `Node.metadata.uid` and
current boot id. The steady-state **capability** posture is unchanged — the
narrowed host-placement `NET_ADMIN`/`NET_RAW` set still applies to the running
container, which does not receive `SYS_ADMIN`/`SYS_PTRACE` — but a settled
host-netns pod now also renders a one-shot `ferrum-udp-node-preflight`
**init container**. It runs in the proxy's own pod deliberately: Kubernetes
orders an init container before the app container only within one pod, and that
ordering is what stops a replacement proxy reading a leftover
`.node-identity-v1.json` + `.udp-node-cleanup-proof-v1.json` pair after a
same-boot, same-name Node recreation. A separate DaemonSet has no such ordering
and would reintroduce that window.

The init container alone holds `SYS_ADMIN`/`SYS_PTRACE` and a **read-only host
`/proc` mount** long enough to retire both predecessor placements
ownership-safely and publish that proof, then exits. It is passed
`--host-proc-root /host/proc`, which redirects only **target**-pid reads
(`<root>/<pid>/ns/net` and the cgroup→pid lookup that feeds it);
`/proc/self/ns/net` still comes from the container's own procfs. That is why the
pod needs no `hostPID`: the PodSpec field would otherwise apply to the
long-running proxy for its whole lifetime. That stage sets
`allowPrivilegeEscalation: false` and drops `ALL`
capabilities before adding back exactly `NET_ADMIN`, `NET_RAW`, `SYS_ADMIN`, and
`SYS_PTRACE`, so its declared four are its complete privilege surface rather
than an addition on top of whatever the runtime's ambient/default set carries.
The setns capabilities and the host-proc mount are bounded to an init stage that
cannot serve traffic, which is strictly narrower than granting the producer
setns and host PID visibility for its whole lifetime. It is an ordinary init
container — no container-level `restartPolicy: Always`, so it is not a native
sidecar that would outlive its one-shot work. The ambient pod also sets
`automountServiceAccountToken: false` and projects a short-lived
`kube-api-access` volume at the standard in-cluster path: the steady-state
proxy always mounts it so Kubernetes-backed TLS/source identity is unchanged,
and the privileged init container does not receive the projected token when
`FERRUM_K8S_NODE_UID` is already supplied. This same-pod ordering is **not**
usable unchanged on a cluster that refuses a host `/proc` hostPath or those init
capabilities; set
`ambient.udpNodePreflight.enabled=false` and adopt nodes with explicit
node-bound exemption markers instead.

That init stage also carries one **read-only** Kubernetes grant: `nodes: get` on
the `ferrum-mesh-ambient` service account, with no list, watch, or write verb, and only
when the settled host-netns node preflight will actually run **and** an explicit
`FERRUM_K8S_NODE_UID` is absent. That
cannot enumerate or mutate nodes, but Kubernetes RBAC does **not** treat a `get`
without `resourceNames` as a single-object restriction — a named GET is
permitted for any node whose name the caller already knows. The **runtime
request** is bound to the node name the downward API stamped on the pod
(`spec.nodeName`), so this process only asks for the machine it is running on,
and the UID is never logged or emitted as a metric label. The grant exists
because the node-agent's published identity file cannot be staleness-checked by
a reader: a file left by a previous Kubernetes Node object on the same boot
records the current boot id, so trusting it would let a recreated node inherit
the predecessor's durable ownership and cleanup proof. The attestation is still
consulted only when the durable record is absent, so it can never authorize an
in-place flip on a running node, and a `.udp-placement-quarantined` tombstone in
the registry directory refuses every absent-state bootstrap outright, which is
what makes the corrupt-ownership repair procedure machine-enforced rather than
advisory.

What it does NOT reduce is `CAP_NET_ADMIN`: the path still writes `mangle` chains,
an `ip rule`, and an `ip route` in the host namespace, and still binds
`IP_TRANSPARENT` sockets. The chart also retains the ambient container's existing
`CAP_NET_RAW`; the host UDP implementation itself adds no raw-socket operation.
Treat a compromised proxy in this placement as able to rewrite host netfilter
state, exactly as in the default placement.

The host route table is the only interface resolver; no pod `/proc` or sysfs
view is consulted. Resolution reads it for **both** address families
(`/proc/net/route` and `/proc/net/ipv6_route`). That parsing is treated as
hostile input: bounded reads, strict field decoding, and only an unambiguous
`RTF_UP` host route (`/32` or `/128`), followed by a sysfs check that the device
has a distinct non-zero peer `iflink` and is not a bridge. A broader route or a
self-linked device is not ownership evidence and is refused; two devices
claiming the host route also resolve to nothing. A crafted or degenerate route
table can therefore make a pod *unresolvable* (refused, egress stays closed) but
never deliberately select a covering shared device.

Two properties bound the blast radius of the rules it installs. It emits **no
`mangle OUTPUT` chain**, so the node's own traffic (kubelet, CNI, DNS, every
`hostNetwork` pod) is structurally outside the capture set rather than excluded by
a filter. And every capture rule is scoped `-i <one enrolled pod's host-side
interface>`, with the interface name validated before it reaches the generated
`sh -c` script: only `[A-Za-z0-9._-]` up to the 15-character kernel limit, no
leading `-`, and no `+` (which `iptables` reads as a **prefix wildcard** and would
silently widen capture to every interface sharing a prefix). A registry entry that
resolves to a rejected name fails the whole plan rather than being skipped, so a
corrupt or hostile entry cannot yield a partially-scoped ruleset.

### Capabilities deliberately NOT requested

- **`CAP_SYS_RESOURCE`** — `raise_fd_limit()` in [`src/overload.rs`](../src/overload.rs)
  raises only the soft FD cap (via `setrlimit(RLIMIT_NOFILE)`); the hard cap
  is set by the operator via `LimitNOFILE=` (systemd) or `--ulimit nofile=`
  (Docker / K8s). Raising the soft cap up to the hard cap is permitted to
  any process and does not require `CAP_SYS_RESOURCE`. The code already
  handles `setrlimit` denial gracefully (`warn!` + continue).
- **`CAP_NET_RAW`** — no raw-socket / packet-capture operation in node-agent
  code. (The `ambient` DaemonSet has `CAP_NET_RAW` for its own
  reasons; the node-agent does not.)
- **`CAP_SYS_MODULE`** — BPF programs are not loaded as kernel modules.
- **`privileged: true`** — covers every capability above with the kernel's
  full permission set, defeats seccomp, and grants unrestricted device
  access. None of those are required by the node agent.

## Required mounts and host access

| Mount | Path | Mode | Why required |
|---|---|---|---|
| `bpf-fs` (hostPath) | `/sys/fs/bpf` in the container; host side `nodeAgent.bpfFsPath` (default `/sys/fs/bpf`) | rw | Pinned BPF maps must live on bpffs so the mesh proxy can open them by path: the telemetry maps `/sys/fs/bpf/ferrum/sock_ops_events`, `/sys/fs/bpf/ferrum/sock_ops_stats`, and `/sys/fs/bpf/ferrum/accept_first_byte_sockets` ([`src/ebpf/loader.rs::pin_sock_ops_maps`](../src/ebpf/loader.rs)), and the original-destination maps `/sys/fs/bpf/ferrum/orig_dst4` and `/sys/fs/bpf/ferrum/orig_dst6` (`pin_orig_dst_maps`), which the NodeWaypoint proxy reads for each captured socket's original destination and source pod identity. |
| `cgroup` (hostPath) | `/sys/fs/cgroup` (default; override via `FERRUM_NODE_AGENT_CGROUP_ROOT`) | ro | Opening a cgroup directory FD is required to call `BPF_PROG_ATTACH` against it (`attach_cgroup` in [`src/ebpf/loader.rs`](../src/ebpf/loader.rs)). The directory is mounted read-only; BPF attach uses the FD via the BPF subsystem, not direct cgroup writes. |
| ServiceAccount token | `/var/run/secrets/kubernetes.io/serviceaccount/` | ro | Automatically projected by the kubelet. Consumed by `kube::Config::incluster()` ([`build_node_agent_kube_client` in `src/modes/node_agent.rs`](../src/modes/node_agent.rs)) to authenticate the `pods`/`nodes` watcher to the API server. Operators should prefer a **projected** token with a short `expirationSeconds` (the kubelet handles rotation) over the legacy long-lived Secret token. |
| Host route tables | `/proc/net/route`, `/proc/net/ipv6_route` (host netns via `hostNetwork: true`) | ro | Veth resolution ([`discover_dedicated_veth_for_pod` in `src/ebpf/veth.rs`](../src/ebpf/veth.rs)) accepts only an unambiguous `RTF_UP` `/32` or `/128` host route to the registry-published pod address, then requires the routed device in host `/sys/class/net/` to have a distinct non-zero peer `iflink` and no `bridge/` directory. A pod reached only through a subnet route on a shared CNI device (`cni0`, `cilium_host`) is refused rather than guarded there, because frames forwarded between pods on that device never cross it. A pod's own sysfs view (`/proc/{pid}/root/sys/class/net/`) is never read: the workload controls it. `/proc/net` follows the reading task's network namespace, not its PID namespace, so this needs `hostNetwork: true` but not `hostPID`. |
| Pod registry (hostPath) | `nodeAgent.podRegistryDir` (default `/run/ferrum/node-waypoint-pods`) | rw | Only for `node_waypoint` or the Ambient UDP lifecycle. The node-agent publishes the per-pod registry and readiness markers the ambient proxy consumes (see [`docs/node_agent.md`](node_agent.md#pod-registry-for-in-netns-capture-node-waypoint-tcp--ambient-udp)). |

In NodeWaypoint topology, the ambient proxy mounts the same host bpffs and
cgroup roots read-only and also runs with `hostPID: true`. It does not attach
BPF programs or write cgroups; it needs those views to open pinned maps, find a
live PID in each registry cgroup, and `setns()` into the matching pod network
namespace before publishing `<podRegistryDir>/.ready4/<pod_uid>` and
`<podRegistryDir>/.ready6/<pod_uid>`.

### Mounts deliberately NOT requested

The node agent does **not** need, and the chart does **not** mount:

- `/` (host root) or `/var/lib/docker`, `/var/lib/containerd`, `/run/crio`,
  `/var/run/docker.sock`, `/var/run/containerd/containerd.sock`, or any
  other container runtime socket. Pod metadata is obtained via the
  Kubernetes API, not by talking to the runtime.
- `/etc` (host configuration), `/var/log` (host logs), `/dev` (raw devices),
  `/lib/modules` (kernel modules).
- Any pod's filesystem or volume.

One documented exception, and only when you opt in with
`nodeAgent.cni.enabled=true`: the CNI install lifecycle mounts
`/opt/cni/bin`, `/etc/cni/net.d`, and the socket directory
(`/var/run/ferrum`) read-write. This is a narrow, named carve-out from the
"no `/etc`" rule above — `/etc/cni/net.d` only, never `/etc` itself — and it
is what the installer, the rollback watcher, and the uninstall hook use to
write and remove Ferrum's own plugin binary and chained conflist. See
[CNI install lifecycle](#cni-install-lifecycle) for the ownership rules that
bound what those mounts are allowed to touch.

If you see a fork or downstream chart that adds any of these mounts to
the node-agent DaemonSet, treat it as a red flag and confirm the use
case before merging.

### `hostNetwork: true` (and no `hostPID`)

`hostNetwork: true` is required and is the most powerful piece of host access
the agent has — it cannot be opted out of without losing function:

- **`hostNetwork: true`**: tc programs are attached on the host-side veth
  by interface name from `/sys/class/net/` ([`src/ebpf/veth.rs`](../src/ebpf/veth.rs)),
  and the pinned BPF map files under `/sys/fs/bpf/ferrum/` are opened by the
  co-located mesh proxy via the same host filesystem view. Without
  `hostNetwork`, the agent cannot see host veths nor coordinate with the
  in-namespace mesh proxy.
- **No `hostPID`**: the chart does not render it. The agent reads no
  per-pod `/proc/<pid>` state and enters no pod namespace: veth resolution
  uses the host route tables (see the host route table row above), cgroups
  come from the host cgroup mount, and the node boot id comes from the
  kernel-global `/proc/sys/kernel/random/boot_id`. The NodeWaypoint ambient
  proxy, which does enter pod network namespaces, keeps its own `hostPID`.

`hostNetwork` exposes the host's network namespace inside the container.
Combined with `runAsUser: 0` and `CAP_NET_ADMIN`, the
agent already has the de-facto ability to manipulate host networking
within the seccomp boundary. The pod-spec controls below
(`allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`,
seccomp / AppArmor) limit what the agent can do *beyond* its documented
function if compromised.

## Least-privilege pod spec example

This is an abridged version of what the Helm chart renders for
`nodeAgent.enabled: true` with `nodeAgent.proxyMode=node_waypoint` (probes,
resources, and optional CNI/registry/TLS mounts omitted). Each hardening
default is reversible via `nodeAgent.security.*` for operators on older kernels
or alternative runtimes. The chart does **not** render the AppArmor annotation;
add it yourself after loading the [AppArmor profile](#apparmor-profile).

```yaml
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: ferrum-mesh-node-agent
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: ferrum-mesh-node-agent
  template:
    metadata:
      labels:
        app.kubernetes.io/name: ferrum-mesh-node-agent
      annotations:
        container.apparmor.security.beta.kubernetes.io/ferrum-edge: localhost/ferrum-node-agent
    spec:
      serviceAccountName: ferrum-node-agent
      automountServiceAccountToken: true
      hostNetwork: true
      securityContext:
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: ferrum-edge
          image: ferrumedge/ferrum-edge:<tag>-ebpf
          args: ["run"]
          securityContext:
            # Root is required inside the container for BPF cgroup attach;
            # privilege escalation is denied to block setuid escape paths.
            runAsUser: 0
            runAsGroup: 0
            privileged: false
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
              add:
                - BPF              # kernel >= 5.8; covered by SYS_ADMIN on older
                - NET_ADMIN        # cgroup/tc attach, ingress-redirect policy route
                - PERFMON          # kernel >= 5.8 BPF prog/map info
                # SYS_ADMIN only with dropCapSysAdmin=false (kernel < 5.8)
          volumeMounts:
            - name: bpf-fs
              mountPath: /sys/fs/bpf
            - name: cgroup
              mountPath: /sys/fs/cgroup
              readOnly: true
            - name: tmp
              mountPath: /tmp
          # Pod must be allowed to write to /tmp for tokio's temporary
          # files; /tmp is an emptyDir so the root FS stays read-only.
          env:
            - name: FERRUM_MODE
              value: "node_agent"
            - name: FERRUM_MESH_CAPTURE_MODE
              value: "ebpf"
            - name: FERRUM_NODE_AGENT_PROXY_MODE
              value: "node_waypoint"
            # Required in this mode (nodeAgent.trustedKubeletProbeSourceIps):
            # the agent refuses to start without a node source address.
            - name: FERRUM_NODE_AGENT_NODE_IPS
              value: "<node addresses used to reach local pods>"
            - name: FERRUM_NODE_AGENT_NODE_NAME
              valueFrom:
                fieldRef:
                  fieldPath: spec.nodeName
      volumes:
        - name: bpf-fs
          hostPath:
            path: /sys/fs/bpf
            type: DirectoryOrCreate
        - name: cgroup
          hostPath:
            path: /sys/fs/cgroup
            type: Directory
        - name: tmp
          emptyDir: {}
```

Notes:

- `FERRUM_NODE_AGENT_NODE_IPS` depends on the CNI and is never detected. See
  [node_agent.md → Trusted node source address](node_agent.md#trusted-node-source-address).
- `readOnlyRootFilesystem: true` requires an emptyDir at `/tmp` because
  Rust's `tokio` and `tracing-subscriber` may open temporary files there.
  The chart provisions this automatically when `nodeAgent.security.readOnlyRootFilesystem`
  is true.
- `allowPrivilegeEscalation: false` is safe because the agent never
  exec's a setuid binary. The stale-rule removal of the deprecated
  `FERRUM_NODE_AGENT_FALLBACK_MODE=iptables` (on an image that includes
  `/bin/sh` and iptables tools: the published `:<tag>-ebpf-tools` variant, or
  an equivalent) inherits the same uid/caps and does not need to escalate. No
  topology has an iptables fallback: on a node without eBPF support the node
  agent refuses to start even under `FERRUM_NODE_AGENT_FALLBACK_MODE=iptables`
  (for the Ambient topology with the per-pod registry configured, see also
  [node_agent.md → Ambient UDP upgrade notes](node_agent.md#ambient-udp-upgrade-notes)).
- The AppArmor annotation
  (`container.apparmor.security.beta.kubernetes.io/<container>`) shown
  above is the **deprecated** form (deprecated since Kubernetes 1.30).
  On 1.30+, prefer the GA field form:
  `securityContext.appArmorProfile.{type: Localhost, localhostProfile: ferrum-node-agent}`
  on the pod or container `securityContext`. The annotation form is
  retained in the example for compatibility with clusters older than
  1.30, where the field form is not recognized.

## Seccomp profile

`seccompProfile: { type: RuntimeDefault }` (Docker / containerd default)
**allows** the syscalls the node agent needs:

- `bpf()` — load programs and update maps.
- `socket()`, `connect()`, `bind()`, `setsockopt()` — Kubernetes client,
  admin listener, CNI Unix socket.
- `openat()`, `read()`, `write()`, `mmap()`; map pinning uses `BPF_OBJ_PIN`
  (a `bpf()` command, not a separate syscall).
- `clone3()`, `execve()` — `ip` for the optional ingress-redirect policy
  route, and `sh -c "iptables ..."` only for the stale-rule removal of the
  deprecated `FERRUM_NODE_AGENT_FALLBACK_MODE=iptables`.

Operators wanting a tighter profile than RuntimeDefault can start from a
copy of the containerd default and explicitly allow:

```jsonc
{
  "defaultAction": "SCMP_ACT_ERRNO",
  "syscalls": [
    {
      // Everything the runtime-default allows plus:
      "names": [
        "bpf",
        "perf_event_open",   // required if BTF parsing falls through to perf
        "openat", "openat2", "fstatat", "fstat", "readlinkat",
        "execve", "execveat", "clone", "clone3",     // ip policy route; stale iptables rule removal
        "ioctl",                                      // netlink for tc
        "sendmsg", "recvmsg", "sendto", "recvfrom",  // netlink + kube client
        "epoll_create1", "epoll_ctl", "epoll_pwait",
        "futex", "rseq", "membarrier"
      ],
      "action": "SCMP_ACT_ALLOW"
    }
  ]
}
```

Two notes on writing custom profiles:

- The `bpf` syscall is the load-bearing one; if a profile omits it, the
  agent will fail to start with a clear error from `EbpfLoader::load`.
- The stale-rule removal of `FERRUM_NODE_AGENT_FALLBACK_MODE=iptables` runs
  `iptables`, `iptables-legacy` and `iptables-nft` (and the `ip6tables`
  counterparts), whichever the image has. `nft` paths require additional
  netlink syscalls that RuntimeDefault already permits.

## AppArmor profile

A tightened AppArmor profile that restricts the agent's filesystem
writes to its expected paths. Save as
`/etc/apparmor.d/ferrum-node-agent`, load with
`apparmor_parser -r`, and reference it from the pod spec (annotation or
`appArmorProfile` field) as shown above. The published images install the
binary at `/app/ferrum-edge` and the BPF object at `/app/bpf/ferrum-ebpf`.

```text
#include <tunables/global>

profile ferrum-node-agent /app/ferrum-edge {
  #include <abstractions/base>
  #include <abstractions/nameservice>

  # Binary, BPF object, and libs
  /app/ferrum-edge mr,
  /app/bpf/** r,
  /usr/lib/** mr,
  /lib/** mr,
  /etc/ld.so.cache r,

  # ServiceAccount token (projected by kubelet)
  /var/run/secrets/kubernetes.io/serviceaccount/** r,
  /var/run/secrets/tokens/** r,

  # bpffs — read existing pins, write/replace own pins under /ferrum/
  /sys/fs/bpf/ r,
  /sys/fs/bpf/ferrum/ rw,
  /sys/fs/bpf/ferrum/** rw,

  # cgroup v2 — read for attach, no writes (attach uses BPF subsystem fd)
  /sys/fs/cgroup/** r,

  # Kernel/version probes, host routes and host interfaces for veth resolution
  /proc/sys/kernel/osrelease r,
  /proc/sys/kernel/random/boot_id r,
  # (/proc/net links to /proc/<pid>/net, and AppArmor matches the resolved path)
  /proc/@{pid}/net/route r,
  /proc/@{pid}/net/ipv6_route r,
  /sys/class/net/ r,
  /sys/class/net/** r,
  /sys/devices/**/net/** r,

  # tmpfs for tracing scratch
  /tmp/** rw,

  # Ingress-redirect policy route: ip runs under this same profile
  /usr/{bin,sbin}/ip mrix,

  # Network + BPF capabilities are still enforced by the kernel cap set
  capability bpf,
  capability net_admin,
  capability perfmon,
  # Needed only with nodeAgent.security.dropCapSysAdmin=false (kernel < 5.8),
  # or if this profile is reused for the NodeWaypoint ambient proxy.
  capability sys_admin,
  # Needed only if this profile is reused for the NodeWaypoint ambient proxy.
  capability sys_ptrace,
}
```

`ip` inherits this profile (`ix`), so it needs no profile of its own. With
`nodeAgent.ingressRedirectIfaces` set, the agent refuses to start when it cannot
run `ip`, so test the profile with the redirect enabled before you enforce it.
The profile allows no shell and no iptables: only the stale-rule removal of the
deprecated `FERRUM_NODE_AGENT_FALLBACK_MODE=iptables` runs them. Under this
profile that removal fails with a warning, so finish it before you load the
profile.

Adapt this profile to the selected topology and configured paths. When the
node agent publishes the pod registry for NodeWaypoint or Ambient topology,
the effective profile must permit directory creation, temporary-file creation
and writes, entry replacement, and directory reads at the configured registry
path (Helm default: `/run/ferrum/node-waypoint-pods`). Review the included
host abstractions and any path overrides before relying on this example as
complete filesystem coverage. Anything not in the profile is denied with an
audit log entry, which makes deviation from the documented surface visible in
the host audit log.

## Pod Security Standards compatibility

[Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
levels and node-agent compatibility:

- **`restricted`** — **incompatible**. Disallows `CAP_NET_ADMIN`,
  `hostNetwork`, and `runAsUser: 0`. The node agent needs
  all three. Do not label the namespace `pod-security.kubernetes.io/enforce: restricted`.
- **`baseline`** — **incompatible.** Baseline disallows `hostNetwork` and
  permits only a fixed add-list of capabilities (`AUDIT_WRITE`, `CHOWN`,
  `DAC_OVERRIDE`, `FOWNER`, `FSETID`, `KILL`, `MKNOD`, `NET_BIND_SERVICE`,
  `SETFCAP`, `SETGID`, `SETPCAP`, `SETUID`, `SYS_CHROOT`), so it rejects
  adding `NET_ADMIN`, `BPF`, and `PERFMON`. The node-agent namespace cannot
  use baseline either.
- **`privileged`** — compatible. This is what most operators end up with
  for any DaemonSet that touches the kernel.

Recommended posture: label the node-agent's namespace
`pod-security.kubernetes.io/enforce: privileged` (which is the K8s default
for system namespaces anyway) and rely on the capability allowlist, seccomp,
AppArmor, and `readOnlyRootFilesystem: true` documented above to deliver
the actual hardening. Do **not** apply `restricted` or `baseline` PSS to
the namespace — it will fail admission for legitimate reasons that the
agent cannot work around.

If your platform enforces PSS via a custom OPA / Kyverno policy, treat
node-agent like other kernel-adjacent DaemonSets (e.g. CNI plugins,
Cilium agent, Falco): allow `hostNetwork` and the capability set above,
and audit-log any other deviation. The node agent does not need `hostPID`;
only the NodeWaypoint / per-pod-netns ambient proxy does.

## Network exposure and NetworkPolicy

The node agent opens the following listeners inside its host network
namespace:

| Listener | Protocol | Endpoint | Auth | Notes |
|---|---|---|---|---|
| `$FERRUM_ADMIN_HTTP_PORT` (binary default `9000`; Helm `nodeAgent.admin.port` default `19090`) and optional `$FERRUM_ADMIN_HTTPS_PORT` | TCP / HTTP(S) | Read-only admin API: `/live`, `/health`, `/metrics`, … | `/live` and summary `/health` are unauthenticated; `/metrics` and detailed `/health` require an admin JWT, `FERRUM_METRICS_BEARER_TOKEN`, or a source in `FERRUM_METRICS_ALLOWED_CIDRS` | Binary default is off (`FERRUM_NODE_AGENT_ADMIN_ENABLED=false`); the chart enables it (`nodeAgent.admin.enabled=true`). Binds `127.0.0.1` unless `FERRUM_ADMIN_BIND_ADDRESS` or `FERRUM_ADMIN_ALLOWED_CIDRS` is set — see [`docs/node_agent.md`](node_agent.md). |
| `FERRUM_NODE_AGENT_CNI_SOCKET_PATH` (default `/var/run/ferrum/node-agent-cni.sock`) | Unix socket | CNI plugin RPC | Filesystem permissions on the host socket directory | Only when `FERRUM_NODE_AGENT_CNI_ENABLED=true` (`nodeAgent.cni.enabled`). |
| n/a | n/a | No gRPC, no DP↔CP listener, no proxy listener | — | The node agent is not a proxy and does not accept business traffic. |

Because the agent runs in the host network namespace, "binding to
loopback" means the **host's** loopback — not the container's. A
loopback-bound admin listener is therefore only reachable from processes
on the same node (which is the intended scrape pattern: a node-local
Prometheus sidecar / DaemonSet).

Recommended NetworkPolicy for the node-agent namespace:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ferrum-node-agent-default-deny
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: ferrum-mesh-node-agent
  policyTypes: ["Ingress", "Egress"]
  egress:
    # DNS to the selected kube-dns pods only
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
    # TCP 443/6443 to any destination (no `to` restriction)
    - ports:
        - protocol: TCP
          port: 443    # API server
        - protocol: TCP
          port: 6443   # API server (kubeadm default)
  # No ingress rules — loopback-only admin doesn't traverse the pod network.
```

The second egress rule permits TCP ports 443 and 6443 to any destination
wherever this policy applies. For API-server-only egress, add a destination
restriction appropriate to your cluster; the port numbers alone do not
identify the API server.

NetworkPolicy has **no effect on `hostNetwork: true` pods** because the
CNI does not see their traffic. Operators relying on per-pod
NetworkPolicy for compliance must use a node-level firewall (iptables /
nftables / cilium hostFirewall) to enforce egress from the node-agent.

## CNI install lifecycle

Opting in to `nodeAgent.cni.enabled=true` gives three short-lived workloads
write access to two shared host directories, `/opt/cni/bin` and
`/etc/cni/net.d`. Those directories belong to the cluster's primary CNI, so
the security question is not "can Ferrum write there" — it must — but "what
bounds what Ferrum writes and deletes there".

**Availability is part of the threat model here.** While the chain is
installed, `ferrum-cni` is in the ADD path of every pod on the node and fails
closed when the node-agent is unreachable, so an unremovable or stranded
conflist is a node-wide denial of pod creation. That is why removal exists,
why it is automatic on `helm uninstall`, and why a cleanup that cannot
complete reports failure instead of success (see
[docs/node_agent.md](node_agent.md) → "CNI plugin install").

| Workload | Runs | Access | Bound |
|---|---|---|---|
| `ferrum-cni-installer` (init container) | at pod start | rw on both host dirs + socket dir, as uid 0 with every Linux capability dropped, no privilege escalation, and a read-only image root: owning the root-owned host directories is all it needs, since it chmods only files it just created and never chowns | Durable artifacts: `<hostBinDir>/ferrum-cni`, the configured conflist name, `/etc/cni/net.d/.ferrum-cni-owned.marker` (ownership manifest), and `/etc/cni/net.d/.ferrum-cni-install.lock` (lifecycle lock; created/updated and left behind by design). Same-directory `O_EXCL \| O_NOFOLLOW` staging siblings are used for binary, conflist, and manifest publishes and are removed on success or failure. Under the lock, install refuses to overwrite an existing target conflist unless that file is a bounded regular single-link object whose Ferrum marker names this same owner, and refuses to replace the shared plugin binary with different bytes while any other configuration still references it. Reads neighbouring configs only to copy the primary's plugin list; never modifies one. On a failure after the preflight it removes the same-owner chain it had classified — re-proved by owner, generation, and device/inode — so a failed upgrade cannot leave the node depending on a node-agent that never starts. |
| `ferrum-cni-rollback` (native sidecar) | from this generation's publication until readiness or the deadline | rw on both host dirs, read on the socket | May remove only artifacts carrying this release's owner **and** this pod's generation. Neither its readiness budget nor its STATUS probe starts until this generation's own conflist is observed on disk — the socket is node-scoped, so an answer from an earlier node-agent generation must not be able to disarm this one's rollback — and cleanup holds the node lifecycle lock, so it cannot act against an install that is still running. |
| `ferrum-cni-disabled-cleanup` (init container) | at node-agent pod start, only while `nodeAgent.cni.enabled=false` and `nodeAgent.cni.cleanupWhenDisabled` asks for it (issue #7853) | rw on both host dirs, no socket dir | Runs `ferrum-cni uninstall` with `EXPECTED_OWNER` only, as uid 0 with every capability dropped, no privilege escalation and a read-only image root, like the installer. May remove only artifacts carrying this release's owner; a node with no chain is a no-op; a foreign conflist at the configured name fails the container and is left alone. No Kubernetes API access. |
| `ferrum-mesh-cni-cleanup` (pre-delete hook DaemonSet) | during `helm uninstall` | rw on both host dirs | May remove only artifacts carrying this release's owner. No ServiceAccount token, no RBAC, no Kubernetes API access. Runs `hostNetwork: true`, because a pod needing its own CNI sandbox could not start on a node whose chain is broken. Its readiness marker is retracted at process start and republished only by the run that actually completed cleanup; a symlink or any other non-regular file at the marker path is refused, never followed and never deleted. |
| `ferrum-mesh-cni-cleanup-wait` (pre-delete hook Job) | during `helm uninstall` | Kubernetes API only | No host mounts, runs as non-root. Its Role names one object: `get` + `delete` on `daemonsets` and `get` on `daemonsets/status`, both with `resourceNames: [ferrum-mesh-cni-cleanup]` in the release namespace — no list, no watch, no writes of any other kind. It exists because Helm's hook wait ignores DaemonSets, so without it the release could be deleted mid-cleanup; `delete` is what lets it retire that DaemonSet itself instead of relying on a Helm deletion policy that would also fire on failure. |
| `ferrum-mesh-cni-cleanup` / `-wait` identity (ServiceAccounts, Role, RoleBinding) | for the lifetime of the release | none of their own | Ordinary release resources, deliberately not hook resources: on Helm 3.19+ and v4, a later hook's failure also deletes the earlier `hook-succeeded` hooks in that phase, so identity held that way would disappear exactly when a retry needs it. Grants are unchanged by this; the cleanup ServiceAccount still has no Role at all. |

Removal and replacement are gated on ownership evidence written at install time (the in-conflist `managedBy`/`owner`/`generation` marker and the sibling ownership manifest), never on a path guess. The canonical rules — owner/generation scope, the shared-binary rule in both directions, `previousBinarySha256` / `binaryOwned` attestation, the fixed install order, failed-install chain recovery, and the lifecycle `flock` — are in [docs/node_agent.md → Ownership markers](node_agent.md#ownership-markers) and [Ordering, locking, and what the swap checks do not claim](node_agent.md#ordering-locking-and-what-the-swap-checks-do-not-claim). The security-relevant bounds on top of them:

- The configured file name is validated as a single path component, so `..`
  or an embedded separator can never redirect a delete out of the directory.
- Artifacts are opened with `O_NOFOLLOW` and classified against the **open
  handle** (regular file, single link, plausible size). Reads are capped in
  bytes independently of the pre-read length, and the binary is hashed through
  the same handle it was classified on, so the digest that authorizes a
  removal is the digest of the object being removed. Removal re-opens the path
  `O_NOFOLLOW` and refuses unless the device/inode still matches. Symlinks,
  hard-linked files, non-regular files, and oversized files are refused rather
  than removed.
- Temporary files are created `O_EXCL | O_NOFOLLOW` at mode `0600` under an
  unpredictable name in the destination directory, so a pre-planted symlink or
  file at a guessable path cannot be followed or truncated by a root process.
- Ownership tokens are bounded to 128 bytes of `[A-Za-z0-9._:/@#-]`, so
  nothing operator-supplied reaches the filesystem or a log line unchecked.
  Cleanup diagnostics report fixed reason strings and operator-configured
  paths only; file contents are never echoed.

**What this does not claim.** The final `unlink` is still by pathname. The
lock removes that race between Ferrum's own processes, and the identity
re-check refuses every swap that lands before it, but against a third party
with write access to a root-owned host CNI directory the window is narrowed,
not closed — and such a party can already replace the primary CNI
configuration outright. The bound that matters is the evidence gate above:
anything Ferrum cannot prove it owns is retained and reported, never removed.

Everything else in the directory — the primary CNI's config, another
meta-plugin's config, another Ferrum release's chain — is retained and
reported, not deleted.

The CNI installer, rollback watcher and cleanup hook run with all capabilities dropped,
`allowPrivilegeEscalation: false`, and `readOnlyRootFilesystem: true`. They
run as UID 0 because `/etc/cni/net.d` and `/opt/cni/bin` are root-owned on
every supported distribution; they hold no Linux capability that would let
them do anything beyond file I/O in the two mounted directories.

## Audit and logging

### Kernel auditd

The `bpf()` syscall is the single most security-relevant syscall the
agent makes. To audit every BPF program load and map operation on the
node:

```bash
# /etc/audit/rules.d/ferrum-bpf.rules
-a always,exit -F arch=b64 -S bpf -F key=ferrum-bpf
-a always,exit -F arch=b32 -S bpf -F key=ferrum-bpf
```

Reload with `augenrules --load`. Log entries appear in
`/var/log/audit/audit.log` keyed `ferrum-bpf` and carry the program
type, map fd, and calling pid.

For tc attach (also security-relevant), audit the netlink socket:

```bash
-a always,exit -F arch=b64 -S socket -F a0=16 -F a2=0 -F key=ferrum-tc
```

(`a0=16` is `AF_NETLINK`; `a2=0` is `NETLINK_ROUTE`. tc filter operations
go via `RTM_NEWTFILTER` on this socket family.)

### Agent structured logs

The node agent emits structured `tracing` events at `info!` / `warn!` /
`error!` levels for every security-relevant lifecycle step:

| Event field | Meaning |
|---|---|
| `"Pod enrolled for eBPF capture"` | Enrollment succeeded; `pod_uid`, `pod_name`, `namespace`, `pod_ip`, `pod_ip6`, `include_ports_cgroups`, `workload_identity_cgroups` carried in the event. |
| `"Pod unenrolled from eBPF capture"` | Cleanup completed; counterpart to enrolled. |
| `"Failed to attach cgroup program"` | BPF attach failure; `pod_uid`, `program`, `error`. |
| `"SOCK_OPS program attached and event ringbuf pinned"` | Global SOCK_OPS attach completed at startup. |
| `"Kernel does not support eBPF capture and fallback_mode=fail"` / `"Kernel does not support eBPF capture; FERRUM_NODE_AGENT_FALLBACK_MODE=iptables no longer installs ..."` | Kernel probe failed (< 5.7 or missing cgroup v2 / bpffs); the agent refuses startup. With the deprecated `iptables` value it first removes stale Ferrum host capture rules (issue #7851). |
| `"iptables ... command failed"` / `"iptables command succeeded"` | Every stale-rule removal command the deprecated `iptables` fallback runs (debug level for success, error for failure). |

Pod and node identifiers in these events (`pod_uid`, `pod_name`,
`namespace`, `pod_ip`, `pod_ip6`, `node_name`, and the interface name in
the NodeWaypoint ingress-redirect attach failure) are logged as is when they
have Kubernetes identifier shape: a DNS-1123 subdomain (dot-separated labels
of 1-63 lowercase alphanumerics and `-`, each starting and ending
alphanumeric, at most 253 bytes in all; object names, namespaces, node names
and UIDs), a parsed IP address, or, for interfaces, a Linux interface name (at
most 15 bytes of `[A-Za-z0-9._-]`). A value of any other shape, a value
containing a registered external secret, the node name or ingress-redirect
interfaces when `FERRUM_NODE_AGENT_NODE_NAME` /
`FERRUM_NODE_AGENT_INGRESS_REDIRECT_IFACES` came from an external secret
(`_FILE`, `_VAULT`, ...), and every other configuration value, path, port, mode
and provider error, is still logged as `<redacted scalar>` (issue #7819).

The `ferrum_node_agent_attach_errors_total` Prometheus counter exposes
attach failures for alerting. Alert on a non-zero rate per node.

## Compromise containment

If an attacker gains code execution inside the node agent container, the
controls above limit blast radius as follows:

| Attack path | Blocker |
|---|---|
| Container escape via setuid | `allowPrivilegeEscalation: false` |
| Container escape via runtime socket | No runtime socket mounted |
| Read host root filesystem | `readOnlyRootFilesystem: true` (own FS) + no host root mount |
| Spawn arbitrary host syscalls | Seccomp `RuntimeDefault` (and optionally tighter custom profile) |
| Attach BPF to other workloads | Only via `CAP_BPF`+`CAP_NET_ADMIN` already granted — the attacker is bounded to what the agent itself can do. Node-level audit on `bpf()` makes this visible. |
| Forge mesh telemetry | Possible (the agent owns the pinned SOCK_OPS maps). Mesh proxy should treat node-agent telemetry as best-effort, not as authz input. |
| Forge NodeWaypoint routing or source identity | Possible for anything that can write the pinned `orig_dst4`/`orig_dst6` maps (the node agent itself, or another process with `CAP_BPF` and access to `/sys/fs/bpf/ferrum/`). Those records carry each captured socket's original destination, source pod UID, and workload SPIFFE hash, and the NodeWaypoint proxy uses them to pick the destination and the source identity it authorizes. Treat these pins as security state, not telemetry. |
| Pivot to API server | RBAC scopes to `get`/`list`/`watch` on `pods` and `nodes` only. Cannot create / patch / delete pods, cannot read secrets, cannot exec into pods. |
| Persistence across restart | Per-pod enforcement deliberately outlives the container (GHSA-7q68-vc4h-r27x): each enrolled pod's cgroup capture hooks and host-veth direct-pod guard are pinned under `/sys/fs/bpf/ferrum/pods/<pod uid>/`, so a stopped, killed, or crash-looping node-agent leaves the pod captured and, in `node_waypoint` mode, guarded (fail closed) instead of reachable in plaintext. Only a removal (pod deleted or un-meshed) unpins them; the next generation adopts and releases them as it re-enrolls each pod. The guard is pinnable only as a TCX link (kernel >= 6.6); below that it is detached on graceful shutdown as before. Node-level programs (SOCK_OPS, SK_SKB, the tc ingress redirect) are still detached when the container exits. Pinned maps also survive (under `/sys/fs/bpf/ferrum/`): the SOCK_OPS telemetry maps and the `orig_dst4`/`orig_dst6` routing and identity records (see "Forge NodeWaypoint routing or source identity" above); the agent unpins those on graceful shutdown ([`cleanup_all` in `src/ebpf/loader.rs`](../src/ebpf/loader.rs)). Because per-pod pins survive an uninstall too, un-mesh workloads before removing the node-agent (see [node_agent.md](node_agent.md#enforcement-while-the-node-agent-is-not-running-ghsa-7q68-vc4h-r27x)). The agent installs no host iptables rules. Rules left by a release that did are removed at startup with `FERRUM_NODE_AGENT_FALLBACK_MODE=iptables`, not at shutdown. |
| Lateral movement to other nodes | hostNetwork is scoped to the local node; the watcher is `spec.nodeName`-scoped; ServiceAccount tokens are projected with short TTL. |

Operators worried about compromised-node-agent scenarios should layer
on **runtime sandboxing** (Falco / Tetragon rules for "BPF program load
from non-allowlisted binary"), **node-level firewalling** (the
node-agent has no egress except API server + DNS — block the rest with
nftables on the host), and **API-server audit logs** for every action
under the `system:serviceaccount:<ns>:ferrum-node-agent` identity.

## Threat-by-threat checklist

| Threat | Mitigation | Owner |
|---|---|---|
| BPF program from compromised image | Sign agent images, pin digests (`nodeAgent.image.tag: <tag>-ebpf@sha256:<digest>`), scan for unexpected BPF program types | Operator |
| Capability creep in chart fork | This document + chart fields use `nodeAgent.security.*` toggles, default to least privilege | Gateway |
| Runtime socket mount (escape vector) | Not present in upstream chart; trusted chart runtime lint in the required `Helm Chart` job (`.github/scripts/check_node_agent_chart_runtime.py`, base-extracted on PRs; the local Helm installer must match the trusted base before that scan) recursively rejects any chart template, values/example input, or chart file fragment that adds Docker/containerd/CRI-O sockets or host storage, common `runtime.sock` spellings, or a true/dynamic `privileged` assignment, and repeats these checks on Helm-rendered manifests of every chart under `charts/`: each chart's defaults, its example values files, and the `charts/ferrum-mesh` node-agent/ambient-enabled render, so a socket path a template expression builds at render time (for example with `printf`) is caught in either chart | Operator + Gateway |
| Read-write `/sys/fs/cgroup` (host modification) | Chart mounts `readOnly: true`; verify in your own values overlays | Operator |
| Privileged: true (defeats seccomp) | Chart sets `privileged: false` on the node-agent container; the trusted chart-runtime lint requires every chart `privileged` assignment to remain literal false and rejects true or dynamic Helm-controlled values | Operator + Gateway |
| /metrics exposed on cluster network | Loopback-only default and `/metrics` auth (see [`docs/node_agent.md`](node_agent.md)); explicit opt-in to broaden | Gateway |
| ServiceAccount token theft | Use projected tokens with short `expirationSeconds`; rotate via kubelet | Operator |
| Excessive RBAC | Chart's ClusterRole is `pods get/list/watch`; it adds read-only `nodes get/list/watch` only when `nodeAgent.ingressRedirectIfaces` enables the bounded topology cache, or `nodes get` alone for the Ambient UDP lifecycle without an explicit `FERRUM_K8S_NODE_UID` — verify on fork | Operator + Gateway |
| Audit blind spots | `auditd` rules above; agent emits structured tracing events for every attach | Operator |
| Iptables fallback running on a bad kernel | Both fallback values refuse startup in every topology, Ambient included; the deprecated `iptables` value only removes stale Ferrum host capture rules first (issue #7851), which needs an image that carries the iptables tools (the published `:<tag>-ebpf-tools` variant via `nodeAgent.image.tag`, or an equivalent). The chart's default node-agent image is the distroless `-ebpf` variant, which does not | Gateway |
| AppArmor / SELinux misconfigured | Profile in this doc allows only the documented mounts and syscalls; load before enabling | Operator |
| PSS misconfigured (restricted / baseline) | This doc explicitly states `privileged` is required; do not apply restricted/baseline to the namespace | Operator |
| Pinned BPF maps left behind after crash | Cleanup path unpins on SIGTERM; stale pins are removed by `pin_map_at` on next start | Gateway |
| Kernel exploit via BPF verifier | Track CVEs in your kernel; the agent does not bundle a kernel and inherits the host's | Operator |
| Same-node workload forges the NodeWaypoint UDP relay (issues #3956, #3957) | A workload in the HOST network namespace holding only SOCKET-level privilege (`CAP_NET_RAW` suffices for `IP_TRANSPARENT`, and for `SO_MARK` since Linux 5.17; `CAP_NET_ADMIN` grants both on any kernel) can `SO_MARK` the public `NODE_WAYPOINT_INBOUND_AUTH_MARK` and bind either a trusted node source address or a published Service ClusterIP, presenting every packet attribute the tc UDP guard used to accept — and because the reply-source map is listener-wide, one published tuple replays against ANY enrolled pod on the node. Every admission through the UDP relay lanes therefore also requires `bpf_skb_cgroup_id()` to match `FERRUM_UDP_RELAY_CGROUPS`, the relay pod's own cgroup-v2 subtree as resolved by the node-agent from this node's hierarchy. That id is assigned by the kernel at socket creation from the creating task's cgroup, so it cannot be presented from outside the relay's cgroup; zero (forwarded traffic, tc ingress), a closed gate, an absent map, and an absent entry all deny. Keep `/sys/fs/cgroup` mounted read-only and do not grant workloads write access to the host cgroup hierarchy — a workload that can move itself into the waypoint's cgroup is outside this boundary. TCP admission is unchanged. The separate DNS-shaped direct-delivery exception is described above | Gateway + Operator |
| Host-netns `CAP_NET_ADMIN` workload REMOVES the tc guard (issue #4021) | The cgroup sender proof holds against `CAP_NET_ADMIN` too — that capability grants no way to forge a cgroup id — but it does not defend the guard's own attachment. `attach_tc` calls aya's `SchedClassifier::attach`, which uses a TCX link on kernel **>= 6.6** and falls back to the legacy netlink/`clsact` path below it. On the legacy path a host-netns `CAP_NET_ADMIN` workload can `tc qdisc del dev <pod veth> clsact` and remove the classifier outright, with no forgery involved; on the TCX path it cannot preempt the program, because loading a competing one requires `CAP_BPF`. Run kernel >= 6.6, or keep workloads out of the host network namespace and do not grant them `CAP_NET_ADMIN` there | Operator |
| Operator overrides the relay identity | `FERRUM_MESH_NODE_WAYPOINT_RELAY_POD_UID` selects which cgroup the node-agent trusts as the UDP relay sender, so the chart renders it from the downward API `metadata.uid` and REJECTS an `ambient.env` override. The node-agent additionally refuses any relay identity that names one of this node's enrolled workloads, or whose resolved cgroup ids overlap an enrolled pod's subtree, so the channel can never authorize a protected pod to answer as the relay | Gateway |
