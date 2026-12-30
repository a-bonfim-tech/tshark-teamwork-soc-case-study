# Physical MacBook ↔ Kali SSH Capture — Proposed Lab Plan

**Status: PLANNED / NOT EXECUTED IN THIS REPOSITORY.** This is an operator procedure for a future controlled, consented packet capture. No physical-host PCAP, capture hash, TShark result or Suricata alert is claimed here.

This plan is separate from the existing deterministic [synthetic evidence](evidence/README.md) and the historical guided TryHackMe notes. Do not mix evidence classes.

## Objective and verified prerequisites

- A macOS ARM64 client and physical Kali Linux x86_64 host are on the same local IPv4 /24 subnet; direct TCP/22 connectivity and interactive SSH authentication have been observed. ICMP echo tests failed in both directions. Neither result proves general network reachability, segmentation or capture permission.
- The Kali endpoint has TShark 4.6.10, Suricata 8.0.9 and tcpdump installed, and has limited available RAM (~1.1 GiB at inventory time).
- The Kali host already runs an SSH daemon, Suricata service, Docker, n8n and a Postgres validation container. This lab **must not** stop, reconfigure or interfere with them.
- A separate SOC Analyst Lab investigation has already corroborated the authorized SSH authentication session across auth.log, journald and auditd. Do not represent a new packet trace as an unrelated compromise or reuse those log records as if captured anew.

## Authorization and privacy gate

1. Confirm ownership/authorization for **both** endpoints, the specific SSH session, local capture interface and interval. Be aware that Wi-Fi can expose unrelated metadata if filters are wrong; confirm the capture filter before running.
2. Keep the PCAP and raw stdout **outside any Git repository**, in a new private local directory, with owner-only permissions. Do not publish even truncated PCAP headers without explicit review.
3. Filter to a **single known client and SSH service**; never capture the whole LAN, other devices, n8n port 5678 or unrelated containers. Never use `tcpdump -A`, `-X`, full-session screen recording or a payload-focused view for this exercise.
4. Redact IPs, hardware addresses, hostnames, usernames, source ports and session tokens before publishing any derived evidence. Retain the original PCAP and hashes locally for provenance; pseudonymization is not necessarily anonymization.
5. The SSH session uses encryption; packet evidence can show timing, endpoints, TCP flags and some handshake metadata, **not** authenticated user identity or encrypted command contents. Correlate with local SSH/audit logs only in a separately authorized and reviewed analysis.
6. Ensure storage has enough capacity and do not initiate the exercise during another project's active network test.

## Phase A — operator checks (no changes)

On Kali:

```sh
ip -br link show wlan0
command -v tcpdump
command -v tshark
command -v timeout
free -h
date '+%Y-%m-%dT%H:%M:%S%z'
```

On the MacBook, record the local start time and confirm SSH connectivity without changing SSH server settings. Verify the server host key through a trusted channel before authenticating.

## Phase B — bounded capture (Kali terminal)

Fill `CLIENT_IP` from the locally verified Mac address; **do not commit that address** to Git. The variable is intentionally unset in these example commands.

```sh
# Private directory OUTSIDE your repo:
umask 077
CAP_DIR="$(mktemp -d "$HOME/ssh-capture.XXXXXX")" || exit 1
chmod 700 "$CAP_DIR"
PCAP="$CAP_DIR/ssh-session.pcap"

# Before running, replace this placeholder with the locally verified client IP.
CLIENT_IP="REPLACE_WITH_AUTHORIZED_MAC_IPV4"
case "$CLIENT_IP" in
  REPLACE_*|"") echo "Set CLIENT_IP and review scope before capture" >&2; exit 1 ;;
esac

# 30-second ceiling, max 150 packets, first 96 bytes per captured frame.
# Keep the SSH handshake/analysis metadata and minimize payload retention.
# The separate Mac terminal must initiate a new *authorized* SSH session
# during this bounded interval.
sudo timeout 30s tcpdump -i wlan0 -n -s 96 -c 150 \
  -w "$PCAP" "tcp and host $CLIENT_IP and port 22"

# tcpdump/timeout may return 124 when the duration limit stops the capture.
# Inspect whether the file exists and has data before continuing.
sudo test -s "$PCAP" && echo "LOCAL_CAPTURE_PRESENT"

# Local integrity record; do not share the hash as proof of publication.
sudo sha256sum "$PCAP"
```

The `timeout` return code alone is not a capture-validation result. The host may require privilege to read the resulting root-owned file; do not broaden permissions of a raw capture just to simplify analysis.

## Phase C — MacBook SSH session

During the Kali capture interval, establish a **normal, authorized interactive SSH connection** to the Kali server and exit cleanly. Avoid sending secrets or running privileged commands. This is a new bounded lab interaction; do not claim it happened until the operator supplies observed output.

The existing Kali `/etc/profile` session-recorder hook has a known directory-permission failure. Do **not** change that hook merely for this PCAP exercise.

## Phase D — offline analysis (Kali only)

Use offline packet processing; do not attach TShark to the live interface again:

```sh
# Use PCAP from Phase B, keeping all outputs local:
sudo capinfos "$PCAP"
sudo tshark -r "$PCAP" -n -q -z conv,tcp
sudo tshark -r "$PCAP" -n -Y 'tcp' \
  -T fields -e frame.number -e frame.time_epoch \
  -e tcp.flags.syn -e tcp.flags.ack -e tcp.flags.fin -e tcp.flags.reset
```

Review the filtered trace locally. TShark output with IPs, ports or other identifiers must not be copied directly into Git. **Do not run Suricata against production interfaces** for this procedure. Offline Suricata analysis is a separate optional phase requiring a bounded temporary configuration and rule-selection review.

## Phase E — evidence review and publication gate

Before a pull request documenting observed results, require:

- Exact test window, tool versions, consented source/destination role labels, and capture filter (with addresses replaced by `CLIENT_A`/`SENSOR_B`).
- Raw PCAP kept in protected local storage; its SHA-256 retained privately; publication permissions checked.
- Evidence summary limited to frame counts, TCP flag counts, relative timing and supported transport-level observations.
- Triaged outcomes, explicit unknowns and impact scope. If capture did not occur or files cannot be validated, mark the result **NOT VERIFIED**.
- A fresh PR referencing the new experiment, with peer review; never overwrite the existing synthetic lab's PCAP, manifest or incident narrative.

**Success criterion:** an independently documented, authorized and minimally retained live capture with verifiable local provenance. A readme or planned command is **not** proof of execution.
