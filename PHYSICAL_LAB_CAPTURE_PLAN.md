# Physical MacBook ↔ Kali SSH Capture — Protocol and Operator Findings

**Status: controlled capture and local offline analysis observed via operator-supplied terminal output; raw PCAP is not published.** The protocol remains reusable for future authorized tests. There is no independently downloadable physical-host PCAP, no GitHub CI success for the current PR head, and no Suricata alert or real incident claim.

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

## First operator-observed capture — 30 December 2026 (review pending)

An operator-supplied physical Kali `tcpdump` run on Wi-Fi with the documented scope filter, 30-second ceiling, 150-packet ceiling and 96-byte snapshot reported **24 captured packets, 24 received by filter and 0 dropped by kernel**. A local `capinfos` excerpt reported **24 frames and a 0.106967-second first-to-last-packet span**; this is **not the same as the full wall-clock capture duration**. A SHA-256 digest was computed locally, but the digest and raw PCAP remain outside the public repo. The full command and filter were reviewed in chat; endpoint identifiers and the private capture path are not republished here.

The operator's TShark field output listed **24 TCP frames**. The first two had SYN set (one SYN-only, one SYN+ACK); all subsequent 22 showed ACK set. **No FIN or RST was observed.** The observed flags yield SYN=2, ACK=23, FIN=0, RST=0; these are flags set, not unique packet classifications. They are consistent with observing the start of a TCP connection, **not sufficient to establish a complete SSH authentication session or clean TCP close**. The independent Mac terminal output shows an authenticated SSH shell and exit around the same operator workflow, but the PCAP wall-clock start/end times have **not yet been verified** against new sshd/journal/audit entries. Do not claim that these 24 packets cover the authenticated interval.

The operator's actual TShark `tcp.flags.*` field output used the textual values `True`/`False`, while the initial parser expected `1`/`0`. The branch's parser and unit tests were revised to handle both encodings. **The code has not been executed against the private operator PCAP by the assistant.** CI and local use must be validated before acceptance.

**Status at this initial checkpoint:** bounded capture OBSERVED; TCP handshake metadata OBSERVED; full SSH authentication **NOT RECORDED IN PCAP**; TCP teardown **NOT OBSERVED**; raw PCAP **NOT PUBLISHED**; integrity hash **LOCALLY COMPUTED, NOT INDEPENDENTLY VERIFIED**. Subsequent checkpoints below confirm the exact TCP SYN tuple and successful local parser run. This checkpoint is preserved as the original observation, not the current overall conclusion.

### Absolute-time cross-check for the first capture (operator supplied)

A read-only `capinfos -a -e` query reported **earliest captured packet 2026-12-30 22:06:06.692564** and **latest captured packet 2026-12-30 22:06:06.799531** on the Kali host's configured local clock. The PCAP remained present in private local storage; its snaplen was reported as **96 bytes**.

Separately, the operator's Mac-side SSH transcript showed an authenticated interactive shell, a login-hook failure message containing **22:06:22**, and successful `date -u` / `uname -s` commands followed by `exit`. These entries establish that the captured network activity happened **before** the shown shell-session activity, with approximately 15 seconds between the last PCAP packet and the login-hook timestamp. They do **not** by themselves establish that the captured TCP flow is the specific authenticated SSH session: port/PID alignment and authentication time from the corresponding Kali-side logs have not been independently checked.

**Interpretation:** observed packets cover an early connection segment; the PCAP does not include the login-hook time, command execution or a visible TCP teardown. This limit is now confirmed by absolute capture timing, not just missing FIN/RST flags. Keep the 24-packet file and its original hash private; no recapture or service changes performed for this update.

### SSH service log correlation for 22:06 capture — 30 December 2026

A later operator-supplied, read-only `auth.log` and SSH `journald` query for **22:06:00–22:07:00 CET** found a single matching SSH service connection logged at **22:06:06.713047 CET**. This event falls within the first-to-last-PCAP-packet interval **22:06:06.692564–22:06:06.799531 CET**. The SSH service and authentication records consistently refer to the same client address and source port, and to a single SSH session process (identifiers reviewed in the operator's original output but omitted from public documentation).

| Local time (CET) | Source | Confirmed observation |
| --- | --- | --- |
| 22:06:06.692564 | private PCAP metadata | Earliest captured TCP packet |
| 22:06:06.713047 | auth.log / sshd-session | SSH service connection received |
| 22:06:06.799531 | private PCAP metadata | Latest captured TCP packet |
| 22:06:22.065636 | auth.log / sshd-session | Password authentication accepted |
| 22:06:22.084630 | auth.log / PAM | Session opened |
| 22:06:42.622541 | auth.log / sshd-session | Client disconnected |
| 22:06:42.649848 | auth.log / PAM | Session closed |

The SSH service journal independently reports the connection and successful authentication (its displayed timestamps have second-level precision). Its messages also include a warning about the negotiated non-post-quantum ECDH key exchange and diagnostic GNOME Keyring PAM output; these observations are not evidence of compromise.

**Analytical conclusion:** This establishes **strong temporal and endpoint-level consistency** between the restricted capture and the SSH connection for which authentication and closure were logged later. It is not yet a strict five-tuple match, because the packet-field output retained in the transcript did not include source/destination TCP ports; they have not been compared directly against the login's source port. A locally run, privacy-preserving boolean comparison of the PCAP connection tuple to the sshd log would close that gap. The PCAP **only records the early TCP exchange**; authentication and disconnect are confirmed by endpoint telemetry, **not by packets recorded through those times**. The SSH session recording hook still failed to write a transcript. No full traffic trace, incident or detection alert is claimed.

### Exact SSH TCP-flow confirmation — 30 December 2026

The physical Kali operator ran a **read-only TShark display-filter check against the retained private PCAP** requiring the known SSH client IPv4 address, Kali server IPv4 address, exact client source port and server destination port (22), and a SYN packet with ACK unset. The command returned exactly **one** matching packet and printed `PASS: SSH connection tuple matched`.

The exact endpoint identities and ephemeral client port were compared locally to the `auth.log` / journald connection record of **22:06:06.713047 CET**; those identifiers are not reproduced here. This confirms that the packet trace contains the initial TCP SYN for the SSH connection that the host subsequently logged as successfully password-authenticated and closed. The capture still spans only **22:06:06.692564–22:06:06.799531 CET**, and **does not directly show the SSH authentication exchange, shell commands, or TCP teardown**.

The operator's boolean check and the supplied tool outputs are the provenance for this statement; the original PCAP, capture hash and raw log records remain local and have not been independently downloaded or rerun by the reviewer. This is authorized lab network/endpoint correlation, **not an incident or evidence of compromise**.

### Local parser validation checkpoint — 30 December 2026

The operator fast-forwarded the PR branch to commit `cd1cd921` on the physical Kali host and ran `python3 -m unittest discover -s tests -v`: **six tests passed**. The first run had failed because a Boolean-flag test fixture incorrectly double-escaped tab and newline literals; that regression was fixed on the branch and the second local run passed. Running `sudo python3 lab/summarize_ssh_capture.py PRIVATE_PCAP` against the retained file produced **24 TCP frames, SYN=2, ACK=23, FIN=0, RST=0, and a 0.106967000-second relative span**, matching the earlier TShark and capinfos observations. The first relative timestamp was serialized as `0E-9`, a numerically correct representation of zero. The raw PCAP and hash remain private.

This outcome validates the parser **on the operator's physical Kali machine**. It is not a claim that the assistant downloaded the PCAP, that GitHub Actions passed, or that the PCAP contains the full authenticated session.
