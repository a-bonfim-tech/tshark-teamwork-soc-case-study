# SOC Tier 1 Triage Note — Independent Synthetic Network Lab

## Case metadata

| Field | Value |
|---|---|
| Case reference | TSHARK-SOC-LAB-001 |
| Evidence class | Synthetic, independently generated controlled lab |
| Analysis tool | TShark |
| Input | `evidence/capture.pcap` |
| Input SHA-256 | `11637224b11102618aecfe98cac80a30834b4460129d9e54aed68f70076d67bc` |
| Analyst disposition | Expected lab traffic; no malicious incident established |
| Lab severity | Informational |
| Production impact | None; no production environment or user is represented |

This is a worked Tier 1 interpretation of the retained synthetic PCAP. It is not a real security alert, a production incident, or a reconstruction of the historical TryHackMe capture.

## 1. Alert / intake summary

A controlled packet capture contains one IPv4/TCP conversation between `192.0.2.10:51515` and `192.0.2.20:80`. TShark identifies HTTP traffic for the reserved lab hostname `soc-lab.example`, including a status request and a form submission.

## 2. Direct observations

| Evidence | Observation | Source |
|---|---|---|
| Packet count | 10 packets | `evidence/packet-summary.txt` |
| Endpoints | `192.0.2.10:51515` ↔ `192.0.2.20:80` | `evidence/packet-summary.txt`, `evidence/tcp-conversations.txt` |
| HTTP request 1 | `GET /status` | `evidence/http-requests.txt` |
| HTTP response 1 | `200` | `evidence/timeline.txt` |
| HTTP request 2 | `POST /submit` | `evidence/http-requests.txt` |
| HTTP response 2 | `204` | `evidence/timeline.txt` |
| HTTP Host | `soc-lab.example` | `evidence/http-requests.txt` |
| POST body | `training-user` and `training-only-not-a-secret` | `evidence/http-posts.txt` |

The POST body is visible because this deliberately constructed example uses HTTP rather than TLS. Its values are explicitly synthetic and are not credentials.

## 3. Timeline

| Relative time | Packet | Direction | Event |
|---:|---:|---|---|
| 0.300 s | 4 | Client → server | `GET /status` |
| 0.400 s | 5 | Server → client | HTTP 200 response |
| 0.500 s | 6 | Client → server | `POST /submit` |
| 0.600 s | 7 | Server → client | HTTP 204 response |

These are capture-relative timestamps from the retained synthetic PCAP. The generator assigns fixed packet timestamps; they are not wall-clock incident times.

## 4. Assessment

### Supported conclusions

- The capture contains one bounded TCP conversation and two HTTP request/response exchanges.
- The HTTP POST includes deliberately fictitious form values.
- The retained artifacts are consistent with the generator and documented synthetic scenario.
- The evidence demonstrates packet inspection, HTTP extraction, request/response correlation and timeline reconstruction.

### Not established

- Phishing, credential theft or unauthorized access.
- Malware execution, command-and-control or data exfiltration.
- Real-world reputation or ownership of the reserved lab hostname.
- Any real user, asset, business impact or production incident.
- Whether an equivalent pattern in an unrelated capture would be benign.

A POST request or a field named `password` is not, by itself, proof of credential theft. The known synthetic provenance is decisive for this lab's disposition.

## 5. Tier 1 disposition

**Disposition:** Expected synthetic lab traffic.

**Lab severity:** Informational.

**Reason:** The capture was generated locally from a documented deterministic scenario, uses documentation-range IP addresses and a reserved example hostname, and contains fictitious form data. No malicious activity is established by this evidence.

**Containment:** None. No production system exists in this scenario, and no response action was performed or is warranted.

## 6. What a Tier 1 analyst would request in a real environment

If similar traffic appeared in an actual environment, do not transfer this lab's benign conclusion to it. Validate:

1. Whether the endpoints and service are expected and authorized.
2. Which asset and user initiated the request, and whether the activity matches a known application workflow.
3. Whether the destination is internal, external, approved or newly observed.
4. Whether HTTP is expected, and whether sensitive data is exposed in transit.
5. Whether the POST body contains actual sensitive information; preserve and handle it under evidence and privacy procedures.
6. Whether DNS, proxy, firewall, endpoint and identity telemetry corroborate the activity.
7. Whether the volume, frequency, destination or surrounding events indicate broader impact.

Escalate when authorization, user impact, sensitive-data exposure, destination legitimacy or related suspicious activity remains unresolved. Follow the employer's incident policy and authority boundaries; Tier 1 must not perform containment without authorization.

## 7. Reproduction and evidence references

- [Independent evidence overview](evidence/README.md)
- [Packet inventory](evidence/packet-summary.txt)
- [TCP conversations](evidence/tcp-conversations.txt)
- [HTTP requests](evidence/http-requests.txt)
- [POST dissection](evidence/http-posts.txt)
- [HTTP timeline](evidence/timeline.txt)
- [Reproduction procedure](REPRODUCE.md)
- [SHA-256 manifest](evidence/sha256.txt)

Reproduce the lab using the documented procedure and verify the manifest. Do not edit retained evidence to make it agree with this note; investigate and document any discrepancy.
