# AI-Driven IPsec VPN Analyzer: 

---

## Table of Contents

1. [Overview](#Overview)
2. [Basics from absolute zero](#2-basics-from-absolute-zero)
3. [IPsec explained piece by piece](#3-ipsec-explained-piece-by-piece)
4. [The problem statement, decoded](#4-the-problem-statement-decoded)
5. [The core idea: what we can see vs what we cannot](#5-the-core-idea-what-we-can-see-vs-what-we-cannot)
6. [The whole system at a glance](#6-the-whole-system-at-a-glance)
7. [Stage-by-stage: how each part works](#7-stage-by-stage-how-each-part-works)
8. [The AI part explained simply](#8-the-ai-part-explained-simply)
9. [Scoring: how "security score" and "risk score" are calculated](#9-scoring)
10. [Tech stack: what each tool is and why we use it](#10-tech-stack)
11. [The dataset plan](#11-the-dataset-plan)
12. [Repo layout, team roles, timeline](#12-repo-layout-team-roles-timeline)
13. [Feasibility](#13-feasibility)
14. [Viability](#14-viability)
15. [Honest limitations and risks](#15-honest-limitations-and-risks)
16. [Similar products and projects](#16-similar-products-and-projects)
17. [Demo video plan](#17-demo-video-plan)
18. [Questions judges will ask (with answers)](#18-questions-judges-will-ask)
19. [Glossary](#19-glossary)

---

## 1. Overview

**Problem:** Organisations (banks, governments, companies) connect offices and users through **IPsec VPNs**. A VPN is only as safe as its settings. A weak setting can quietly make the VPN crackable. Checking those settings today means an expert manually reading raw network packets in a tool like Wireshark, which is slow and needs rare skills.

**Our solution:** A software platform that:

1. **Looks at network traffic** (a saved capture file, or live traffic).
2. **Figures out how the VPN is configured** (which encryption, which mode, which key exchange, and so on), even though most of it is hidden.
3. **Uses AI** for the parts that are hidden and can only be guessed from patterns.
4. **Grades the security** (score out of 100, list of weaknesses, risk matrix).
5. **Produces reports** (one for executives, one for engineers) and a **dashboard**.

**The one-line pitch:**
*"Point it at VPN traffic, and it tells you how safe that VPN is, without decrypting a single byte of user data."*

**Why it is clever:** we never break the encryption. We look at the parts that are visible, and at *patterns* (packet sizes, timing) that leak information even when everything is encrypted.

---

## 2. Basics from absolute zero

### 2.1 What is a network packet?
When you send anything over the internet (a message, a video frame), it is chopped into small chunks called **packets**. Each packet is like a **parcel** with:

- a **label on the outside** (the *header*: who sent it, who receives it), and
- **contents inside** (the *payload*: the actual data).

### 2.2 What is encryption?
Encryption scrambles the contents so only someone with the right **key** can read them.
Think of a **locked box**: anyone can see the box moving around, but only the key holder can open it.

### 2.3 What is a VPN?
A **Virtual Private Network** creates a **secure tunnel** across an untrusted network (like the internet). Everything going through the tunnel is encrypted.

**Analogy:** You want to send secret documents between two offices. Instead of sending open envelopes, you put them in a **locked steel box**, put a shipping label on the box, and send it by courier. The courier (the internet) sees the label and the box, but not what is inside.

### 2.4 What is IPsec?
**IPsec** (Internet Protocol Security) is one of the most widely used VPN technologies. It is used in governments, militaries, enterprises and cloud systems. It is not a single program. It is a **family of rules (protocols)** that together provide:

| Goal | Meaning | Analogy |
|---|---|---|
| **Confidentiality** | Nobody can read the data | The steel box is locked |
| **Integrity** | Nobody can change the data unnoticed | The box has a tamper seal |
| **Authentication** | You know who you are talking to | ID check at the door |

### 2.5 Why can a VPN be "insecure" even if it uses IPsec?
Because IPsec has **many settings**, and some are weak or outdated. Using IPsec does not automatically mean you are safe.

**Analogy:** Buying a safe does not help if you set the combination to 0000, or buy a model with a known flaw. IPsec is the safe. The settings are the combination and the model.

Examples of bad settings: an old encryption algorithm (3DES), a weak key-exchange strength (DH group 2), no forward secrecy, keys that live too long. Section 3 explains each.

**That is the entire reason this project exists: a tool that reads the "settings" of a VPN from its traffic and says "this is strong" or "this is weak, and here is why".**

---

## 3. IPsec explained piece by piece

Think of setting up an IPsec VPN as **two people arranging a secret courier service**:

1. First they meet and agree on rules and secret keys (**IKE**).
2. Then they send the actual secret parcels (**ESP**).

### 3.1 IKE (Internet Key Exchange): "the negotiation meeting"
- Two devices talk first to **agree on which algorithms to use** and to **create shared secret keys** safely.
- Runs on **UDP ports 500 and 4500**.
- Two versions: **IKEv1** (old, clunkier, has some risky modes) and **IKEv2** (newer, cleaner).
- **Important for us:** the first part of the negotiation is **not encrypted**, so we can read what the two sides agreed on.

**IKEv2 steps:**

| Step | What happens | Visible to us? |
|---|---|---|
| `IKE_SA_INIT` | Offers and picks algorithms, does the key exchange | **Yes (cleartext)** |
| `IKE_AUTH` | Proves identity, sets up the first ESP tunnel | No (encrypted) |
| `CREATE_CHILD_SA` | Creates or renews a tunnel later (rekey) | No (encrypted), but we can see its *size* |
| `INFORMATIONAL` | Housekeeping (keepalives, delete tunnel) | No (encrypted) |

**IKEv1** works in two phases. Phase 1 has **Main Mode** (6 messages, more private) or **Aggressive Mode** (3 messages, faster but leaks identity info and enables offline password cracking when a pre-shared key is used). Phase 2 is called **Quick Mode**.

### 3.2 SA (Security Association): "the agreed contract"
An **SA** is the set of agreed rules and keys for one direction of secure communication: which cipher, which keys, how long it is valid.

- **IKE SA**: the contract for the negotiation channel itself.
- **Child SA / IPsec SA**: the contract for the actual data tunnel (ESP).
- Each SA is identified by a number called the **SPI** (Security Parameter Index). Think of it as the **contract number** printed on every parcel.

### 3.3 ESP (Encapsulating Security Payload): "the locked box"
- This is the protocol that carries the **actual user data**, encrypted and authenticated.
- It is **IP protocol number 50**.
- Every ESP packet has this layout:

```
+--------+--------+------+----------------------------------+------+
|  SPI   |  Seq   |  IV  |  ENCRYPTED: data + padding +     | ICV  |
| 4 byte | 4 byte |      |  pad-length + next-header        |      |
+--------+--------+------+----------------------------------+------+
  visible  visible                   hidden                    visible
                                                              (but random-looking)
```

| Field | Meaning | Analogy |
|---|---|---|
| **SPI** | Which contract (SA) this packet belongs to | Contract number on the box |
| **Seq** (sequence number) | Counts 1, 2, 3, ... for each packet | Serial number on each parcel |
| **IV** | Random-looking starter value for the cipher | Fresh salt so identical messages look different |
| **Encrypted part** | Real data plus padding | The locked contents |
| **ICV** (Integrity Check Value) | A tag proving the packet was not tampered with | Tamper-evident seal |

### 3.4 AH (Authentication Header): "the seal without the lock"
- **IP protocol 51.**
- Provides integrity and authentication but **no encryption**. Everything is readable, just tamper-proof.
- Rarely used today, so it is **optional** in the problem statement.

### 3.5 Tunnel mode vs Transport mode

| | **Tunnel mode** | **Transport mode** |
|---|---|---|
| What is protected | The **entire original packet** (header and data) | Only the **data**; the original header stays |
| New outer header? | Yes, a new outer IP header is added | No, original header is reused |
| Typical use | **Site-to-site** VPN (office to office via gateways) | **Host-to-host** (one server to another) |
| Analogy | Put the whole parcel, label included, inside a bigger box with a new label | Keep the original label, lock only the contents |

```
Original:        [IP hdr][ data ]

Transport mode:  [IP hdr][ESP hdr][ encrypted: data ][ESP trailer+ICV]

Tunnel mode:     [NEW IP hdr][ESP hdr][ encrypted: [IP hdr][ data ] ][ESP trailer+ICV]
```

### 3.6 Encryption algorithms (the "lock type")

| Algorithm | What it is | Security |
|---|---|---|
| **3DES** | Very old, 64-bit blocks | **Weak** (Sweet32 attack) |
| **AES-128** | Modern, 128-bit key | Strong |
| **AES-256** | Modern, 256-bit key | Stronger, and the government-grade choice |
| **AES-CBC + HMAC** | AES encryption in *CBC mode*, plus a **separate** integrity check (HMAC-SHA1/256/384/512) | Good if configured well; two components |
| **AES-GCM** | AES with encryption **and** integrity built in (an *AEAD* cipher) | Modern, fast, preferred |

Why CBC vs GCM matters for us: they produce **different packet-size patterns**, and that is how we tell them apart (Section 7.7).

### 3.7 Diffie-Hellman (DH) and DH groups: "creating a secret in public"
- **The problem:** two devices need a shared secret key but can only talk over a network anyone can watch.
- **DH solves it:** each side does some math with public numbers, and both end up with the same secret. An eavesdropper watching everything cannot compute it.
- **DH group** = the size/type of the math. Bigger and better groups are harder to break.

| Group | Meaning | Status |
|---|---|---|
| 1 (768-bit), 2 (1024-bit), 5 (1536-bit) | Old modular groups | **Weak / broken-class (Logjam)** |
| 14 (2048-bit) | Modern minimum | OK |
| 19/20/21 (ECP 256/384/521), 31 (Curve25519) | Elliptic curves | Strong |

### 3.8 PFS (Perfect Forward Secrecy): "a new key every time"
- **Without PFS:** all tunnels derive keys from one long-term secret. If that secret leaks one day, an attacker who recorded years of traffic can decrypt **all of it**.
- **With PFS:** each new tunnel does a **fresh DH exchange**. Leaking one key exposes only that one session.
- **Analogy:** Without PFS, one master key opens every past diary. With PFS, each diary has its own key that was thrown away.

### 3.9 SA lifetime and rekeying
- Keys should not be used forever. After some **time** or **amount of data**, the tunnel is **rekeyed** (a new SA with new keys and a new SPI).
- Too-long lifetimes mean more data is protected by one key, and a stolen key exposes more.

### 3.10 Replay protection
- An attacker might record a valid packet and **resend it later** ("replay"). The **sequence number** lets the receiver reject duplicates.
- **ESN** (Extended Sequence Numbers) uses 64-bit counters so the counter does not wrap around quickly.
- The sequence number is visible in ESP, so we can check that it counts up properly. Whether the receiver truly *enforces* it needs an active test in our lab (Section 7.10).

### 3.11 Authentication methods
- **PSK (Pre-Shared Key):** both sides know a password. Simple, but weak passwords can be cracked offline, especially with IKEv1 Aggressive Mode.
- **Certificates / public keys:** stronger, and harder to manage.

### 3.12 NAT-T (NAT Traversal)
When a device is behind a home/office router (NAT), ESP gets wrapped inside UDP port 4500 so it can pass through. We must handle this in the parser.

### 3.13 Metadata exposure
Even when data is encrypted, **metadata** (data about the data) is visible: who talks to whom, when, how much, packet sizes, timing. Attackers and analysts can learn a lot from that. Measuring how much leaks is one of the tasks.

---

## 4. The problem statement, decoded

| Original wording | Plain English |
|---|---|
| **(a) VPN Testbed Generation** | Build a mini lab that can create IPsec VPNs with many different settings, and generate all kinds of traffic through them. |
| **(b) Traffic Capture** | Record the packets flowing through those VPNs into files (Wireshark/tcpdump). This becomes our dataset. |
| **(c) AI-Based Protocol Identification** | Given a capture, automatically work out: IKE version, tunnel/transport mode, encryption and authentication algorithm, key exchange, SA details, and *what type of traffic* is hidden inside. |
| **(d) Security Assessment** | Check the strength of all those settings against best-practice standards. |
| **(e) Outputs** | Security score, traffic analysis, metadata inference, executive report, technical report, risk score, threat matrix, AI confidence score. |

**Deliverables and where each comes from:**

| Deliverable | Our component |
|---|---|
| Working software prototype | Whole pipeline (Sections 6 and 7) |
| AI classification engine | The ML models plus rules engine (Sections 7.7 to 7.9, 8) |
| Interactive dashboard | Streamlit or React dashboard |
| Security assessment report | PDF reports (exec and technical) |
| Demonstration video | Demo plan (Section 17) |
| Technical documentation | This file, expanded, plus code docs and API docs |
| Dataset used for training/testing | Our generated pcaps and feature CSV (Section 11) |

---

## 5. The core idea: what we can see vs what we cannot

This is **the most important idea in the whole project.** Understand this table and everything else follows.

We do **not** decrypt user data. But different settings are exposed differently:

| What we want to know | Can we read it directly? | How we get it |
|---|---|---|
| IKE version | **Yes** | Written in the IKE header |
| Offered and chosen IKE encryption/hash algorithms | **Yes** | IKE_SA_INIT is cleartext |
| DH group | **Yes** | In the key-exchange payload |
| IKEv1 Aggressive Mode | **Yes** | Exchange type field |
| ESP sequence numbers (for replay checks) | **Yes** | Cleartext in every ESP packet |
| SPI values, endpoints, timing, sizes | **Yes** | Packet headers (this is the metadata) |
| Authentication method and identities (IKEv2) | **No** | Encrypted inside IKE_AUTH |
| **ESP cipher and integrity algorithm** | **No, must infer** | Packet-length patterns |
| **Tunnel vs transport mode** | **No, must infer** | Size and endpoint patterns |
| **PFS on/off** | **No, must infer** | Size of the rekey exchange |
| **Rekey interval (lifetime)** | **No, must infer** | Watch when a new SPI appears |
| **Traffic type inside (VoIP, video, web...)** | **No, must infer** | Packet size and timing patterns with ML |

**So the system has two engines:**

- **Deterministic engine (rules):** reads what is openly written. Always correct. Confidence 100%.
- **Statistical engine (AI):** guesses what is hidden using patterns. Correct *most of the time*, and always reports how sure it is.

**Why this split matters for the pitch:** honesty. Saying "we read this" versus "we infer this with 93% confidence" is more credible than claiming AI magically knows everything.

---

## 6. The whole system at a glance

```
              OFFLINE (we do this to build the AI)
 ┌────────────────────────────────────────────────────────────┐
 │  Config matrix ──► Testbed (strongSwan VPNs) ──► Traffic   │
 │        │                                        generators │
 │        │                                            │      │
 │  Ground-truth labels                          tcpdump/pcap │
 │        └────────────────────┬───────────────────────┘      │
 │                             ▼                              │
 │                  Parser ► Features ► dataset.csv           │
 │                             ▼                              │
 │                Train ► Validate ► Calibrate ► models/      │
 └────────────────────────────────────────────────────────────┘

              ONLINE (what the analyst uses)
 ┌────────────────────────────────────────────────────────────┐
 │   Dashboard: upload .pcap (or choose live capture)         │
 │                             ▼                              │
 │            FastAPI backend creates an analysis job         │
 │                             ▼                              │
 │  1. Parse packets (IKE / ESP / AH)                         │
 │  2. Group into sessions (which packets belong together)    │
 │  3. Extract features (numbers describing the traffic)      │
 │  4a. RULES engine: read cleartext facts                    │
 │  4b. AI engine: infer hidden facts + confidence            │
 │  5. Merge into one "Session Profile" (JSON)                │
 │  6. Assessment engine: findings, score, threat matrix      │
 │  7. Reports (PDF) + dashboard charts                       │
 └────────────────────────────────────────────────────────────┘
```

---

## 7. Stage-by-stage: how each part works

### 7.1 The testbed (the VPN lab)

**Goal:** create real IPsec VPNs with many different settings, on demand, automatically.

**How:**
- Use **strongSwan** (a popular open-source IPsec software) inside **Docker containers** or Linux **network namespaces** (both are ways of making several "virtual computers" on one laptop).
- Typical topology:

```
[Host A] ── [Gateway 1] ══ IPsec tunnel over "internet" ══ [Gateway 2] ── [Host B]
```

- A Python script fills a **template** (Jinja2) with parameter combinations and writes the strongSwan config files.
- Settings we vary (from the problem statement):

| Setting | Values |
|---|---|
| IKE version | IKEv1, IKEv2 |
| Mode | Tunnel, Transport |
| Cipher | AES-128-CBC+HMAC, AES-256-CBC+HMAC, AES-128-GCM, AES-256-GCM |
| DH group | 1024-bit (weak), 2048-bit, P-256 or Curve25519 |
| PFS | On, Off |
| IP version | IPv4, IPv6 |

**Bonus (ground truth for free):** since we build the VPN, we *know* the true settings. Commands like `swanctl --list-sas` and `ip xfrm state` print the truth. Those become the **labels** that teach and test the AI.

### 7.2 Traffic generation

We push different kinds of traffic *through* each tunnel:

| Traffic | Tool | What it looks like on the wire |
|---|---|---|
| VoIP | SIPp / ffmpeg RTP | Small packets, steady every ~20 ms |
| Video streaming | ffmpeg / VLC | Large packets, bursty, mostly one direction |
| Web browsing | curl / headless Chromium | Bursty request then response |
| Email | swaks + local mail server | Short conversation, then attachment burst |
| ICMP (ping) | ping | Tiny, regular |
| Bulk transfer | iperf3 | Max-size packets, constant stream |
| WhatsApp-like | Jitsi/WebRTC as a stand-in (real WhatsApp is hard to automate) | Mix of chat and call patterns |

**Add realism with `tc netem`:** deliberately add delay, jitter and packet loss so the AI does not learn only "perfect lab conditions".

### 7.3 Traffic capture

- `tcpdump` (or `tshark`) records packets into **`.pcap`** files ("packet capture").
- We capture on the **outer** side, which is what a real analyst would see (encrypted ESP and IKE).
- Each capture is saved together with a small JSON file containing the ground-truth settings.
- Required content: IKE negotiation, ESP packets, optional AH, normal traffic.

### 7.4 The parser

**Job:** turn raw bytes into understandable records.

- Tool: **Scapy** (a Python library that can read and build packets), cross-checked against **tshark**.
- It recognises packets by:

| Clue | Meaning |
|---|---|
| UDP port 500 / 4500 | IKE (port 4500 may also carry NAT-T ESP) |
| IP protocol 50 | ESP |
| IP protocol 51 | AH |

- For **IKE** it extracts version, exchange type, the list of offered transforms, and the chosen one. Numeric codes from the official IANA tables are translated into names (for example, DH code 14 becomes "modp2048").
- For **ESP** it reads only what is visible: SPI, sequence number, packet length, timestamp.

### 7.5 Session grouping

A capture is a mixed pile of packets. We sort them into meaningful bundles:

- **IKE packets** are grouped by their SPI pair, giving one *IKE SA*.
- **ESP packets** are grouped by (source, destination, SPI, direction), giving one *Child SA direction*.
- We link them by timing: an ESP flow that starts right after an IKE exchange belongs to that IKE SA.

### 7.6 Feature extraction

**Feature** = a number that describes something about the traffic. AI models cannot read raw packets, but they can read tables of numbers.

Examples of features per flow:

| Feature group | Examples |
|---|---|
| Size | Mean, min, max, standard deviation of packet length; histogram of sizes |
| Timing | Average and variation of gap between packets (inter-arrival time), burstiness |
| Direction | Ratio of bytes going up vs down |
| ESP-specific | Length remainder patterns (Section 7.7), sequence-number gaps |
| Session | Duration, packet count, number of rekeys |

### 7.7 Inferring the ESP cipher (the neat trick)

This is the most "smart" part, so here is the logic in plain words.

- **CBC ciphers** work on fixed **16-byte blocks**. The encrypted part must be padded to a multiple of 16. So **every packet length in a flow lands on the same remainder** when divided by 16.
- **GCM** does not need block alignment (only 4-byte alignment). So packet lengths land on **several different remainders**.

Formula for the ESP packet length (measured from the SPI onward):

```
CBC:  length = 8 (SPI+Seq) + 16 (IV) + N×16 (encrypted) + ICV
      → length mod 16 = (8 + ICV) mod 16
```

That remainder also reveals the **integrity algorithm** (the ICV size):

| Integrity algorithm | ICV size | Remainder (length mod 16) |
|---|---|---|
| HMAC-SHA1-96 | 12 bytes | 4 |
| HMAC-SHA256-128 | 16 bytes | 8 |
| HMAC-SHA384-192 | 24 bytes | 0 |
| HMAC-SHA512-256 | 32 bytes | 8 |

Observations:
- **One remainder only** for the whole flow means a **CBC + HMAC** pattern.
- **Several remainders** means **AEAD (GCM)**.
- SHA-256 and SHA-512 collide (both remainder 8), so extra clues (minimum packet size) decide, and the tool reports lower confidence when unsure.
- If the traffic has **only one packet size** (like a constant ping), only one remainder appears and it looks like CBC. The tool must say "low confidence" in that case. This is why our training data needs **varied packet sizes**.

### 7.8 Inferring tunnel vs transport, PFS, rekey, lifetime

| Fact | How we infer it | Certainty |
|---|---|---|
| **Tunnel vs transport** | Tunnel mode wraps an extra inner IP header (+20 bytes for IPv4, +40 for IPv6), so minimum sizes differ. Also, are endpoints gateways serving many flows, or single hosts? | Medium (ML model, reported with probability) |
| **PFS** | A rekey (`CREATE_CHILD_SA`) that includes a fresh DH exchange is noticeably **bigger** than one that does not. | Medium |
| **Rekey / lifetime** | When a **new SPI** appears between the same endpoints and sequence numbers restart, that is a rekey. Time and bytes between rekeys give the observed lifetime. | High (pure logic) |
| **Replay protection** | Check sequence numbers strictly increase (passive). To prove the receiver *enforces* it, our lab replays a captured packet and checks whether it is dropped (active test). | Passive: observed; Lab: proven |

### 7.9 Inferring the traffic type

Different applications have different "rhythms", even when encrypted:

| Traffic | Rhythm |
|---|---|
| VoIP | Small, evenly spaced packets (about every 20 ms) both ways |
| Video | Big packets, bursts, mostly one way |
| Web | Short request, larger response, pauses |
| Email | Short chat, one big burst for attachments |
| ICMP | Tiny packets, regular spacing |
| Bulk download | Steady stream of maximum-size packets |

A classifier model learns these rhythms from the features in 7.6.

### 7.10 Merging into the Session Profile

Every finding, from rules or AI, goes into one JSON object with a note about **how it was found** and **how sure we are**:

```json
{
  "ike_version": {"value": "IKEv2",         "source": "parsed",   "confidence": 1.00},
  "dh_group":    {"value": "modp1024",      "source": "parsed",   "confidence": 1.00},
  "esp_cipher":  {"value": "AES-CBC+HMAC",  "source": "ml",       "confidence": 0.93},
  "mode":        {"value": "tunnel",        "source": "ml",       "confidence": 0.81},
  "pfs":         {"value": false,           "source": "inferred", "confidence": 0.70},
  "rekey_secs":  {"value": 3600,            "source": "logic",    "confidence": 0.95},
  "traffic":     {"value": "VoIP",          "source": "ml",       "confidence": 0.96}
}
```

This JSON is the **contract** between team members: whoever builds the AI outputs it, whoever builds scoring and the dashboard consumes it.

### 7.11 Assessment engine

A **rules table** (a YAML file) compares the profile to best practice:

| If we see... | Finding | Severity |
|---|---|---|
| DH group 1, 2 or 5 | Weak key exchange (Logjam-class) | High |
| 3DES | Sweet32 vulnerability | High |
| IKEv1 Aggressive Mode with PSK | Offline password cracking possible | Critical |
| No PFS | Past traffic exposed if key leaks | Medium |
| Lifetime very long | Too much data under one key | Low to Medium |
| No sequence number progression / no ESN on high volume | Replay or wraparound risk | Medium |
| Lots of metadata visible (clear size/time patterns identifying VoIP, etc.) | Traffic analysis exposure | Low to Medium |

Standards behind the rules:
- **NIST SP 800-77 Rev.1** (guide to IPsec VPNs)
- **RFC 8221** (approved ESP/AH algorithms) and **RFC 8247** (approved IKEv2 algorithms)
- **CNSA** (US national-security crypto guidance) for the strictest profile

### 7.12 Reports and dashboard

- **Executive report (1 page):** overall score, top 3 risks, plain-language fixes, no jargon.
- **Technical report:** every finding with evidence (packet numbers, measured values, rekey timeline), the exact config change to fix it, and the confidence of each conclusion.
- **Dashboard:** upload a pcap, watch the analysis, see gauges, tables, a threat matrix heatmap, traffic-type breakdown, and download reports.

---

## 8. The AI part explained simply

### 8.1 What "machine learning" means here
We do not write rules for every pattern. We **show the computer many labelled examples** and it learns the pattern itself.

> "Here are 500 recordings of AES-GCM tunnels and 500 of AES-CBC tunnels. Learn what makes them different."

### 8.2 Vocabulary

| Term | Meaning |
|---|---|
| **Feature** | A number describing the traffic (for example, average packet size) |
| **Label** | The correct answer (for example, "AES-GCM"), taken from our lab's ground truth |
| **Training** | The model studies labelled examples |
| **Testing** | We check it on examples it has never seen |
| **Accuracy** | Fraction of correct answers |
| **Confusion matrix** | Table showing which classes get mixed up |
| **Overfitting** | Model memorises training data and fails on new data |

### 8.3 Which models

| Task | Model | Why |
|---|---|---|
| ESP cipher and integrity | Random Forest or LightGBM | Small, fast and accurate on tabular features |
| Tunnel vs transport | Same family | Same reason |
| Traffic type | Random Forest / LightGBM baseline; optional 1D-CNN or LSTM on packet sequences | Start simple, upgrade only if needed |

Tree-based models (Random Forest, LightGBM) are the sensible default: they train in seconds on a laptop, need little data, and can be explained.

### 8.4 Explainability (SHAP)
For each prediction we can show **why**: "Classified as VoIP mainly because packet-size variance is very low and the gap between packets is almost exactly 20 ms." Judges and analysts trust a system that explains itself.

### 8.5 The AI Confidence Score
- A raw model probability is often over-confident. We **calibrate** it (isotonic or Platt scaling), so that "0.9" really means right about 90% of the time.
- Parsed facts get confidence 1.0.
- The **overall confidence** shown in the report combines the per-field confidences, and is dragged down by the weakest important field.

### 8.6 Critical rule: avoid data leakage
If packets from the *same capture session* appear in both training and testing, the model just recognises the session and reports fake 99% accuracy.

**Fix:** split by **session or configuration** (whole captures go to either train or test). Also test on captures with different network conditions and different traffic-generator tools.

---

## 9. Scoring

There are two related but different numbers.

| | Security Score | Risk Score |
|---|---|---|
| Meaning | How good is this VPN | How dangerous is the situation |
| Direction | **High is good** (0 to 100) | **High is bad** |
| Formula | Start at 100, subtract penalties | Likelihood × Impact per threat |

### 9.1 Security score

```
Score = 100 − Σ (severity_weight × confidence_of_finding)      (never below 0)
```

| Severity | Weight |
|---|---|
| Critical | 30 |
| High | 20 |
| Medium | 10 |
| Low | 5 |

**Worked example.** A VPN with: DH group 2 (High, parsed, conf 1.0), no PFS (Medium, inferred, conf 0.7), 24-hour lifetime (Low, conf 0.95):

```
Penalty = 20×1.0 + 10×0.7 + 5×0.95 = 20 + 7 + 4.75 = 31.75
Score   = 100 − 31.75 ≈ 68 / 100
```

Bands:

| Score | Grade |
|---|---|
| 90 to 100 | Strong |
| 75 to 89 | Acceptable |
| 50 to 74 | Weak |
| Below 50 | Critical |

Findings also roll up into categories (Cryptographic strength, Key exchange, Configuration compliance, Metadata exposure) so the dashboard can draw a radar chart.

### 9.2 Risk score and threat matrix
Each threat gets **Likelihood (1 to 5)** and **Impact (1 to 5)**. Risk = L × I (1 to 25).

| Threat | Triggered by | Example L | Example I | Risk |
|---|---|---|---|---|
| Offline PSK cracking | IKEv1 Aggressive + PSK | 4 | 5 | 20 |
| Cryptographic downgrade / weak DH | DH group ≤ 5 | 3 | 5 | 15 |
| Retrospective decryption | No PFS | 2 | 5 | 10 |
| Replay | No enforced replay window | 2 | 3 | 6 |
| Traffic analysis | Clear size/timing patterns | 4 | 2 | 8 |

Drawn as a 5×5 heat grid (green to red), this is the **threat matrix**.

---

## 10. Tech stack

| Layer | Tool | What it is (plain words) | Why we chose it |
|---|---|---|---|
| VPN lab | **strongSwan** (and optionally Libreswan) | Free, real-world IPsec software | Scriptable, uses the real Linux kernel IPsec |
| Virtual machines | **Docker / Docker Compose** or Linux network namespaces | Lightweight virtual computers | Whole lab starts with one command |
| Config generation | **Python + Jinja2** | Fill-in-the-blanks templates | One template creates hundreds of configs |
| Traffic tools | **iperf3, SIPp, ffmpeg, curl, swaks, ping, Jitsi** | Programs that create each traffic type | Covers all required traffic types |
| Network realism | **tc netem** | Adds fake delay/loss | Prevents "lab-perfect" overfitting |
| Capture | **tcpdump / tshark (Wireshark CLI)** | Records packets | Standard, scriptable |
| Parsing | **Scapy** (plus tshark for cross-check) | Python packet toolkit | Full control over IKE/ESP fields |
| Flow features | **NFStream, pandas, NumPy** | Flow statistics and data tables | Saves time on standard features |
| ML | **scikit-learn, LightGBM / XGBoost** (optional **PyTorch**) | Machine-learning libraries | Fast, accurate, explainable |
| Explainability | **SHAP** | Shows why a prediction happened | Trust and credibility |
| Confidence calibration | **scikit-learn CalibratedClassifierCV** | Makes probabilities honest | Real confidence score |
| Rules | **Python + YAML** | Editable list of security checks | Non-programmers can update rules |
| Backend | **FastAPI** | Python web-API framework | Quick to build, auto-generated API docs |
| Database | **SQLite** (PostgreSQL if scaling) | Stores jobs and results | Zero setup |
| Dashboard | **Streamlit** (fast) or **React + Tailwind + Plotly** (polished) | Web UI | Pick one, don't do both |
| Reports | **Jinja2 + WeasyPrint** | Turns HTML templates into PDFs | Nice, controllable PDFs |
| Testing | **pytest** | Automated tests | Proves parser accuracy per field |
| Packaging | **Docker Compose** | One-command deployment | Judges can run it easily |

**Streamlit vs React:** if the team is mostly Python and time is short, use **Streamlit**. If someone is strong in frontend and you want the UI to stand out, use **React + FastAPI**.

---

## 11. The dataset plan

**Configuration matrix (full grid):**
2 IKE versions × 2 modes × 4 ciphers × 3 DH groups × 2 PFS options × 2 IP versions = **192 configurations**.

**Practical plan:**
- Pick roughly **60 to 100 configurations** that cover every option at least a few times.
- For each, run **6 traffic types**, **2 to 3 repeats**, each **60 to 120 seconds**.
- Result: about **700 to 1500 captures**, generated automatically (an overnight job).
- Every capture ships with a ground-truth JSON.

**Dataset deliverable contains:**
1. Raw `.pcap` files
2. Ground-truth labels
3. Extracted features (`dataset.csv`)
4. A `README` explaining the fields and how it was made

**Optional extra:** public datasets such as ISCXVPN2016 or VNAT can pre-train or benchmark the *traffic-type* classifier, but they are not IPsec-specific, so our own dataset is the main one.

---

## 12. Repo layout, team roles, timeline

### 12.1 Layout

```
ipsec-analyzer/
├── testbed/                # docker-compose, templates, matrix generator, traffic scripts
├── capture/                # run_experiment.sh (tunnel up → traffic → capture → labels)
├── analyzer/
│   ├── parser/             # ike.py, esp.py, ah.py
│   ├── sessions.py         # group packets into SAs and flows
│   ├── features.py         # sizes, timing, length remainders
│   ├── rules.py            # cleartext fact extraction
│   ├── models/             # training scripts + saved models
│   ├── profile.py          # merge into Session Profile JSON
│   └── assess/             # scoring.py, findings.yaml, threat_matrix.py
├── api/main.py             # FastAPI
├── dashboard/              # Streamlit or React
├── reports/templates/      # exec + technical templates
├── data/                   # pcaps, labels, dataset.csv
├── notebooks/              # experiments
└── tests/
```

### 12.2 Team split (4 people)

| Person | Owns |
|---|---|
| 1. Systems / testbed | strongSwan lab, traffic generation, capture automation |
| 2. Parsing and features | Scapy parser, session grouping, feature extraction, tests |
| 3. ML | Models, calibration, SHAP, evaluation |
| 4. Assessment, API, UI | Rules engine, scoring, FastAPI, dashboard, reports |



## 13. Feasibility

*Question answered: "Can this actually be built with the time, skills and resources we have?"*

### 13.1 Technical feasibility: **High**
- Every component already exists as free, mature open-source software: strongSwan, Scapy, scikit-learn, FastAPI.
- The AI needed is standard tabular machine learning, not exotic research.
- The deterministic part (IKE parsing) is a solved, standards-defined problem.
- Nothing requires breaking encryption or special hardware.

### 13.2 Data feasibility: **High**
- We **generate our own labelled data**: the lab knows the true settings, so labelling is automatic and error-free.
- Volume is achievable on a laptop or a modest server in hours.

### 13.3 Resource feasibility: **High**
| Resource | Need | Cost |
|---|---|---|
| Software | All open source | ₹0 |
| Hardware | A laptop with 16 GB RAM (8 GB workable) or a small VM | Existing |
| Skills | Python, basic networking, basic ML | Learnable in the timeline |

### 13.4 Schedule feasibility: **Medium to High**
Achievable in about 4 weeks with 3 to 4 people **if** we keep scope disciplined. The main schedule danger is over-building extras (blockchain, live eBPF capture) before the core works.

### 13.5 Risks to feasibility and how we handle them

| Risk | Impact | Mitigation |
|---|---|---|
| Tunnel/transport inference is not accurate | Medium | Use several features, report probability, be honest, validate in lab |
| Only one packet size in a flow makes cipher inference ambiguous | Medium | Vary payload sizes in training data; output low confidence instead of guessing |
| WhatsApp traffic hard to automate | Low | Use WebRTC/Jitsi stand-in and document the substitution |
| Lab data does not match real networks | Medium | Add delay/jitter/loss with netem; test on unseen tools and conditions; use public datasets for sanity checks |
| Team time shortage | Medium | Build end-to-end first; cut optional features first |

---

## 14. Viability

*Question answered: "If built, would it be useful, adoptable and sustainable in the real world?"*

### 14.1 Who needs it
| User | Need |
|---|---|
| National agencies and CERTs (for example NTRO, CERT-In) | Assess VPN posture of critical infrastructure without touching user data |
| Enterprise security teams and SOCs | Continuous VPN configuration auditing |
| Auditors and consultants | Fast, evidence-based compliance reports |
| Telecom and cloud providers | Check customer or gateway VPN health at scale |
| Students and researchers | Learn and benchmark IPsec behaviour |

### 14.2 Why it beats the status quo
| Today | With our tool |
|---|---|
| Manual Wireshark analysis by scarce experts | Automatic, minutes, non-experts can use it |
| Config review needs device access and admin credentials | **Passive:** works from captured traffic alone |
| Reports written by hand | Auto-generated executive and technical reports |
| Yes/no compliance checks | Scored, explained, with confidence levels |
| No "testssl.sh / ssh-audit"-style tool exists for IPsec | Fills that gap |

### 14.3 Privacy and legal viability
- **Never decrypts user payload.** It uses only headers, cleartext negotiation and side-channel statistics.
- Passive, read-only analysis: no interference with the network.
- The design is privacy-respecting by construction, which helps adoption.

### 14.4 Scalability
- The analysis pipeline is stateless per capture: easy to parallelise across workers.
- Flow-level features are cheap to compute; the models are small and fast.
- Can move from single-pcap uploads to continuous monitoring with rolling capture windows.

### 14.5 Extensibility (future roadmap)
- Support other VPNs: WireGuard, OpenVPN, TLS-based VPNs.
- Multi-vendor validation: strongSwan, Libreswan, Cisco, Windows, macOS.
- Deep-learning sequence models for better traffic classification.
- SIEM/SOC connectors (Syslog, CEF, STIX).
- Post-quantum readiness checks (is a quantum-safe key exchange in use?).
- Auto-remediation: generate the corrected config.

### 14.6 Sustainability
- Standards-based rules live in an editable YAML file: as NIST/IETF guidance changes, update rules without retraining.
- Open-source stack means no licence lock-in.
- Deployment: single Docker Compose command on-premises or in a private cloud, which suits sensitive government environments.

### 14.7 Honest limits to viability
- Inference of hidden fields is probabilistic, so the tool assists analysts; it does not replace a config audit when device access is available.
- Accuracy on real networks must be validated beyond the lab. State this openly.

---

## 15. Honest limitations and risks

Saying these yourself **before** judges do is a strength.

1. **Hidden fields are inferred, not proven.** Every AI output carries a confidence value.
2. **Mid-stream captures.** If the capture starts after the IKE negotiation, we lose cleartext facts and must rely on ESP inference only. The tool degrades gracefully and lowers confidence.
3. **Ambiguous cases.** SHA-256 vs SHA-512 share a length remainder. Constant-size traffic hides the cipher pattern.
4. **Lab vs real world.** Real networks have more noise, different devices, different vendor defaults. Mitigation: netem, multiple implementations (roadmap), honest reporting.
5. **Replay protection cannot be fully proven passively.** We show "sequence numbers observed" from captures and "enforced" from our active lab test.
6. **Accuracy numbers are earned, not assumed.** Publish real test results on unseen sessions. Do not quote numbers you have not measured.

---

## 16. Similar products and projects

| Name | What it is | Relevance |
|---|---|---|
| **CipherLens** (GitHub: Avi007-debug/CipherLens) | A public project for this exact problem statement (SIH 2026, PS 26160, NTRO). Uses strongSwan/Libreswan Docker lab, Scapy IKE parser, LightGBM ESP classifier with SHAP, NIST-based scoring, FastAPI + React | Closest match. Study its structure, then differentiate. Its accuracy claims are self-reported. Its roadmap lists unfinished ideas (CNN model, live capture, multi-vendor validation) |
| **Suricata IKE parser** | Intrusion-detection engine that can log IKE details | Useful for cross-checking your IKE parsing |
| **ike-scan** | Tool that probes and fingerprints IKE servers, tests Aggressive Mode | Validate your IKE findings |
| **Wireshark / tshark** | Standard packet analyser with IKE/ESP dissectors | Ground truth for parser testing |
| **Scapy** | Python packet library with IKEv2 support | Parser building block |
| **NFStream / CICFlowMeter** | Flow feature extractors | Standard flow statistics |
| **Cisco Encrypted Traffic Analytics** | Commercial product classifying encrypted flows by metadata | Proves the concept is industry-real |
| **ISCXVPN2016, VNAT** | Public VPN traffic datasets (not IPsec-specific) | Optional pre-training and benchmarking for the traffic classifier |

**Gap we fill:** there is no widely known open tool that *audits an IPsec deployment from a capture and produces a scored, explained report*, the way `testssl.sh` does for TLS or `ssh-audit` does for SSH.

**How to stand out from similar work:** rigorous evaluation (session-level splits, unseen conditions), honest confidence handling, both IKEv1 and IKEv2, IPv6, transport and tunnel coverage, clean reports, and a dataset that is truly reproducible.



---

## 18. Questions judges will ask

**Q: Do you break the encryption?**
No. We never decrypt user data. We read cleartext negotiation fields and analyse side-channel statistics (packet sizes and timing).

**Q: How can you know the cipher if it is encrypted?**
The negotiation of the ESP cipher is hidden, but the *shape* of the packets is not. CBC pads to 16-byte blocks and GCM does not, so the packet-length remainders differ. We turn that into features and let a model decide, reporting a confidence value.

**Q: How accurate is it?**
Report the measured numbers from your own test set, split by session and configuration. Mention the known ambiguous cases (for example SHA-256 vs SHA-512, constant-size traffic).

**Q: Why AI when rules could do it?**
Rules handle everything openly readable (100% certain). AI is only used where the answer is hidden and depends on statistical patterns, like the cipher and the traffic type.

**Q: What about real-world traffic, not your lab?**
We add network impairment, test on unseen conditions and tools, and are transparent that real-world validation across vendors is the next step.

**Q: What if the capture misses the IKE handshake?**
The tool falls back to ESP-only inference and lowers the confidence scores.

**Q: How is the score justified?**
It is anchored to NIST SP 800-77 Rev.1 and IETF RFCs 8221/8247, with transparent severity weights that anyone can inspect and adjust in a YAML file.

**Q: Is it privacy-safe?**
Yes. It is passive, and it uses no user payload.

**Q: What makes it different from Wireshark?**
Wireshark shows packets and needs an expert to interpret them. We interpret automatically, infer the hidden settings, score the result and write the report.

---

## 19. Glossary

| Term | Simple meaning |
|---|---|
| **AEAD** | A cipher that encrypts and checks integrity in one step (AES-GCM is one) |
| **AES** | The standard modern encryption algorithm |
| **AH** | IPsec header giving integrity but no encryption |
| **Aggressive Mode** | Faster but riskier IKEv1 negotiation |
| **CBC** | A cipher mode that works in 16-byte blocks |
| **Child SA** | The contract (SA) for the actual data tunnel |
| **Confidence score** | How sure the system is about a conclusion |
| **DH (Diffie-Hellman)** | Method to create a shared secret over an open network |
| **DH group** | The strength/type of DH math |
| **ESN** | 64-bit extended sequence numbers |
| **ESP** | IPsec protocol carrying encrypted data |
| **Feature** | A number describing traffic, used by AI |
| **Flow** | Packets sharing the same endpoints, protocol and ports |
| **GCM** | A cipher mode combining encryption and integrity |
| **HMAC** | A keyed hash used to check integrity |
| **ICV** | Integrity Check Value: the tamper-seal tag on a packet |
| **IKE** | Protocol that negotiates IPsec and creates keys |
| **IKE SA** | The contract for the negotiation channel |
| **IPsec** | A suite of protocols that secures IP traffic |
| **IV** | Initialisation vector: fresh starter value for a cipher |
| **Label** | The correct answer used to train/test AI |
| **Metadata** | Data about the data (sizes, timing, endpoints) |
| **NAT-T** | Wrapping ESP in UDP 4500 to cross routers doing NAT |
| **Packet** | A small chunk of network data |
| **pcap** | File format storing captured packets |
| **PFS** | Perfect Forward Secrecy: fresh keys per session |
| **PSK** | Pre-shared key: a shared password for authentication |
| **Rekey** | Replacing keys/SA with new ones |
| **Replay attack** | Re-sending a recorded valid packet |
| **SA** | Security Association: the agreed rules and keys |
| **SHAP** | Method that explains why an AI made a prediction |
| **SPI** | Number identifying which SA a packet belongs to |
| **Sweet32** | Attack against 64-bit block ciphers like 3DES |
| **Threat matrix** | Grid of threats by likelihood and impact |
| **Transport mode** | IPsec protecting only the data, keeping the original header |
| **Tunnel mode** | IPsec protecting the entire original packet inside a new one |
| **Zero-decryption analysis** | Analysing traffic without decrypting the user data |

---
