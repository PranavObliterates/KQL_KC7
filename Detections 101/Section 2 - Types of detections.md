# Section 2: Types of detections

## Table of Contents

- [Question 1](#question-1)
- [Question 2](#question-2)
- [Question 3](#question-3)
- [Question 4](#question-4)
- [Question 5](#question-5)
- [Question 6](#question-6)
- [Question 7](#question-7)

---

## Question 1

Not all detections work the same way. Some rely on known threats, while others focus on identifying suspicious behavior. Before we get into the specific types, there's an important strategy that ties them all together: defense-in-depth.

Defense-in-depth means using multiple layers of security controls across an environment. Instead of relying on a single detection method, organizations combine different approaches so that if one layer fails, others can still catch the attacker.

Think of a medieval castle. To protect the king, you wouldn't just lock the front door. You'd have a moat (network security), high walls (firewalls), guards on the ramparts (endpoint detection), and internal checkpoints (identity management). If an intruder swims across the moat, they still have to scale the wall and get past the guards.

Castle Analogy

As we go through this section, each detection type we introduce is another layer in this strategy.

Which of the following best describes defense-in-depth?

### Correct Answer

**Using multiple layers of security controls so that if one fails, others can still catch the attacker**

---

## Question 2

Back to our castle. The guards at each layer need specific information to know who is an intruder. In cybersecurity, we call these clues Indicators of Compromise (IoCs). But not all clues are equally useful.

Imagine a guard who only looks for a specific red hat. If the intruder takes off the hat, they walk right past. That's the problem with relying on simple, static identifiers.

Security researcher David Bianco created the Pyramid of Pain to rank these clues by how much "pain" it causes an attacker when we detect and block them:

Pyramid Of Pain

At the bottom are Hash Values (Trivial) and IP Addresses (Easy). A file hash is like that red hat, a unique identifier that's easy to check but just as easy for the attacker to change. An attacker can alter a file's hash by adding a single byte, or switch to a new IP in minutes.

Moving up, we have Domain Names, Network/Host Artifacts, and Tools. These take progressively more effort for attackers to replace.

At the top are TTPs (Tactics, Techniques, and Procedures). These describe how the attacker actually behaves. These are the things adversaries do that even they don't know they are doing. Changing your behavior is hard. This is where detections cause the most pain.

Reference: https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html

An attacker's malware is detected by its file hash and blocked. They recompile the code, changing the hash, and get past the detection in minutes. According to the Pyramid of Pain, why was this detection so easy to bypass?

### Correct Answer

**Because hash values sit at the bottom of the Pyramid, meaning they are trivial for attackers to change**

---

## Question 3

So if the bottom of the Pyramid is easy for attackers to evade, how do we move up?

Back to the castle: instead of telling your guards to look for a red hat, you tell them to watch for anyone who sneaks in through the sewers, heads straight for the treasury, and starts picking locks. Even if the intruder changes their outfit, their behavior gives them away.

The key is shifting from looking at what the attacker has (a specific file, IP, or domain) to looking at what the attacker does (their patterns and behaviors). This is the difference between signature-based detection (matching known patterns and identifiers) and behavior-based detection (identifying suspicious activity regardless of the specific tools used).

For example, a marketing employee's account suddenly running PowerShell commands to scan the internal network is "abnormal," regardless of whether the tools they're using have a known malicious signature. Behavior-based detection catches this because it asks "is this normal for this user?" rather than "have we seen this file before?"

This is also how defenders catch Zero-Day attacks, threats so new that no signature exists for them yet. If no one has seen the malware before, signature-based detection is blind to it. But the attacker still has to do something suspicious to achieve their goal, and that's where behavior-based detection picks it up.

Why are behavior-based detections harder for attackers to evade than signature-based detections?

### Correct Answer

**Because attackers can change their tools and indicators easily, but changing their behavior requires rethinking their entire approach**

---

## Question 4

So far we've talked about detecting threats based on what they look like and how they behave. But where do we actually look? In our castle, you need guards both inside the rooms and on the walls watching the roads.

### Host-Based Detection (Inside the castle)

This focuses on what is happening inside a specific computer or server.

- File-based: Checking file hashes or code signatures against known threats.
- Process-based: Monitoring running programs (e.g., is Word suddenly launching PowerShell?).
- Behavioral: Watching for unusual user activity, like an account accessing files it has never touched before.

### Network-Based Detection (The roads between castles)

Even if an attacker hides their files perfectly on a host, they almost always have to communicate over the network to steal data or receive commands. Network-based detection watches these communications.

- Traffic Analysis: Looking at who is talking to whom (e.g., a workstation sending data to a server in a foreign country at 3 AM).
- Protocol Analysis: Checking if the communication protocol is being used normally (e.g., is DNS traffic actually carrying hidden commands?).
- Packet Inspection: Tools like Suricata or Zeek act as digital inspectors, examining the contents of network packets for malicious payloads.

An attacker has compromised a laptop and installed a backdoor that communicates with their server using DNS requests to send stolen data. The malware has no known signature. Which detection approach is most likely to catch this?

### Correct Answer

**Network-based protocol analysis, because the DNS traffic is being used abnormally**

---

## Question 5

Beyond watching the network and the hosts, defenders can go on the offensive by planting traps. In our castle, this is like leaving a chest of fake gold in a hallway no one should be walking through. If someone opens it, you know you have an intruder.

In cybersecurity, these traps are called Deception-based detections. They involve setting up fake systems, files, or credentials designed to lure attackers into revealing their presence. Common examples include honeypots (fake servers) and honeytokens (fake credentials or files).

Honeytoken Example

For example, a honeytoken user in Active Directory might be set up with breadcrumbs designed to entice an attacker:

- The account description mentions it is a highly privileged admin account
- Credentials for the account are placed in a visible location

No legitimate user would ever access this account. So if anyone does, the alert is almost certainly a True Positive. This makes deception-based detections some of the highest fidelity alerts a SOC can have.

Refer to the D3FEND framework (MITRE's knowledge base of defensive countermeasures) for more on this technique: https://d3fend.mitre.org/technique/d3f:DecoyUserCredential/

Why are deception-based detections considered high fidelity?

### Correct Answer

**Because no legitimate user should ever interact with a decoy, so any activity is almost certainly malicious**

---

## Question 6

As an organization grows, it ends up with thousands of "guards" (security tools) across the castle. Each guard sees something different: the Network guard sees traffic, the Host guard sees files, and the Deception guard sees honeypots.

The problem? They don't talk to each other. This creates "silos" of information. To solve this, we use two powerhouse tools:

**Endpoint Detection and Response (EDR):** A high-tech security camera installed on every computer (endpoint). It records everything happening locally, from files being opened to programs running, and can take action like isolating a compromised machine from the network.

**Security Information and Event Management (SIEM):** The central command center. A SIEM collects logs and alerts from every other tool in the environment, including your EDR, network sensors, and cloud apps. It can correlate events across sources and enrich alerts with additional context like threat intelligence, user identity, and asset criticality.

For example, on its own a "failed login" on one computer might not look scary. But a SIEM can see that there were failed logins on ten computers at the same time, from the same IP, followed by a large file upload to an external site. It connects the dots to tell the full story.

One important caveat: these tools don't keep you safe on their own. An EDR collecting data that no one reviews is just an expensive hard drive. A SIEM generating thousands of alerts that no one triages is just noise. The technology only works when there are skilled analysts writing detections, tuning rules, and investigating alerts.

Why do organizations combine EDR and SIEM in their detection strategy?

### Correct Answer

**To correlate and enrich data from multiple sources, giving analysts the full picture of an attack**

---

## Question 7

You've covered the building blocks of a defense-in-depth strategy: the Pyramid of Pain and why behavior-based detections cause attackers more pain than static indicators, host-based and network-based detection layers, deception-based traps, and how EDR and SIEM tie it all together.

Next, we move beyond what detections are and look at how they are built. In the next section, you will learn how to classify alerts and how detection logic is designed to identify threats effectively.

Type ANALYZE to continue

### Input

`ANALYZE`

### Correct Answer

**`ANALYZE`**

---