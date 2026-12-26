# Section 4: Pitfalls

## Table of Contents

- [Question 1](#question-1)
- [Question 2](#question-2)
- [Question 3](#question-3)
- [Question 4](#question-4)
- [Question 5](#question-5)
- [Question 6](#question-6)
- [Question 7](#question-7)
- [Question 8](#question-8)

---

## Question 1

Even the best SOCs struggle with detection systems. And one of the most dangerous pitfalls isn't a hacker bypassing your rules. It's your own rules working too well.

Imagine your SIEM generates 5,000 "Suspicious Login" alerts a day. 99.9% are employees forgetting their passwords. When a real attacker finally brute-forces an account, the analyst misses it because they've been mindlessly closing tickets just to keep up. Over time, this psychological phenomenon causes analysts to ignore or respond slowly to legitimate threats.

This is a direct consequence of Low Fidelity detections from Section 3. When too many alerts are false alarms, the people investigating them stop trusting the system.

What is the industry term for this pitfall?

### Correct Answer

**Alert Fatigue**

---

## Question 2

Your EDR suddenly isolates three laptops from the DevOps team, throwing a Critical alert for a "Highly Suspicious Binary."

The file has a completely unknown hash globally, high file entropy (meaning the code is packed or compressed), and lacks a valid digital signature. To the EDR, this looks exactly like advanced malware using anti-analysis techniques.

After investigating, you realize this is just a brand-new internal management tool the DevOps team compiled themselves this morning. Think back to the Pyramid of Pain: an unknown hash doesn't necessarily mean malicious.

Which of the following best explains this pitfall?

### Correct Answer

**Custom internal tools often have unknown hashes and high entropy, mimicking malware characteristics and causing False Positives**

---

## Question 3

Another common pitfall is relying on "brittle" detections. A junior analyst writes a rule to block a specific malware based on the IP address of its Command & Control (C2) server and the file hash of the payload.

The next day, the attacker uses the exact same malware script but adds an extra space to the code (changing the hash) and routes their traffic through a new proxy IP. The detection completely misses it.

Remember where hashes and IPs sit on the Pyramid of Pain?

Why did this detection fail?

### Correct Answer

**The rule relied on static IOCs like hashes and IPs, which are trivial for attackers to change**

---

## Question 4

You deploy a behavior-based detection rule: "Flag any process running from the Windows Temp folder that attempts to modify the Windows registry." You test it and the logic is flawless.

Three months later, you discover an attacker successfully executed this exact technique on 15 HR laptops without triggering a single alert. You check the SIEM and the detection rule is still active and error-free.

Data Pipeline Failed

The detection logic is correct. The SIEM is running. But something in between is broken.

What is the most likely cause of failure?

### Correct Answer

**The laptops were not forwarding endpoint execution logs (like Sysmon or EDR logs) to the SIEM**

---

## Question 5

Behavioral detections often rely on "baselining," learning what normal activity looks like so they can alert on anomalies.

A company builds a baseline over 30 days, determining that database queries spike at 9:00 AM and drop to near zero at midnight. Then the IT team implements a new nightly automated backup job at 2:00 AM that moves terabytes of data. For weeks, the SOC gets Critical alerts every night at 2:00 AM, waking up the on-call analysts.

The detection logic hasn't changed, but the environment has. The baseline no longer reflects reality.

What is the term for this pitfall, where an organization's normal behavior evolves over time, rendering old baselines inaccurate?

### Correct Answer

**Baseline Drift**

---

## Question 6

A sophisticated threat actor is targeting your network. You have a detection rule for "High Volume Data Exfiltration" that fires if more than 10 GB is sent out of the network in 10 minutes.

The attacker suspects this rule exists. To bypass it, they compress 50 GB of stolen data into an encrypted archive (reducing it to 8 GB), then trickle it out in 1 GB chunks over 5 days. Each individual transfer falls well below the threshold.

This is a direct exploitation of rigid, threshold-based detection logic. The attacker doesn't disable the detection. They simply operate underneath it.

This evasion tactic, which exploits rigid thresholds by stretching an attack over a long period, is commonly referred to as what?

### Correct Answer

**Low and Slow**

---

## Question 7

Final challenge. Let's put everything together.

Your organization has deployed a behavior-based detection rule that flags any user account running more than 5 PowerShell commands within 10 minutes. In its first week, it generates 200 alerts. After investigation, 195 of them are from the IT team running routine maintenance scripts. That's a lot of alert fatigue.

Tired Analyst

Meanwhile, a threat intelligence report reveals that a known APT group is using a PowerShell-based attack that runs only 2 commands per hour to avoid triggering threshold-based detections. That's a Low and Slow approach.

Which combination of actions would best address both problems?

### Correct Answer

**Tune the rule to allowlist the IT team's known scripts and create a second detection for unusual PowerShell activity spread over longer time windows**

---

## Question 8

Congratulations, you've completed Detections 101!

Let's recap what you've learned:

**Section 1** - Detections are the digital tripwires that give defenders a lead when something suspicious happens. Frameworks like MITRE ATT&CK and the Cyber Kill Chain give us a structured way to think about where to place them, and every time we catch an attacker, we can work backward and forward to build even more coverage.

**Section 2** - Not all detections are equal. The Pyramid of Pain shows us that behavior-based detections cause attackers far more pain than static indicators like hashes and IPs. A strong defense-in-depth strategy layers host-based, network-based, and deception-based detection together, with EDR and SIEM tying it all into one picture.

**Section 3** - Knowing how to classify alerts (TP, FP, TN, FN), assess their fidelity, and weigh severity helps analysts cut through noise and focus on what matters. Detection logic, like the KQL example you read, is what makes all of this work under the hood.

**Section 4** - Even great detections have pitfalls. Alert fatigue, brittle IOC-based rules, log coverage gaps, baseline drift, and Low and Slow evasion can all undermine your defenses. The best detection engineers don't just write rules. They tune them, maintain them, and adapt them as the environment and threat landscape evolve.

The most important takeaway: detection engineering is not a one-time task. It's an ongoing practice. The attackers will keep evolving, and so must you.

Type COMPLETE to finish the module.

### Input

`COMPLETE`

### Correct Answer

**`COMPLETE`**

---