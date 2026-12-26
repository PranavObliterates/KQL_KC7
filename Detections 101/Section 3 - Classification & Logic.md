# Section 3: Classification & Logic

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

Detections are live and alerts are firing. Now what? Not every alert is a real threat, and you can't investigate them all equally. How do you know which ones are real? Which ones do you prioritize?

This is where classification comes in. Every alert falls into one of four categories:

- **True Positive** - The detection fired and the threat is real. This is what you want your detections to catch.

- **False Positive** - The detection fired, but the activity was actually authorized or harmless. A false alarm.

- **True Negative** - Normal activity happened and the detection correctly stayed silent. The system working as intended.

- **False Negative** - A real threat occurred but the detection missed it entirely. This is the worst outcome.

In many SOC environments, Tier 1 analysts act as the first line of defense. Their job is to triage alerts and determine if they are real threats. If confirmed, they escalate to Tier 2 or Tier 3 analysts for deeper investigation and remediation.

Incident Escalation

Here's your first alert: "Remote Desktop Connection from an Unusual IP." You investigate and find the account belongs to an IT system administrator. You contact them and confirm they are currently on vacation in another country and needed to fix an emergency issue remotely.

How would you classify this alert?

### Correct Answer

**False Positive**

---

## Question 2

Another alert comes in: "Unauthorized Software Installed" on several machines across the Sales department. You investigate and find that the IT department pushed a company-wide update this morning that included new software. The alert fired because the detection didn't have the update on its approved software list yet.

How do you classify this alert?

### Correct Answer

**False Positive**

---

## Question 3

This one looks different. An alert fires at 1:00 AM: "Mass Download by a Single User." The detection threshold is 50 GB within 5 minutes.

You pull the logs and see that the company's entire client credit card database was downloaded and sent to a personal cloud storage site. The account responsible belongs to a Junior Accountant.

How would you classify this alert?

### Correct Answer

**True Positive**

---

## Question 4

You've now classified several alerts as True Positives or False Positives. But notice the pattern: some detections seem to fire on real threats consistently, while others generate mostly false alarms. This difference has a name: Alert Fidelity.

Fidelity refers to how accurate and reliable an alert is.

**High Fidelity** alerts are almost always True Positives. When they fire, the threat is real. Remember the honeypot from Section 2? No legitimate user should ever touch it, so any alert it generates is almost certainly a real threat. That's high fidelity.

**Low Fidelity** alerts are broad and noisy. They fire frequently on normal work behavior, generating a high volume of False Positives. For example, an alert for "Email reported by user as phishing or spam" will fire constantly, and most reports will turn out to be harmless newsletters or marketing emails.

SOC analysts want high fidelity alerts. They save time, reduce fatigue, and make it more likely that real threats get investigated quickly.

A detection fires 50 times a day, but 49 of those are False Positives. How would you describe the fidelity of this alert?

### Correct Answer

**Low Fidelity, because the vast majority of alerts are False Positives**

---

## Question 5

Classification tells you what an alert is. But when you have dozens of alerts on your dashboard, you need to know which ones to investigate first. This is where Severity Levels come in.

Severity measures the potential impact if the alert turns out to be real:

| Severity | Potential Impact | Example |
|----------|------------------|---------|
| Low | Minimal. No immediate danger, but worth monitoring. | Employee downloading unauthorized software |
| Medium | Suspicious. Could be a precursor to an attack. | Login attempt from a new, unusual IP |
| High | Active threat. An intruder is likely inside the network. | Successful login after a password spray attack |
| Critical | Immediate crisis. Active damage or theft in progress. | Ransomware locking all company files |

But severity alone isn't enough. You also need to consider fidelity. Here's why:

Your dashboard has two alerts. You only have time to pick one right now.

**Alert 1 (High Severity / Low Fidelity):** A user is sending 10 GB of data to a cloud storage site. This alert fires 50 times a day and is almost always a False Positive.

**Alert 2 (Medium Severity / High Fidelity):** An unauthorized scanner tool is running on a guest WiFi laptop. This alert has a 99% True Positive rate.

Why might you choose to investigate Alert 2 first?

### Correct Answer

**Because Alert 2's high fidelity means the threat is almost certainly real, while Alert 1 is likely noise that will waste valuable time**

---

## Question 6

You are the only analyst on shift. Your dashboard shows three alerts. You can only investigate one immediately.

**Alert 1: Critical Severity / Low Fidelity** — A "Mass File Deletion" alert on a backup server. This often triggers during weekly maintenance (High chance of being a False Positive).

**Alert 2: High Severity / Medium Fidelity** — A "Credential Dumping" tool (used to steal passwords) was flagged on an HR laptop. This rule has a history of false positives triggered by legitimate IT admin tools.

**Alert 3: Medium Severity / High Fidelity** — An "Unauthorized Remote Access" tool was found on a developer's machine. The logs show the tool has been active for 48 hours.

Which alert should you investigate first to minimize the greatest risk to the company?

### Correct Answer

**Alert 3, because the high Dwell Time (48 hours) means the attacker has had significant time to explore, and the High Fidelity tells you the threat is real**

---

## Question 7

Now that you know how to classify and prioritize alerts, let's look at the logic behind them. Detection logic is the set of instructions that tells the system exactly what behavior should trigger an alert.

Here is an example of a behavioral detection written in KQL (Kusto Query Language, used in tools like Microsoft Sentinel):

### KQL Query

```kql
ProcessEvents
| where process_commandline has_any ("net user", "net group", "nltest", "whoami")
| summarize CommandCount = dcount(process_commandline) by hostname, username, bin(timestamp, 5m)
| where CommandCount >= 3
```

### Breaking It Down

- **has_any** - Looks for any of these common reconnaissance commands in the process logs.

- **summarize dcount(process_commandline)** - Counts how many unique commands were run.

- **bin(timestamp, 5m)** - Groups the activity into 5-minute windows.

- **where CommandCount >= 3** - The behavioral threshold. Running one of these commands might be normal. Running three different ones in five minutes is suspicious.

Notice how this detection doesn't look for a specific file or hash. It looks for a pattern of behavior. That's what makes it behavioral rather than signature-based.

In the KQL detection above, what is the purpose of the threshold where CommandCount >= 3?

### Correct Answer

**To reduce false positives by only alerting when multiple recon commands are run in a short window**

---