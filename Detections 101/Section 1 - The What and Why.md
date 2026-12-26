# Section 1: The "What" and "Why"

## Table of Contents

- [Question 1](#question-1)
- [Question 2](#question-2)
- [Question 3](#question-3)
- [Question 4](#question-4)
- [Question 5](#question-5)
- [Question 6](#question-6)
- [Question 7](#question-7)
- [Question 8](#question-8)
- [Question 9](#question-9)
- [Question 10](#question-10)
- [Question 11](#question-11)

---

## Question 1

Welcome to Detections 101!

In this module, you will learn how security teams find and create more opportunities for themselves to catch threat actors.

You will learn:

- What detections are and why they are the backbone of modern defense
- Real-world examples of detection systems
- How we categorize different types of detections
- The pitfalls that can undermine even the best detection systems

**To continue, type `Let's get started`.**

### Input

`Let's get started`

### Correct Answer

**`Let's get started`**

---

## Question 2

When we conduct security investigation, in a SOC or in KC7, we usually start with an alert. But where do security alerts actually come from?

They don't just appear out of thin air. Behind every alert is a detection.

New alert

In its simplest form, a detection is a digital tripwire. It is the process of identifying malicious, suspicious, or unauthorized activity within an environment by monitoring for "out of the ordinary" behavior.

A detection is the logic that tells a system, "if you see this specific behavior, sound the alarm." That alarm is the security alert analysts see on their dashboard.

What is the primary job of a detection?

### Correct Answer

**To identify malicious, suspicious, or unauthorized activity**

---

## Question 3

Now you know what a detection is, but why do we write them?

Companies generate millions of lines of logs every day. A SOC analyst can't read them all. Without detections, they'd be staring at an ocean of data with no idea where to look.

Millions of Logs

A good detection cuts through the noise and gives the analyst a lead, a starting point for their investigation by flagging unusual behavior or patterns that indicate an ongoing or emerging attack.

What do detections provide to analysts in their investigation?

### Correct Answer

**A lead or starting point for their investigation**

---

## Question 4

Now that we understand what detections do, let's talk about what happens when they're missing or too slow.

Dwell Time is the amount of time an attacker remains inside a network before being detected. Our goal as defenders is to drive that number as close to zero as possible.

Imagine that a burglar breaks into your house. If you catch them in 30 seconds, they probably haven't taken anything. But what if they stay for a couple of days? They've probably moved the furniture out, found your safe, and changed the locks.

The same applies to networks. The longer an attacker goes undetected, the more damage they can do. We write detections to catch attackers faster and shrink that window.

Based on this analogy, why is reducing dwell time a critical goal for defenders?

### Correct Answer

**Because shorter dwell time means the attacker has less time to cause damage**

---

## Question 5

What happens to dwell time if there are no detections in place?

### Correct Answer

**Dwell time will increase because attackers can stay hidden for longer**

---

## Question 6

Let's put what you've learned into practice. A good detection is built around understanding what "normal" looks like so you can spot what isn't.

Employees at a New York finance company work Monday through Friday, from 9:00 AM to 5:00 PM.

Which of the following would be the most effective detection for identifying suspicious activity?

### Correct Answer

**Logons originating from non-US IP addresses between midnight and 5:00 AM**

---

## Question 7

So we've written our detections and they're catching threats. Are we done?

Not Quite

Not quite. Detections are not "set it and forget it." Attackers are constantly evolving, which means defenders must constantly refine their logic. If detections aren't updated, attackers will find ways around them and defenders are back to flying blind.

This creates a cycle:

1. Defenders identify a new attack technique and write a detection for it
2. Attackers realize they're being caught and find a way to evade that detection
3. Defenders adapt and the cycle repeats

Why do we say detections are "not static"?

### Correct Answer

**Because attackers evolve their tactics and old detection logic can become blind to new evasion methods**

---

## Question 8

So how do defenders keep up with this cycle? The industry has developed frameworks to systematically catalog how attackers operate. One of the most widely used is MITRE ATT&CK (https://attack.mitre.org/).

MITRE ATT&CK Framework

MITRE ATT&CK is a knowledge base that maps out attacker behavior across the lifecycle of an intrusion. It is built around two main concepts:

Tactics are the attacker's goals (e.g., gaining initial access, stealing credentials, or exfiltrating data).

Techniques are the specific methods used to achieve those goals (e.g., phishing, brute force, or command-line exploitation).

Think of Tactics as the "why" and Techniques as the "how." Why did the attacker do something? To steal credentials. How did they do it? By brute forcing a login page.

In the MITRE ATT&CK framework, what is the relationship between Tactics and Techniques?

### Correct Answer

**Tactics are the attacker's goals and Techniques are the methods used to achieve them**

---

## Question 9

Prior to MITRE ATT&CK, a similar framework called the Cyber Kill Chain (and what KC7 is named after). It describes the stages an attacker must go through in order to compromise an organization:

Recon → Weaponization → Delivery → Exploitation → Installation → Command & Control → Actions on Objectives

Every attack follows some version of this path. An attacker has to research their target (Recon), build their weapon (Weaponization), deliver it (Delivery), exploit a vulnerability (Exploitation), install their tools (Installation), establish a communication channel back to themselves (Command & Control), and finally achieve their objective, whether that's stealing data, deploying ransomware, or something else (Actions on Objectives).

Cyber Kill Chain

Why does this matter for detection? Because each stage is an opportunity to catch the attacker. And here's where defenders have a real advantage: every time we catch an adversary at any stage, we can work backward through the preceding phases and create detections for what they've already done, and forward for what they may have intended to do next.

For example, if you catch an attacker at Command & Control, you can investigate how they got there. What did they exploit? How was the payload delivered? Each answer becomes a new detection you can write.

[Read the original whitepaper!](https://www.lockheedmartin.com/content/dam/lockheed-martin/rms/documents/cyber/LM-White-Paper-Intel-Driven-Defense.pdf)]

What advantage do defenders gain from understanding the stages of an attack?

### Correct Answer

**They can work backward and forward from a detection to create coverage across multiple stages**

---

## Question 10

Let's apply the Tactics and Techniques concept to a real scenario.

An attacker has already gained access to a company's network. Their next goal is to steal employee passwords so they can move deeper into the environment. In MITRE ATT&CK, this goal falls under the Tactic called Credential Access.

To achieve this goal, the attacker installs a tool that extracts password hashes directly from the operating system's memory, capturing credentials for any user who has recently logged in.

Look up the Techniques listed under Credential Access at https://attack.mitre.org/tactics/TA0006/ and find the one that matches this behavior.

What is the name of this Technique?

### Correct Answer

**OS Credential Dumping**

---

## Question 11

You've covered a lot of ground. You now know what detections are, why we write them, and how frameworks like MITRE ATT&CK and the Cyber Kill Chain give defenders a structured way to think about where to catch attackers.

Next, we'll explore the different types of detections and how they work together to protect an environment.

Type DETECTIONS to continue

### Input

`DETECTIONS`

### Correct Answer

**`DETECTIONS`**

---