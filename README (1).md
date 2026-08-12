# Case 03 — Suspicious Pass-the-Hash Activity

## Objective
Investigate suspicious Pass-the-Hash activity using Splunk within a Windows Lab VM environment.

## Environment
* Windows 10 Lab VM (VirtualBox)
* Splunk Enterprise for log analysis
* EVTX-ATTACK-SAMPLES dataset used to simulate real-world attack log data

## Hypothesis
**IF**: an attacker used Pass-the-Hash, Logon Type will show `3`, Source Network Address will show `127.0.0.1`, and Authentication Package will show `NTLM`.
**THEN**: this indicates that an attacker used a tool such as Mimikatz to inject the NTLM hash locally, tricking the system into authenticating as `user03` without knowing the actual password.
**SO**: Search Splunk using `index=main EventCode=4624 Message="*Logon Type:*3*" Message="*127.0.0.1*" | table _time host Message`.

## Timeline
* Uploaded the EVTX file to Splunk
* Queried EventCode=4648, which returned no results
* Queried EventCode=4624 instead
* Queried `index=main EventCode=4624 Message="*Logon Type:*3*" Message="*127.0.0.1*" | table _time host Message`
* Built the hypothesis based on the identified evidence (Logon Type 3, Source 127.0.0.1, NTLM authentication)

## MITRE ATT&CK Mapping
| Technique | ID | Tactic |
|---|---|---|
| Pass the Hash | T1550.002 | Defense Evasion / Lateral Movement |

## Findings
* Logon Type = 3, Account Name = user03, Source Network Address = 127.0.0.1, Authentication Package = NTLM (on host MSEDGEWIN10).
* Type 3 is usually associated with logons from a different device, but here the source address is the same host.
* This indicates the use of a tool such as Mimikatz to inject the NTLM hash locally, tricking the system into authenticating as user03.

## Evidence
**Search Query**
```spl
index=main EventCode=4624 Message="*Logon Type:*3*" Message="*127.0.0.1*"
| table _time host Message
```

**Evidence 1**
* Account Name: `user03`

**Evidence 2**
* Logon Type: `3`

**Evidence 3**
* Source Network Address: `127.0.0.1`

**Evidence 4**
* Authentication Package: `NTLM`

**Evidence 5**
* Host: `MSEDGEWIN10`

*(Screenshots supporting this evidence are available in the `screenshots/` folder.)*

## IOC (Indicators of Compromise)
* Target Account: `user03`
* Suspicious Logon Pattern: Logon Type `3` combined with Source Network Address `127.0.0.1` occurring together
* Authentication Package: `NTLM`

## Detection Logic

```yaml
title: Case 3 Lateral Movement
id: d9bdcfc1-28c7-4316-bb6d-70f6327c67ad
status: experimental
description: pass the hash
author: MIRGANI AMMAR
date: 2026/06/12
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    Logon Type: 3
    Source Network Address: 127.0.0.1
  condition: selection
falsepositives:
  - The user could have logged in normally from their usual device.
  - The user could have accessed the server from their actual device on the network.
level: medium
tags:
  - attack.lateral_movement
  - attack.t1550.002
```

## Recommendations
* Restrict or disable NTLM authentication where it is not required.
* Monitor for Logon Type 3 combined with Source Network Address 127.0.0.1 as a strong indicator of local hash injection.
* Deploy the Sigma detection rule as a live alert in the SIEM to flag this pattern automatically.

## Conclusion
A Pass-the-Hash attack (T1550.002) was identified, where an attacker injected the NTLM hash of the account `user03` locally to authenticate without the actual password. This activity was classified as **Medium** severity. No evidence of further lateral movement to other hosts was observed at this stage; continuous monitoring using the deployed Sigma rule is recommended.
