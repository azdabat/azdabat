<div align="center"> 

```
███╗   ███╗██╗███╗   ██╗██╗███╗   ███╗██╗   ██╗███╗   ███╗
████╗ ████║██║████╗  ██║██║████╗ ████║██║   ██║████╗ ████║
██╔████╔██║██║██╔██╗ ██║██║██╔████╔██║██║   ██║██╔████╔██║
██║╚██╔╝██║██║██║╚██╗██║██║██║╚██╔╝██║██║   ██║██║╚██╔╝██║
██║ ╚═╝ ██║██║██║ ╚████║██║██║ ╚═╝ ██║╚██████╔╝██║ ╚═╝ ██║
╚═╝     ╚═╝╚═╝╚═╝  ╚═══╝╚═╝╚═╝     ╚═╝ ╚═════╝ ╚═╝     ╚═╝
████████╗██████╗ ██╗   ██╗████████╗██╗  ██╗
╚══██╔══╝██╔══██╗██║   ██║╚══██╔══╝██║  ██║
   ██║   ██████╔╝██║   ██║   ██║   ███████║
   ██║   ██╔══██╗██║   ██║   ██║   ██╔══██║
   ██║   ██║  ██║╚██████╔╝   ██║   ██║  ██║
   ╚═╝   ╚═╝  ╚═╝ ╚═════╝    ╚═╝   ╚═╝  ╚═╝
```

**Ala Dabat** · Senior Threat Detection Specialist · Purple Team · Detection-as-Code · United Kingdom

</div>

I have spent many years in the industry: started with email and firewall security for a small company (Kerio Technologies) and then moved into email threat analysis at Mimecast, Proofpoint and Cofense (static and dynamic Mamlware analysis and Malware strain categorization was central to the role), then MDR and purple teaming on Microsoft Sentinel and Defender XDR. I build behavioural KQL detections and prove them against recorded attacker telemetry.

# Minimum Truth Detection Framework

<div align="center">

### Behavioural detection-as-code for Microsoft Defender XDR &amp; Sentinel

**ADX-validated composite KQL · Cousin-Technique doctrine · full MITRE ATT&CK + ATLAS coverage**

## ▶ &nbsp; [Open the Live Detection Coverage Matrix](https://azdabat.github.io/Minimum-Truth-Detection-Framework-ADX-Validated-Composite-Rules/MITRE-MATRIX.html) &nbsp; ◀

*Interactive board — 14 attack-vector domains · 90+ behavioural-composite baseline primaries · every primary mapped to its full cousin substrate family*

![Microsoft](https://img.shields.io/badge/Microsoft-Defender_XDR_%7C_Sentinel-0078D4)
![KQL](https://img.shields.io/badge/KQL-ADX_Validated-238636)
![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK_%2B_ATLAS-da3633)
![Doctrine](https://img.shields.io/badge/Doctrine-Cousin_Technique-7B2FBE)
![License](https://img.shields.io/badge/License-CC_BY--NC--SA_4.0-8b949e)

</div>

## The Minimum Truth Detection Framework

**The Minimum truth framework came about through trial and error. I refused to consider myself a true threat detection specialist if I didn't understand the mechanics of true behavioural detection, as reactive KQL relied on gruelling static IOC's and did not give me the internalisation I needed when it came to truly understanding behavioural detection. The Minimum Truth Framework cam from the complete reductive reasoning I needed to internalized Threat Detection Engineering & behavioural detection. The framework became rule agnostic, and allowed me to breath a sigh of relief knowing that the scaffolding would itself carry the detection logic and that the syntax became the filler rather than the driver. This suited my own way of thinking & the reliance on detection logic, while syntax like KQL suddenly became less scary. I realised that detection behavioural detection rules anchored to the minimum truth and attacK needed to meet to be "real" is re-enforced by additional behavioural signatuees, both malicious and legenimtate administrative or application activity, and the outcome was determined by probabalistic scoring. The Hunter Directives were included to ensure analysts understood what they were seeing and what they should do next. In production these can either be an asset for core detection rules, or simply remain part of the Threat Hunting rule pack. Either way they are demomstrated in each rule, but they do not have to be a must have.  That would be determined by the organization as will the detection engineering playbooks**  

> **Start with the minimum truth required for the attack to exist.**
>
> Everything else is reinforcement - not dependency.
>
> If the baseline truth is not met, the attack is not real.

```mermaid
flowchart LR
    T["Minimum truth<br/>the event the attack cannot avoid"] --> R["Reinforcement<br/>context that raises confidence"]
    R --> S["Scoring<br/>convergence sets severity"]
    S --> H["Hunter Directive<br/>why it fired, where to pivot"]
```

The whole idea in four lines - the anchor of my WMI fileless-execution rule (T1546.003):

```kql
DeviceImageLoadEvents
| where InitiatingProcessFileName =~ "scrcons.exe"
| where FileName in~ ("vbscript.dll", "jscript.dll", "scrobj.dll")
// No child process. No command line. No file on disk. The substrate is the signal.
```

Everything else in the rule - egress from the same process, rarity, a non-system DLL path - only adds score.

- **Minimum truth is necessary, but never sufficient.** So we never alert on truth alone.
- **Reinforcement improves fidelity and reduces noise.** It never defines the attack.
- **Noise is scored down, never excluded.** Noise suppression must never create blind spots.
- **Rarity decides how fast we respond, not whether we respond.**
- **Correlation is not sophistication. Correlation is dependency.** Use it only when the attack cannot exist without it.
- **The detection rule is the sensor. The incident is the narrative.**

If I cannot explain the hunt in 60 seconds, it is too complex.

Full framework and candidate rules: **[Minimum Truth Detection Framework](https://github.com/azdabat/Minimum-Truth-Detection-Framework-ADX-Validated-Composite-Rules)**

## Proof

[![detection-tests](https://github.com/azdabat/MTDF-Detection-Tests/actions/workflows/detection-tests.yml/badge.svg)](https://github.com/azdabat/MTDF-Detection-Tests/actions/workflows/detection-tests.yml)
[![threat-tests](https://github.com/azdabat/MTDF-Novel-Threats/actions/workflows/threat-tests.yml/badge.svg)](https://github.com/azdabat/MTDF-Novel-Threats/actions/workflows/threat-tests.yml)

| 12 | 26 | 5 | 12 |
|:---:|:---:|:---:|:---:|
| detections in CI | tests passing on recorded attacks | blind spots documented | Sentinel analytics rules, generated by the pipeline |

- **[MTDF-Detection-Tests](https://github.com/azdabat/MTDF-Detection-Tests)** - every rule is tested on each change against recorded Empire, Covenant and OTRF attacks, on an Azure Data Explorer engine in CI. Known blind spots are documented, not hidden. The pipeline also generates each tested rule as a Microsoft Sentinel analytics rule.
- **[MTDF-Novel-Threats](https://github.com/azdabat/MTDF-Novel-Threats)** - emerging tradecraft (currently Node.js runtime abuse) emulated in my lab, captured as raw telemetry, and turned into tested detections.

**A principle, proved:** *noise is scored down, never excluded.* An earlier version of my LOLBin ingress rule suppressed any download with "ccmcache" or ".local" in its command line, so an attacker could hide by adding those strings to the URL. The rewrite scores on the parent process and the destination instead, and the [evasion tests](https://github.com/azdabat/MTDF-Detection-Tests/tree/main/detections/command_and_control/lolbin_ingress_transfer) prove it.

## Research

- [SilverFox / ValleyRAT: detecting abused signed drivers (BYOVD)](https://github.com/azdabat/Novel-Tradecraft-Research-Emerging-Attack-Ecosystems/blob/main/SilverFox-BYOVD-Vs-Polymorphic-Malware-README.md)
- [Ghost Pixels: purple-team steganography playbook](https://github.com/azdabat/Minimum-Truth-Detection-Framework-ADX-Validated-Composite-Rules/blob/main/Threat%20Hunting%20And%20R%26D%20Docs/ghost_pixels_purple_team_stego_playbook.md)
- [Threat hunting vs detection engineering: when to hunt, when to engineer](https://github.com/azdabat/Minimum-Truth-Detection-Framework-ADX-Validated-Composite-Rules/blob/main/Threat-Hunting-Vs-Detection-Engineering.md)
- [All research write-ups](https://github.com/azdabat/Minimum-Truth-Detection-Framework-ADX-Validated-Composite-Rules/tree/main/Threat%20Hunting%20And%20R%26D%20Docs)

## How this work is built

The detection logic and the framework are mine. I use AI to help scaffold rules and documentation; nothing counts until it passes tests against recorded attack telemetry. All telemetry comes from my own lab or public datasets, never from employer or client environments.

---

azdabat193@gmail.com · [github.com/azdabat](https://github.com/azdabat)
