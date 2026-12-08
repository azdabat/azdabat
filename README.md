# Ala Dabat

**Senior Threat Detection Specialist** · Purple Team · Detection-as-Code · United Kingdom

<!-- [Claude wrote this intro - rewrite it in your own voice] -->
Over a decade in security: email threat analysis at Mimecast, Proofpoint and Cofense, then MDR and purple teaming on Microsoft Sentinel and Defender XDR. I build behavioural KQL detections and prove them against recorded attacker telemetry.

## The Minimum Truth Detection Framework

> Start with the minimum truth required for the attack to exist.
> Everything else is reinforcement - not dependency.
> If the baseline truth is not met, the attack is not real.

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

- **[MTDF-Detection-Tests](https://github.com/azdabat/MTDF-Detection-Tests)** - every rule is tested on each change against recorded Empire, Covenant and OTRF attacks, on an Azure Data Explorer engine in CI. Known blind spots are documented, not hidden. The pipeline also generates each tested rule as a Microsoft Sentinel analytics rule.
- **[MTDF-Novel-Threats](https://github.com/azdabat/MTDF-Novel-Threats)** - emerging tradecraft (currently Node.js runtime abuse) emulated in my lab, captured as raw telemetry, and turned into tested detections.

<!-- [Claude wrote this example - check it reads like you] -->
**A principle, proved:** *noise is scored down, never excluded.* An earlier version of my LOLBin ingress rule suppressed any download with "ccmcache" or ".local" in its command line, so an attacker could hide by adding those strings to the URL. The rewrite scores on the parent process and the destination instead, and the [evasion tests](https://github.com/azdabat/MTDF-Detection-Tests/tree/main/detections/command_and_control/lolbin_ingress_transfer) prove it.

## Research

- [SilverFox / ValleyRAT: detecting abused signed drivers (BYOVD)](https://github.com/azdabat/Novel-Tradecraft-Research-Emerging-Attack-Ecosystems/blob/main/SilverFox-BYOVD-Vs-Polymorphic-Malware-README.md)
- [Ghost Pixels: purple-team steganography playbook](https://github.com/azdabat/Minimum-Truth-Detection-Framework-ADX-Validated-Composite-Rules/blob/main/Threat%20Hunting%20And%20R%26D%20Docs/ghost_pixels_purple_team_stego_playbook.md)
- [Threat hunting vs detection engineering: when to hunt, when to engineer](https://github.com/azdabat/Minimum-Truth-Detection-Framework-ADX-Validated-Composite-Rules/blob/main/Threat-Hunting-Vs-Detection-Engineering.md)
- [All research write-ups](https://github.com/azdabat/Minimum-Truth-Detection-Framework-ADX-Validated-Composite-Rules/tree/main/Threat%20Hunting%20And%20R%26D%20Docs)

## How this work is built

<!-- [Claude wrote this section - keep it only if every line is true] -->
The detection logic and the framework are mine. I use AI to help scaffold rules and documentation; nothing counts until it passes tests against recorded attack telemetry. All telemetry comes from my own lab or public datasets, never from employer or client environments.

---

azdabat193@gmail.com · [github.com/azdabat](https://github.com/azdabat)
