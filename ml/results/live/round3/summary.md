# Session analysis (experiment, policy=hybrid, 26 sessions)

## Detection (first attack packet at victim -> controller decision)

| Attack | Variant | Detected | Median (s) | P90 (s) | Attack span, median (s) | Rule (first decision) |
| --- | --- | --- | --- | --- | --- | --- |
| port_scan_alt | connscan_fast_1024 | 5/5 | 0.17 | 0.39 | 0.18 | TCP SYN Flood Attack |
| port_scan_alt | connscan_fast_200 | 1/1 | 0.21 | 0.21 | 0.09 | TCP SYN Flood Attack |
| slow_scan_alt | connscan_slow_200 | 6/6 | 2.77 | 3.15 | 2.54 | ML: flow RF P(attack)=0.79, 3 positives on 3 ports towards 10.0.1.3 in 10s |
| syn_flood_alt | nping_syn_1000pps | 4/4 | 0.32 | 0.50 | 0.34 | TCP SYN Flood Attack |
| syn_flood_alt | pyraw_syn_500pps | 2/2 | 0.21 | 0.30 | 0.23 | MQTT Connection Flood |
| **port_scan_alt (all)** | | **6/6** | **0.19** | **0.39** | | |
| **slow_scan_alt (all)** | | **6/6** | **2.77** | **3.15** | | |
| **syn_flood_alt (all)** | | **6/6** | **0.24** | **0.49** | | |

## Mitigation (enforced blocks)

| Attack | Blocked | Decision -> verified, median (ms) | Attack start -> last attack pkt at victim, median (s) | Residual pkts after verified, median | Benign pps at victim before / during |
| --- | --- | --- | --- | --- | --- |
| port_scan_alt | 6/6 | 19.55 | 0.29 | 0 | 1.54 / 0.00 |
| slow_scan_alt | 6/6 | 13.96 | 2.70 | 0 | 0.75 / 2.34 |
| syn_flood_alt | 6/6 | 50.43 | 0.51 | 0 | 2.56 / 1.69 |

## False isolation

- Benign-only sessions with any block decision: **0/8**
- Sessions where a non-attacker host got a block decision: **0/26**
- Of those, enforced (host actually isolated): **0**

## Alerts on non-attacker sources (false alarms, logged)

| Signature | Count | Approved for blocking |
| --- | --- | --- |
| IoT Web Interface Brute Force | 68 | no |
