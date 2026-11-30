# Session analysis (experiment, policy=ml, 26 sessions)

## Detection (first attack packet at victim -> controller decision)

| Attack | Variant | Detected | Median (s) | P90 (s) | Attack span, median (s) | Rule (first decision) |
| --- | --- | --- | --- | --- | --- | --- |
| port_scan_alt | connscan_fast_1024 | 2/2 | 1.36 | 1.37 | 0.09 | ML: flow RF P(attack)=0.67, 3 positives in 10s |
| port_scan_alt | connscan_fast_200 | 4/4 | 1.38 | 1.52 | 0.05 | ML: flow RF P(attack)=0.83, 3 positives in 10s |
| slow_scan_alt | connscan_slow_200 | 6/6 | 2.63 | 2.89 | 2.32 | ML: flow RF P(attack)=1.00, 3 positives in 10s |
| syn_flood_alt | nping_syn_1000pps | 0/2 |  |  | 26.69 | - |
| syn_flood_alt | nping_syn_100pps | 0/3 |  |  | 20.69 | - |
| syn_flood_alt | pyraw_syn_500pps | 1/1 | 1.23 | 1.23 | 1.23 | ML: flow RF P(attack)=0.98, 3 positives in 10s |
| **port_scan_alt (all)** | | **6/6** | **1.36** | **1.49** | | |
| **slow_scan_alt (all)** | | **6/6** | **2.63** | **2.89** | | |
| **syn_flood_alt (all)** | | **1/6** | **1.23** | **1.23** | | |

## Mitigation (enforced blocks)

| Attack | Blocked | Decision -> verified, median (ms) | Attack start -> last attack pkt at victim, median (s) | Residual pkts after verified, median | Benign pps at victim before / during |
| --- | --- | --- | --- | --- | --- |
| port_scan_alt | 6/6 | 13.87 | 0.18 | 0 | 3.15 / 0.00 |
| slow_scan_alt | 6/6 | 15.53 | 2.44 | 0 | 0.46 / 3.27 |
| syn_flood_alt | 1/6 | 6.08 | 1.28 | 0 | 3.08 / 2.46 |

## False isolation

- Benign-only sessions with any block decision: **3/8**
- Sessions where a non-attacker host got a block decision: **15/26** (hosts: 10.0.2.2, 10.0.2.4, 10.0.2.6, 10.0.2.8)
- Of those, enforced (host actually isolated): **15**

## Alerts on non-attacker sources (false alarms, logged)

| Signature | Count | Approved for blocking |
| --- | --- | --- |
| IoT Web Interface Brute Force | 73 | no |
