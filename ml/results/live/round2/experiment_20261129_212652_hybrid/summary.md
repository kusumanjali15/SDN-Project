# Session analysis (experiment, policy=hybrid, 30 sessions)

## Detection (first attack packet at victim -> controller decision)

| Attack | Variant | Detected | Median (s) | P90 (s) | Attack span, median (s) | Rule (first decision) |
| --- | --- | --- | --- | --- | --- | --- |
| icmp_flood | icmp_100pps | 2/2 | 0.32 | 0.41 | 0.33 | IoT Device ICMP Flood - VLAN2 |
| icmp_flood | icmp_2000pps | 2/2 | 0.32 | 0.33 | 0.33 | IoT Device ICMP Flood - VLAN2 |
| icmp_flood | icmp_20pps | 1/1 | 0.84 | 0.84 | 0.86 | IoT Device ICMP Flood - VLAN2 |
| icmp_flood | icmp_500pps | 1/1 | 0.25 | 0.25 | 0.26 | IoT Device ICMP Flood - VLAN2 |
| port_scan | scan_T2_top100 | 2/2 | 2.17 | 2.31 | 2.00 | ML: flow RF P(attack)=0.99, 3 positives in 10s |
| port_scan | scan_T3_1024 | 2/2 | 0.25 | 0.32 | 0.10 | TCP SYN Flood Attack |
| port_scan | scan_T4_1024 | 2/2 | 0.94 | 1.30 | 0.64 | TCP SYN Flood Attack |
| slow_scan | scan_T2_top100 | 6/6 | 2.46 | 3.11 | 2.19 | ML: flow RF P(attack)=0.99, 3 positives in 10s |
| syn_flood | syn_2000pps | 3/3 | 0.39 | 0.45 | 0.41 | TCP SYN Flood Attack |
| syn_flood | syn_20pps | 2/2 | 1.48 | 1.52 | 1.48 | ML: flow RF P(attack)=1.00, 3 positives in 10s |
| syn_flood | syn_500pps | 1/1 | 0.29 | 0.29 | 0.30 | TCP SYN Flood Attack |
| **icmp_flood (all)** | | **6/6** | **0.32** | **0.64** | | |
| **port_scan (all)** | | **6/6** | **0.94** | **2.17** | | |
| **slow_scan (all)** | | **6/6** | **2.46** | **3.11** | | |
| **syn_flood (all)** | | **6/6** | **0.43** | **1.48** | | |

## Mitigation (enforced blocks)

| Attack | Blocked | Decision -> verified, median (ms) | Attack start -> last attack pkt at victim, median (s) | Residual pkts after verified, median | Benign pps at victim before / during |
| --- | --- | --- | --- | --- | --- |
| icmp_flood | 6/6 | 20.79 | 0.46 | 0 | 1.51 / 1.83 |
| port_scan | 6/6 | 20.05 | 14.05 | 0 | 1.72 / 1.53 |
| slow_scan | 6/6 | 15.50 | 16.49 | 0 | 1.77 / 1.10 |
| syn_flood | 6/6 | 27.26 | 0.58 | 0 | 0.76 / 0.96 |

## False isolation

- Benign-only sessions with any block decision: **0/6**
- Sessions where a non-attacker host got a block decision: **0/30**
- Of those, enforced (host actually isolated): **0**

## Alerts on non-attacker sources (false alarms, logged)

| Signature | Count | Approved for blocking |
| --- | --- | --- |
| IoT Web Interface Brute Force | 79 | no |
