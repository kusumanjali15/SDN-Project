# Session analysis (experiment, policy=ml, 30 sessions)

## Detection (first attack packet at victim -> controller decision)

| Attack | Variant | Detected | Median (s) | P90 (s) | Attack span, median (s) | Rule (first decision) |
| --- | --- | --- | --- | --- | --- | --- |
| port_scan | scan_T2_top100 | 3/3 | 2.82 | 3.07 | 2.80 | ML: flow RF P(attack)=1.00, 3 positives in 10s |
| port_scan | scan_T3_1024 | 2/2 | 1.28 | 1.33 | 0.04 | ML: flow RF P(attack)=1.00, 3 positives in 10s |
| port_scan | scan_T4_1024 | 1/1 | 1.25 | 1.25 | 0.05 | ML: flow RF P(attack)=0.60, 3 positives in 10s |
| slow_scan | scan_T2_top100 | 10/10 | 2.43 | 2.53 | 2.40 | ML: flow RF P(attack)=1.00, 3 positives in 10s |
| syn_flood | syn_2000pps | 3/3 | 1.33 | 1.38 | 1.33 | ML: flow RF P(attack)=1.00, 3 positives in 10s |
| syn_flood | syn_20pps | 2/2 | 1.36 | 1.42 | 1.34 | ML: flow RF P(attack)=1.00, 3 positives in 10s |
| syn_flood | syn_500pps | 1/1 | 1.37 | 1.37 | 1.37 | ML: flow RF P(attack)=0.86, 3 positives in 10s |
| **port_scan (all)** | | **6/6** | **1.86** | **2.97** | | |
| **slow_scan (all)** | | **10/10** | **2.43** | **2.53** | | |
| **syn_flood (all)** | | **6/6** | **1.35** | **1.41** | | |

## Mitigation (enforced blocks)

| Attack | Blocked | Decision -> verified, median (ms) | Attack start -> last attack pkt at victim, median (s) | Residual pkts after verified, median | Benign pps at victim before / during |
| --- | --- | --- | --- | --- | --- |
| port_scan | 6/6 | 6.73 | 14.61 | 0 | 0.52 / 1.52 |
| slow_scan | 10/10 | 6.38 | 16.35 | 0 | 1.07 / 1.25 |
| syn_flood | 6/6 | 5.69 | 1.39 | 0 | 1.21 / 1.08 |

## False isolation

- Benign-only sessions with any block decision: **0/8**
- Sessions where a non-attacker host got a block decision: **0/30**
- Of those, enforced (host actually isolated): **0**

## Alerts on non-attacker sources (false alarms, logged)

| Signature | Count | Approved for blocking |
| --- | --- | --- |
| IoT Web Interface Brute Force | 83 | no |
