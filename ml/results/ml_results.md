# ML results (InSDN -> testbed)

## Data

- InSDN used (TCP/UDP, mapped classes): {'scan': 98098, 'benign': 60306, 'flood': 54054}
- Testbed flows (TCP/UDP): {'flood': 45947, 'scan': 5380, 'benign': 1923} from 40 sessions
- Features (16): flow_duration, tot_fwd_pkts, tot_bwd_pkts, flow_pkts_s, fwd_pkts_s, bwd_pkts_s, flow_iat_mean, flow_iat_std, flow_iat_max, flow_iat_min, syn_flag, ack_flag, rst_flag, fin_flag, psh_flag, protocol

## E1 Within InSDN (70/30 stratified split)

| Model | Precision | Recall | F1 | Benign FPR | Recall flood | Recall scan |
| --- | --- | --- | --- | --- | --- | --- |
| Autoencoder only | 0.993 | 0.531 | 0.692 | 0.010 | 0.1808 | 0.7238 |
| Random forest only | 0.991 | 0.989 | 0.990 | 0.022 | 0.9823 | 0.992 |
| AE AND RF | 1.000 | 0.531 | 0.693 | 0.001 | 0.1806 | 0.7237 |

## E2 Cross-dataset: trained on InSDN, tested on testbed

| Model | Precision | Recall | F1 | Benign FPR | Recall flood | Recall scan |
| --- | --- | --- | --- | --- | --- | --- |
| Autoencoder only | 0.964 | 1.000 | 0.982 | 1.000 | 1.0 | 1.0 |
| Random forest only | 0.954 | 0.582 | 0.723 | 0.749 | 0.5385 | 0.9552 |
| AE AND RF | 0.954 | 0.582 | 0.723 | 0.749 | 0.5385 | 0.9552 |

## E2b Cross-dataset, AE threshold recalibrated on 3 benign testbed sessions

| Model | Precision | Recall | F1 | Benign FPR | Recall flood | Recall scan |
| --- | --- | --- | --- | --- | --- | --- |
| Autoencoder only | 0.000 | 0.000 | 0.000 | 0.051 | 0.0 | 0.0 |
| Random forest only | 0.958 | 0.582 | 0.724 | 0.749 | 0.5385 | 0.9552 |
| AE AND RF | 0.000 | 0.000 | 0.000 | 0.051 | 0.0 | 0.0 |

## E4 Session level, cross-dataset (E2 models)

Persistence rule r = 3 positives from one source within 10 s, applied to flow predictions.

| Variant | Model | Sessions | Attacker blocked | Median time from first attack packet to block (s) | Sessions with a benign host blocked |
| --- | --- | --- | --- | --- | --- |
| benign | RF | 10 | - | - | 8 |
| icmp_100pps | RF | 1 | 0 | - | 0 |
| icmp_2000pps | RF | 3 | 0 | - | 3 |
| icmp_20pps | RF | 4 | 0 | - | 3 |
| icmp_500pps | RF | 2 | 0 | - | 1 |
| scan_T2_top100 | RF | 3 | 3 | 3.634 | 3 |
| scan_T3_1024 | RF | 1 | 1 | 0.0 | 0 |
| scan_T4_1024 | RF | 4 | 4 | 0.075 | 4 |
| scan_T4_top100 | RF | 2 | 2 | 0.046 | 2 |
| syn_100pps | RF | 2 | 2 | 0.071 | 2 |
| syn_2000pps | RF | 2 | 2 | 0.051 | 2 |
| syn_20pps | RF | 4 | 4 | 0.485 | 4 |
| syn_500pps | RF | 2 | 2 | 0.052 | 1 |
| benign | AE AND RF | 10 | - | - | 8 |
| icmp_100pps | AE AND RF | 1 | 0 | - | 0 |
| icmp_2000pps | AE AND RF | 3 | 0 | - | 3 |
| icmp_20pps | AE AND RF | 4 | 0 | - | 3 |
| icmp_500pps | AE AND RF | 2 | 0 | - | 1 |
| scan_T2_top100 | AE AND RF | 3 | 3 | 3.634 | 3 |
| scan_T3_1024 | AE AND RF | 1 | 1 | 0.0 | 0 |
| scan_T4_1024 | AE AND RF | 4 | 4 | 0.075 | 4 |
| scan_T4_top100 | AE AND RF | 2 | 2 | 0.046 | 2 |
| syn_100pps | AE AND RF | 2 | 2 | 0.071 | 2 |
| syn_2000pps | AE AND RF | 2 | 2 | 0.051 | 2 |
| syn_20pps | AE AND RF | 4 | 4 | 0.485 | 4 |
| syn_500pps | AE AND RF | 2 | 2 | 0.052 | 1 |

## E4b Session level, cross-dataset with recalibrated AE (E2b)

Persistence rule r = 3 positives from one source within 10 s, applied to flow predictions.

| Variant | Model | Sessions | Attacker blocked | Median time from first attack packet to block (s) | Sessions with a benign host blocked |
| --- | --- | --- | --- | --- | --- |
| benign | RF | 7 | - | - | 6 |
| icmp_100pps | RF | 1 | 0 | - | 0 |
| icmp_2000pps | RF | 3 | 0 | - | 3 |
| icmp_20pps | RF | 4 | 0 | - | 3 |
| icmp_500pps | RF | 2 | 0 | - | 1 |
| scan_T2_top100 | RF | 3 | 3 | 3.634 | 3 |
| scan_T3_1024 | RF | 1 | 1 | 0.0 | 0 |
| scan_T4_1024 | RF | 4 | 4 | 0.075 | 4 |
| scan_T4_top100 | RF | 2 | 2 | 0.046 | 2 |
| syn_100pps | RF | 2 | 2 | 0.071 | 2 |
| syn_2000pps | RF | 2 | 2 | 0.051 | 2 |
| syn_20pps | RF | 4 | 4 | 0.485 | 4 |
| syn_500pps | RF | 2 | 2 | 0.052 | 1 |
| benign | AE AND RF | 7 | - | - | 0 |
| icmp_100pps | AE AND RF | 1 | 0 | - | 0 |
| icmp_2000pps | AE AND RF | 3 | 0 | - | 0 |
| icmp_20pps | AE AND RF | 4 | 0 | - | 0 |
| icmp_500pps | AE AND RF | 2 | 0 | - | 0 |
| scan_T2_top100 | AE AND RF | 3 | 0 | - | 0 |
| scan_T3_1024 | AE AND RF | 1 | 0 | - | 0 |
| scan_T4_1024 | AE AND RF | 4 | 0 | - | 0 |
| scan_T4_top100 | AE AND RF | 2 | 0 | - | 0 |
| syn_100pps | AE AND RF | 2 | 0 | - | 0 |
| syn_2000pps | AE AND RF | 2 | 0 | - | 0 |
| syn_20pps | AE AND RF | 4 | 0 | - | 0 |
| syn_500pps | AE AND RF | 2 | 0 | - | 0 |

## E5 In-domain reference: session-disjoint 5-fold CV on testbed only

| Model | Precision | Recall | F1 | Benign FPR | Recall flood | Recall scan |
| --- | --- | --- | --- | --- | --- | --- |
| Autoencoder only | 0.976 | 0.005 | 0.009 | 0.003 | 0.005 | 0.0024 |
| Random forest only | 0.999 | 0.998 | 0.998 | 0.038 | 0.9979 | 0.9981 |
| AE AND RF | 0.996 | 0.005 | 0.009 | 0.001 | 0.0049 | 0.0024 |

## E5 Session level, in-domain reference

Persistence rule r = 3 positives from one source within 10 s, applied to flow predictions.

| Variant | Model | Sessions | Attacker blocked | Median time from first attack packet to block (s) | Sessions with a benign host blocked |
| --- | --- | --- | --- | --- | --- |
| benign | RF | 10 | - | - | 0 |
| icmp_100pps | RF | 1 | 0 | - | 0 |
| icmp_2000pps | RF | 3 | 0 | - | 0 |
| icmp_20pps | RF | 4 | 0 | - | 0 |
| icmp_500pps | RF | 2 | 0 | - | 0 |
| scan_T2_top100 | RF | 3 | 3 | 1.2 | 0 |
| scan_T3_1024 | RF | 1 | 1 | 0.0 | 0 |
| scan_T4_1024 | RF | 4 | 4 | 0.0 | 0 |
| scan_T4_top100 | RF | 2 | 2 | 0.007 | 0 |
| syn_100pps | RF | 2 | 2 | 0.038 | 0 |
| syn_2000pps | RF | 2 | 2 | 0.007 | 0 |
| syn_20pps | RF | 4 | 4 | 0.154 | 0 |
| syn_500pps | RF | 2 | 2 | 0.016 | 0 |
| benign | AE AND RF | 10 | - | - | 0 |
| icmp_100pps | AE AND RF | 1 | 0 | - | 0 |
| icmp_2000pps | AE AND RF | 3 | 0 | - | 0 |
| icmp_20pps | AE AND RF | 4 | 0 | - | 0 |
| icmp_500pps | AE AND RF | 2 | 0 | - | 0 |
| scan_T2_top100 | AE AND RF | 3 | 0 | - | 0 |
| scan_T3_1024 | AE AND RF | 1 | 0 | - | 0 |
| scan_T4_1024 | AE AND RF | 4 | 0 | - | 0 |
| scan_T4_top100 | AE AND RF | 2 | 1 | 0.106 | 0 |
| syn_100pps | AE AND RF | 2 | 0 | - | 0 |
| syn_2000pps | AE AND RF | 2 | 0 | - | 0 |
| syn_20pps | AE AND RF | 4 | 0 | - | 0 |
| syn_500pps | AE AND RF | 2 | 1 | 10.91 | 0 |
