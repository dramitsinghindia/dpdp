# India: CERT-In Directions of 28 April 2022 under section 70B(6) of the IT Act, 2000

Pack code: `cert_in` · Jurisdiction: IN · Regulator: Indian Computer Emergency Response Team (CERT-In) · Last checked against sources: **2026-12-17**

!!! note "Generated"
    This page is generated from `dpdp/regimes/cert_in.json` by `scripts/gen_docs.py`. Edit the pack, not this page.

## People the rules require

| Role code | Role | Reference |
| --- | --- | --- |
| `cert_in_poc` | Point of contact for CERT-In | Direction (iii) |

## Controls

| Control | Reference | Evidence activity | How often |
| --- | --- | --- | --- |
| ICT systems synchronised to NIC or NPL NTP servers, or a source traceable to them | Direction (i) | `ntp_check` | every 1 months (suggested) |
| Logs of all ICT systems enabled and kept for a rolling 180 days, producible to CERT-In | Direction (iv) | `log_retention_check` | every 3 months (suggested) |
| CERT-In point of contact designated and its details kept current with CERT-In | Direction (iii) | `poc_confirmed` | every 12 months (suggested) |

## Incident types (Annexure I)

1. Targeted scanning or probing of critical networks or systems
2. Compromise of critical systems or information
3. Unauthorised access to IT systems or data
4. Defacement or intrusion into a website, or insertion of malicious code or links
5. Malicious code attacks (virus, worm, trojan, bots, spyware, ransomware, cryptominers)
6. Attacks on servers (database, mail, DNS) and network devices (routers)
7. Identity theft, spoofing and phishing
8. Denial of service (DoS) and distributed denial of service (DDoS)
9. Attacks on critical infrastructure, SCADA, operational technology and wireless networks
10. Attacks on applications such as e-governance and e-commerce
11. Data breach
12. Data leak
13. Attacks on Internet of Things devices and associated systems, networks, software and servers
14. Attacks or incidents affecting digital payment systems
15. Attacks through malicious mobile apps
16. Fake mobile apps
17. Unauthorised access to social media accounts
18. Attacks or malicious or suspicious activities affecting cloud computing systems, servers, software or applications
19. Attacks or malicious or suspicious activities affecting systems related to big data, blockchain, virtual assets, virtual asset exchanges, custodian wallets, robotics, 3D and 4D printing, additive manufacturing and drones
20. Attacks or malicious or suspicious activities affecting systems related to artificial intelligence and machine learning

Log retention floor: **180 days**.

Service providers of data centres, VPS, cloud and VPN services, and virtual asset service providers, have extra 5-year record-keeping duties under directions (v) to (vii); those records live in your customer systems, not here.

## Breach and incident duties

| Recipient | Duty | Reference | Due | When |
| --- | --- | --- | --- | --- |
| `cert_in` | Report the cyber incident to CERT-In within 6 hours of noticing it (send what you know; add details later) | Direction (ii), Annexure I | 6 hours | annexure i incident |

## Sources

- <https://www.cert-in.org.in>
- CERT-In Directions No. 20(3)/2022-CERT-In dated 28 April 2022, and CERT-In FAQs of 18 May 2022
- <https://www.internetsociety.org/wp-content/uploads/2022/06/IIB-India-CERT-In-Directions-2022.pdf>
