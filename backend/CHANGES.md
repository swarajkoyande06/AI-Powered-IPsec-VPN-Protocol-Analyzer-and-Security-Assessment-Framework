# Backend fixes

- rules.py: integrity IDs corrected (SHA2-256/384/512 = 12/13/14), added DES/3DES/NULL, CCM/GCM variants, ChaCha20, DH groups 22-32; strengths now weak/legacy/modern.
- scorer.py: weak/legacy algorithms are now penalised (previously always 100). Score = 100 - sum(weight x confidence) with Strong/Acceptable/Weak/Critical bands from the design doc. Uses the responder's selected proposal. Adds threat matrix + risk score.
- findings.py: no longer overwrites scorer findings with wrong "unknown" ones.
- ike_analyzer.py: IKEv1 + Aggressive Mode detection, NAT-T marker handling, negotiated proposal, no duplicate PFS evidence, PFS status values consistent with scorer.
- esp_analyzer.py / pcap_reader.py: shared packet_utils; ESP-in-UDP (NAT-T) now counted.
- api/analysis.py: UUID validation (glob injection), sync endpoints (no event-loop blocking), pcap magic check, 100 MB limit, absolute upload dir, logging.
- main.py: CORS for the dashboard. Added __init__.py files, tests/, requirements-dev.txt.

# Step 1: ESP features and rule-based inference

- analyzer/feature_extractor.py (was empty): groups ESP into flows (src, dst, SPI), per-flow features (length stats, 16 remainder counts, inter-arrival, sequence gaps), tunnel summary, rekey detection (likely_rekey vs possible_parallel_sa) and observed SA-lifetime estimate. flow_feature_vector() gives the flat numeric vector for ML.
- analyzer/esp_inference.py: CBC+HMAC vs AEAD from length mod 16, ICV/integrity candidates narrowed by minimum packet size. Constant-size traffic is reported as ambiguous (50/50), never guessed. Confidences are heuristics, not calibrated.
- packet_utils.py: ESP length now comes from the IP/UDP header length (ignores Ethernet padding).
- scorer.py: new INFO findings "ESP Cipher" (source: inferred) and observed rekey interval. Inferred findings carry no score penalty.
- API response gains analysis.esp_features and analysis.esp_inference.
- tests/test_esp_inference.py: 13 new tests (23 total).
