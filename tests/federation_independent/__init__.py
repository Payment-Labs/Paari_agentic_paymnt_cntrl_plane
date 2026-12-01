"""Paari v4.3 - independent institutional federation (two separate deployments).

Spawns two *independently running* Paari control planes (own process, own
SQLite database, own admin key, own KMS vault, own federation service
credential) and drives the full cross-deployment programme:

  * independent infrastructure (deployment isolation)
  * real managed KMS/HSM boundary (simulated HSM vault per deployment)
  * cross-deployment trust establishment (signed registration packages)
  * financial authority exchange (A issues, B verifies, B signs ACCEPT)
  * governed payment execution (A executes on its own provider, signs outcome)
  * dual-organization independent audit

Honesty boundary: this is an application-level independence demonstration on
one host with two processes and two databases. It proves that neither
deployment reaches into the other's database or holds the other's private
keys, but it does NOT prove independent hosting, network transport security
(mTLS), or real cloud KMS certification.
"""
from __future__ import annotations
