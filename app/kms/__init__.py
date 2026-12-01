"""Paari v4.2 - managed KMS/HSM signing adapters (non-vendor).

`simulated_hsm` is a process-local, in-memory HSM that implements the
provider-neutral ``KmsHsmClient`` protocol from ``app.signing_backends``. It
exists so the *entire* managed-signing acceptance programme (key creation,
rotated signing, tamper detection, revocation, historical verification,
cross-tenant isolation, and fail-closed unavailability) can be exercised
against the real ``security`` workflow WITHOUT a cloud account or a physical
HSM.

It is explicitly labelled ``simulated`` and must never be presented as
provider certification or as production key protection. A real AWS KMS /
CloudHSM, Azure Managed HSM, or GCP KMS integration ships as its own adapter
implementing the same ``KmsHsmClient`` contract.
"""
