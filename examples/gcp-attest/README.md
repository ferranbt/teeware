# gcp-attest

Attests the Compute Engine VM it runs on with the vTPM, verifies the attestation up to
Google's root, and prints which VM it is and its PCR values.

Run it on a Shielded or Confidential VM, as a user that can open `/dev/tpmrm0`:

```bash
cargo run -p gcp-attest
```
