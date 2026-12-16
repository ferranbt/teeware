# gpu-attest

Takes the evidence of the NVIDIA GPU of the machine it runs on, fetches NVIDIA's reference
manifests and revocation answers for it, verifies it, and prints what the GPU runs.

Run it on a machine whose GPU is in confidential mode, with NVIDIA's driver installed:

```bash
cargo run -p gpu-attest
```

Here one program does it all. In an application the verifier picks the nonce, the machine
with the GPU only takes the evidence, and the verifier does the rest.
