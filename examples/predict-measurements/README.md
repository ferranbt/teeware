# predict-measurements

Says what a VM will measure before it boots, from the unified kernel image and the disk it
boots from: the registers a verifier compares an attestation with.

```bash
cargo run -p predict-measurements -- gcp-tdx teeware.efi disk.raw
cargo run -p predict-measurements -- azure-sev-snp kernel.efi disk.raw shimx64.efi
```

The disk is an image or a device; only its partition table is read.
