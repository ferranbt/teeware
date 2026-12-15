# Teeware

Rust crates for Trusted Execution Environments.

| Crate | What it is |
|---|---|
| `tss-client` | A TPM 2.0 client: the commands an attestation needs, over a transport |
| `tss-client-gcp` | What is specific to Google Compute Engine's vTPM |
| `tsm-configfs` | TDX quotes from the Linux kernel (`/sys/kernel/config/tsm`) |
| `dcap` | Parses and verifies Intel TDX quotes |
| `pcs-client` | Fetches what Intel publishes to verify quotes against |
| `tss-serde`, `tss-serde-derive` | The TPM's wire encoding |

## Testing

```bash
cargo test
```

This needs no TEE: the tests replay what a real Confidential VM (TDX) answered, from the
`testdata` of each crate. (`pcs-client`'s tests fetch from Intel.)

To run the tests against a real TEE run:

```bash
cd terraform && terraform init
terraform apply -var project=... -var allowed_cidr="$(curl -4 -s ifconfig.me)/32"
export TEEWARE_TEE="$(terraform output -raw host)"
cd .. && cargo test
```
