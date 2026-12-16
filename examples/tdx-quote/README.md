# tdx-quote

Takes a TDX quote of the VM it runs on, fetches what Intel publishes for its platform,
verifies the quote, and prints the platform's standing and the VM's measurements.

Run it on a TDX VM, as root:

```bash
cargo run -p tdx-quote                          # a quote for a default message
cargo run -p tdx-quote -- "my nonce" ./quote    # and keep it, for verify-offline
```
