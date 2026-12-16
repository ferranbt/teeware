# verify-offline

Verifies a TDX quote from files: no TEE and no network. It checks the quote against what
Intel published when it was taken, and prints what it is for and the VM's measurements.

The folder is one that `tdx-quote` wrote:

```bash
cargo run -p verify-offline -- ./quote
```
