# pap_compute_worker binary

The compiled Linux x86-64 stub binary is included base64-encoded because
the upload path carries UTF-8 text only. Exact bytes are preserved.

- Size: 39,152 bytes
- SHA-256: `b51e015c75fff92e7bc6b428cc3178c8384634152961f1003ccb435f35116509`

Restore:
```bash
base64 -d pap_compute_worker.b64 > pap_compute_worker
chmod +x pap_compute_worker
sha256sum pap_compute_worker  # must match above
```

Or rebuild from source: see CMakeLists.txt in this directory.
