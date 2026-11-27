# handover-key

A one-time helper. It holds no data: one Actions secret and a workflow that hands that secret out wrapped
(RSA-OAEP, 3072-bit) for a public key the owner supplies, so only the computer with the matching private key
can use it. Only the owner can start the workflow.

```sh
pip install cryptography
python seal.py keygen
gh workflow run wrap.yml -R juw12/handover-key -f public_key='<the line keygen printed>'
gh run watch -R juw12/handover-key
gh run download -R juw12/handover-key -n wrapped-key
```

Safe to delete once the handover is finished.
