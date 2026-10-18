# pki — test PKI for the MITM eIM certificate

`make-test-pki.bat` (a wrapper that runs `make-test-pki.ps1` with
`-ExecutionPolicy Bypass`) creates, with OpenSSL 3.4 or later (3.5.9 LTS
recommended, see the README's install notes), the chain PLAN.md §4.8
describes:

| File | What it is | Who uses it |
|---|---|---|
| `ci-root.key` / `ci-root.pem` | test CI root, self-signed, P-256 (or brainpoolP256r1 with `-Curve`), 30 years; `certificatePolicies 2.23.146.1.2.1.0` critical, `keyCertSign, cRLSign`, SKI, `subjectAltName RID:2.999.1` | provisioned in the eUICC as `trustedCertificateTls` when its anchor is the CI; `lab.ini [eim] trusted_ca` for mitmproxy's check of the stub (or of the real eIM, if it chains to this CI) |
| `eim-subca.key` / `eim-subca.pem` | sub-CA under the CI, `pathlen:0` (the real CERT.EIM.TLS is issued through one) | provisioned as `trustedCertificateTls` when the anchor is the sub-CA |
| `eim-tls.key` / `eim-tls.pub.pem` | the leaf's P-256 key; the public key is what `trustedEimPkTls` pins (the script prints the uncompressed point) | nginx `ssl_certificate_key` |
| `eim-tls.pem` | CERT.EIM.TLS-like leaf issued **by the CI** (`lab.ini [front] chain = leaf`) | nginx `ssl_certificate` |
| `eim-tls-subca.pem`, `eim-mitm-chain.pem` | the same key issued **by the sub-CA**, and leaf + sub-CA in nginx's order (`chain = leaf+subca`, the default) | nginx `ssl_certificate` |
| `eim-tls-norid.pem` | with `-NoRid`: the non-conformant A/B variant whose SAN has no `registeredID` entry | the "bad_certificate" row of PLAN §4.1 |
| `eim-stub.key` / `eim-stub.pem` | a plain server leaf under the CI, SAN = eimFqdn only, like the real eIM | `tools/eim-stub.mjs`, the stand-in for the real eIM |

The leaf follows SGP.32 v1.3 Table 5 / SGP.26 v3.0.2 Table 27: `keyUsage`
critical digitalSignature; `extendedKeyUsage` critical serverAuth + clientAuth;
`subjectAltName` = one dNSName (`lab.ini [eim] fqdn`) + one registeredID
`2.999.20`; `authorityKeyIdentifier` keyid + issuer + serial; subject
`C=DE, CN=<lab.ini [eim] eim_id>`; 398 days from one day before the signing time
(`-not_before`, for eUICCs without a clock); **no** basicConstraints, **no**
certificatePolicies, **no** crlDistributionPoints; plus a subjectKeyIdentifier.
`openssl x509 -in eim-tls.pem -noout -text` shows exactly that (checked on
OpenSSL 3.5.9: DER 508 bytes).

Everything but the `.cnf` files, the scripts and this README is gitignored.

## Running it

```
pki\make-test-pki.bat                         ; defaults from local-bridge\lab.ini
pki\make-test-pki.bat -Fqdn eim.lab.example   ; another eimFqdn (CN follows [eim] eim_id, or -EimId)
pki\make-test-pki.bat -NoRid                  ; also writes eim-tls-norid.pem
pki\make-test-pki.bat -ReuseKey C:\keys\eim.key   ; sign the leaf over the key the eUICC pins (trustedEimPkTls)
pki\make-test-pki.bat -Force                  ; new CI, new sub-CA, new keys — the eUICC must be re-provisioned
pki\make-test-pki.bat -OpenSsl "C:\Program Files\FireDaemon OpenSSL 3\bin\openssl.exe"
```

A re-run without `-Force` keeps every existing key (and the CI and sub-CA
certificates) and only re-issues the leaves, so the anchor provisioned in the
eUICC stays valid and a pinned leaf key stays pinned. The script ends with the
`openssl verify` lines of PLAN §4.8 (including the `-partial_chain` forms for
an anchor that is the sub-CA or the leaf itself), the CI's SubjectKeyIdentifier
(`euiccCiPKId`) and the leaf's public point.

The check from the eUICC's point of view, once nginx runs (PLAN A.7):

```
openssl s_client -connect 127.0.0.1:443 -servername eim.test.example -verify_hostname eim.test.example -CAfile ci-root.pem -tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256 -curves prime256v1 -verify_return_error
```

must print `Verification: OK`, `Verify return code: 0 (ok)`,
`Protocol: TLSv1.2`, `Cipher: ECDHE-ECDSA-AES128-GCM-SHA256` and
`Server Temp Key: ECDH, prime256v1`.
