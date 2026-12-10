# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability, please email **stuart @ int08h.com** rather than opening a public issue.

Include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact

I'll respond when I can and work on a fix as time permits.

## Security Notes

### Cryptography
- Uses AWS-LC (through aws-lc-rs and aws-lc-sys) for ECDSA P-384 signatures and SHA-512 hashing
- This branch is an experimental variant of Roughtime: RFC 10049 with the changes in
  `doc/P384-SPEC-DELTA.md`. It has had no external review.

### Key Protection
Online keys have multiple options for secure storage:
- Linux Key Retention Service (KRS)
- SSH agent
- PKCS#11 hardware 
- AWS KMS and Secrets Manager
- GCP KMS and Secrets Manager

See `doc/PROTECTION.md` for details.
