# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability, please email **stuart @ int08h.com** rather than opening a public issue.

Include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact

I'll respond when I can and work on a fix as time permits.

Before reporting, check `doc/THREAT-MODEL.md` for what is in scope and what is not.

## Security Notes

### Cryptography
- Uses aws-lc-rs for Ed25519 signatures and SHA-512 hashing
- Follows the Roughtime specification, RFC 10049

### Key Protection
Online keys have multiple options for secure storage:
- Linux Key Retention Service (KRS)
- SSH agent
- PKCS#11 hardware 
- AWS KMS and Secrets Manager
- GCP KMS and Secrets Manager

See `doc/PROTECTION.md` for details.
