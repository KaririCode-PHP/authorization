# Security Policy

Report vulnerabilities privately, through GitHub's [security advisories](https://github.com/KaririCode-PHP/authorization/security/advisories/new) or to walmir.silva@kariricode.org, not in a public issue. Include the affected version, a description and, if possible, a reproduction.

Supported version: the latest 4.x release.

Security-relevant behaviour of this package:

- deny by default: an undecided context is denied; a policy denial is terminal and cannot be overridden by role or ACL grants;
- the role bypass is disabled unless configured and never applies to anonymous identities;
- every decision is audited before it is returned; if the audit sink fails, the decision is withheld (fail closed);
- denials are results, not exceptions; exception messages never echo request data (Spec V4.3.3 E-047);
- OAuth scopes can be required next to permissions (OWASP ASVS 5.0 10.3.2).

Threat model: [docs/security/THREAT-MODEL.md](docs/security/THREAT-MODEL.md). Quality and supply-chain status: [docs/quality/QD-V433-COMPLIANCE.md](docs/quality/QD-V433-COMPLIANCE.md).
