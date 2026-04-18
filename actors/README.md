# Actor Dossiers

Each file here documents one operator, toolkit, or campaign we observed during the study window. Profiles are written by hand after reading the relevant payloads and cross-referencing source telemetry.

Every profile includes:

- **Identifiers** — handles, aliases, emails, domains the actor associated with themselves
- **Observed activity** — trap types hit, upload events, probe patterns
- **Infrastructure** — source IPs, hosting providers, ASN data
- **IOC list** — with confidence level for each
- **Open questions** — what we don't know and would need more data to answer

| profile | classification | confidence | status |
|---|---|---|---|
| [ubh-livewire31](ubh-livewire31.md) | WordPress-compromise operator | high | active |
| [mrgithub89](mrgithub89.md) | malware toolsmith / supply chain | medium | active (payloads 403 on GitLab) |
| [158.94.208.25](158.94.208.25-mysql-hammerer.md) | unattributed MySQL scanner | medium | active |
| [azure-credstuffing-wave](azure-credstuffing-wave.md) | ~40-IP cred-stuffing campaign | medium | active |

## On attribution

Attribution here means: "the evidence supports clustering these observations as the work of a single operator or toolkit." It does not mean we know the legal identity of any person. For actors who chose to sign their work (`Prappo Prince`, `livewire31@proton.me`, `mrgithub89` on GitLab), we cite the self-identification as the identifier — that is a name they put on their software, not a name we extracted from private records.

## On overlap

Actors overlap. The `ubh-livewire31` profile links to the `mrgithub89` profile because UBH operators use `mrgithub89`'s loader. The `azure-credstuffing-wave` is probably one operator across many IPs but we cannot confirm that; we document the pattern rather than claim a single-operator identity.
