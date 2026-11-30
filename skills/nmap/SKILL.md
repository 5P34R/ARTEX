---
name: nmap
description: "Use Nmap for authorized network discovery, TCP/UDP service identification, targeted NSE checks, and infrastructure evidence. Invoke for staged port scans, service/version validation, TLS/DNS/SNMP review, or when pentest-mcp's fixed nmap_scan profiles need a carefully justified custom command."
---

# Nmap network testing

Prefer `pentest-mcp` `nmap_scan` for routine bounded scans. Use the CLI only when a specific service, protocol, output, or NSE check requires options the MCP deliberately does not expose.

## Scope and pacing

- Validate every IP, CIDR, and hostname against task scope. Do not scan provider ranges to find customer assets.
- Record exclusions, rate budget, testing window, and fragile devices before scanning.
- Start with `-sT` connect scans. SYN, UDP, idle, fragmentation, decoy, spoofing, and packet-crafting modes require explicit technique authorization.
- Do not use `--min-rate` high values, `-T4`, `-T5`, `--script vuln`, exploit/DoS scripts, or broad UDP sweeps without a separate impact review.

## Staged workflow

```sh
nmap -n -Pn -sT --top-ports 100 --max-rate 50 --max-retries 1 -oA evidence/top100 <authorized-target>
nmap -n -Pn -sT -sV --version-light -p <confirmed-ports> --max-rate 25 -oA evidence/services <authorized-target>
```

- `-n` avoids unnecessary DNS resolution; `-Pn` avoids treating one missed ping as a dead host. Document these blind spots.
- Use `-p-` only when full TCP coverage is explicitly required and budgeted.
- Use `-sU -p <named-UDP-ports>` for a narrow UDP requirement, not a default sweep.
- Keep normal, grepable, and XML output inside the run directory. Record command and timestamp.

## NSE and service validation

- Inventory scripts with `nmap --script-help <pattern>` before selecting them. Use the narrowest safe category or exact script.
- Appropriate read-only families include `banner`, `ssl-cert`, `ssl-enum-ciphers`, `ssh-hostkey`, `ssh-auth-methods`, `smtp-commands`, `dns-*`, and `snmp-*` where authorized.
- Review authentication and brute scripts separately. Never point `*-brute` at production users without an approved account/lockout plan.
- A service banner or NSE match is a lead. Confirm security impact manually and retain request/response evidence where available.

## Handoff

Register confirmed hosts, ports, services, and fingerprints. Use `external-infrastructure-pentest` for analysis and `web-app-pentest` for HTTP services. State filtered/closed/inconclusive results and tool limitations rather than claiming absence.
