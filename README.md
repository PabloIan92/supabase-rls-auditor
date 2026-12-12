![MIT License](https://img.shields.io/badge/License-MIT-yellow.svg)
![Supabase RLS Audits](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/PabloIan92/supabase-rls-auditor/main/usage-badge.json&label=RLS%20Audits)

# Supabase RLS Guard: Zero-Dependency SQL Scanner, CLI & GitHub Action

Catch exposed Supabase tables, permissive `USING (true)` policies, `SECURITY DEFINER` search_path hijacks, orphan `.rpc()` calls, and leaked client keys in under 1 second. Built for SaaS founders, backend engineers, and security-conscious teams shipping on Supabase Postgres without sending schemas or credentials to any third-party service.

- **Try Now (100% In-Browser Scanner, Zero Credentials):** [https://pabloian92.github.io/supabase-rls-auditor/](https://pabloian92.github.io/supabase-rls-auditor/)
- **Pro CI Guardrail & Multi-Tenant RLS Pack (`$49` one-time):** [https://pablian.gumroad.com/l/scdaox](https://pablian.gumroad.com/l/scdaox)
- **Hosted Apify MCP Actor (`$0.05/audit` for Cursor/Claude/Windsurf):** [https://apify.com/pabloian92/mcp-supabase-rls-auditor](https://apify.com/pabloian92/mcp-supabase-rls-auditor)

## Open-core vs Managed Hosting

> **MCP Server = OSS (MIT)** — El código del servidor MCP es 100% open source bajo MIT.
> **Apify Standby = Managed Hosting Opcional** — Despliegue gestionado en Apify (pay-per-event $0.05/ejecución) para quien no quiera self-host.

## Quickstart: Add to GitHub Actions or Run Locally (30 Seconds)

Block critical RLS leaks automatically on every Pull Request:

```yaml
- uses: PabloIan92/supabase-rls-auditor@v1
  with:
    path: '.'
    fail-on: 'critical'
```

Or run the zero-dependency Python 3.11+ CLI locally (standard library only):

```bash
git clone https://github.com/PabloIan92/supabase-rls-auditor.git
cd supabase-rls-auditor
python3 -m pip install .
supabase-rls-auditor ./your-project --format json --out audit.json --fail-on high
```

Exit codes: `--fail-on critical` exits `1` on critical findings, `--fail-on high` exits `1` on high/critical findings, `--fail-on none` exits `0`, and invalid paths exit `2`.

## Verified JSON & Markdown Proof (7/7 Tests Passing in 0.04s)

Sample JSON output from `supabase-rls-auditor --format json`:

```json
{
  "summary": { "total": 1, "critical": 1, "high": 0 },
  "findings": [
    {
      "rule_id": "RLS-001",
      "severity": "CRITICAL",
      "title": "Public table has RLS disabled",
      "file": "001_init.sql",
      "line": 1,
      "snippet": "CREATE TABLE public.orders (id uuid PRIMARY KEY);",
      "fix": "ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;"
    }
  ]
}
```

## Security Rules (5 Static Checks)

| Rule | Severity | Detection |
| :--- | :--- | :--- |
| `RLS-001` | Critical | A `public` table is created without an `ENABLE ROW LEVEL SECURITY` statement in migrations. |
| `RLS-002` | High | A policy uses `USING (true)` or `WITH CHECK (true)` exposed to `anon`/`public` or without `authenticated`. |
| `RPC-001` | High | A `SECURITY DEFINER` function lacks a fixed `search_path` or explicit authorization guard. |
| `RPC-002` | High | Client `.rpc()` calls target a function absent from the latest migration state (ordered by filename). |
| `SEC-001` | Critical | Client code contains service-role markers, sensitive `VITE_` names, or JWTs; `.env.example` checked for non-placeholder secrets. |

The scanner inspects `*.sql`, `src/**/*.{ts,tsx,js,jsx}`, and root `.env.example`, skipping `node_modules`, `.git`, `dist`, and `build`. Secret values are automatically redacted from report snippets.

## Pipeline

```mermaid
flowchart LR
    A[Project directory] --> B[Discover SQL and client files]
    B --> C[Parse SQL in filename order]
    C --> D[Track tables, policies, and functions]
    B --> E[Inspect client RPC calls and secrets]
    D --> F[Findings with locations and fixes]
    E --> F
    F --> G[Markdown or JSON report]
    G --> H[Optional CI exit status]
```

## Pricing & Production Ecosystem

[!NOTE]
> This project is **open-core**: the CLI, GitHub Action, and in-browser scanner are free and MIT-licensed. The Apify-hosted MCP actor is an optional managed service for teams that prefer not to self-host.

| Option | What You Get | Cost / License |
| :--- | :--- | :--- |
| **OSS CLI, GitHub Action & Browser Scanner** | All 5 static rules, Markdown/JSON output, CI exit codes | **Free (`$0`)** · Open-Source MIT License |
| **[Supabase RLS Auditor Pro Kit](https://pablian.gumroad.com/l/scdaox)** | Hardened multi-tenant RLS migration templates, CI workflows & remediation playbooks | **`$49` one-time** · MIT License |
| **[Apify MCP Supabase RLS Auditor](https://apify.com/pabloian92/mcp-supabase-rls-auditor)** | Pay-Per-Event MCP tool for Cursor, Claude Desktop & Windsurf | **`$0.05/audit`** (`$0` on errors) |
| **[NetOps & MCP Audit API Pro](https://pablian.gumroad.com/l/loollg)** | Stateless HTTP endpoint (`POST /v1/audit/supabase-sql`, 5,000 req/hr) | **`$19/month`** · Cancel anytime |

## Library API & Tests

```python
from auditor import scan_project
from auditor.reporter import render_json, render_markdown

findings = scan_project("./your-project")
print(render_markdown(findings))
```

Run the test suite (`7/7` tests passing in `0.04s`):

```bash
python3 -m pytest -q --basetemp=".pytest_tmp" -p no:cacheprovider
```

## Security, Privacy & FAQ

### Does Supabase RLS Guard connect to my production database?
No. Both the CLI and the in-browser scanner are 100% read-only, local-first, and zero-credentials. They parse static SQL migrations and client source files with no database connection string required and no data stored.

### Is the browser scanner safe for proprietary migrations?
Yes. The web app at `pabloian92.github.io/supabase-rls-auditor/` enforces `connect-src 'none'` in its Content Security Policy, making outbound network transmission impossible.

### Does this replace manual PostgreSQL permission reviews?
Static analysis catches the highest-impact Supabase misconfigurations automatically on every commit (`RLS-001` through `SEC-001`). Always review complex business-logic policies against your tenant threat model before production launch.

---

**License:** [MIT](LICENSE) · **Issues:** [GitHub Issues](https://github.com/PabloIan92/supabase-rls-auditor/issues) · **Apify Store:** [mcp-supabase-rls-auditor](https://apify.com/pabloian92/mcp-supabase-rls-auditor)