# Supabase RLS Guard — In-Browser Scanner, CLI & GitHub Action

> **Try it live (100% in-browser, zero credentials):** https://pabloian92.github.io/supabase-rls-auditor/

A zero-dependency security check for Supabase Postgres migrations and client code. Audit SQL locally in your browser tab (`connect-src 'none'`), via Python CLI, in GitHub Actions PR gates, or via MCP for AI coding agents.

### Add to GitHub Actions (30 seconds)
```yaml
- uses: PabloIan92/supabase-rls-auditor@v1
  with:
    path: '.'
    fail-on: 'critical'
```

### Related Production Packs & MCP
- **Pro CI Guardrail & Multi-Tenant RLS Pack ($49):** https://pablian.gumroad.com/l/scdaox
- **Hosted Apify MCP Actor ($0.05/audit for Cursor/Claude/Windsurf):** https://apify.com/pabloian92/mcp-supabase-rls-auditor

## Quickstart (Python CLI)

Requires Python 3.11 or newer. The scanner and CLI use only the Python standard library.

```sh
python -m auditor ./your-project
python -m auditor ./your-project --format json --out audit.json --fail-on high
```

Install the CLI entry point if preferred:

```sh
python -m pip install .
supabase-rls-auditor ./your-project --format md
```

`--fail-on critical` exits with status 1 for critical findings. `--fail-on high` exits with status 1 for high or critical findings. `--fail-on none` always exits with status 0 after a successful scan. Invalid paths or unreadable files exit with status 2.

## Checks

| Rule | Severity | Detection |
| --- | --- | --- |
| RLS-001 | Critical | A `public` table is created without an RLS enable statement in the migrations. |
| RLS-002 | High | A policy uses `USING (true)` or `WITH CHECK (true)` and is exposed to `anon` or `public`, or does not explicitly target `authenticated`. |
| RPC-001 | High | A `SECURITY DEFINER` function lacks a fixed `search_path` or an explicit authorization guard. |
| RPC-002 | High | Client `.rpc()` calls target a function absent from the latest migration state. Migrations are ordered by filename; a later drop removes an earlier creation. |
| SEC-001 | Critical | Client code contains service-role markers, sensitive `VITE_` names, or a JWT; `.env.example` is checked for non-placeholder sensitive values. |

The scanner searches all `*.sql` files and `src/**/*.{ts,tsx,js,jsx}`. It also checks a root `.env.example`. It skips `node_modules`, `.git`, `dist`, and `build` directories. Findings are static signals; review them against your intended database permissions. Secret values are redacted from report snippets.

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

## Example report

```text
# Supabase RLS & Vibe-Code Security Audit

**Findings:** 1 · **Critical:** 1 · **High:** 0

## RLS-001 · CRITICAL · Public table has RLS disabled

**Location:** `migrations/001_create.sql:1`

**Snippet:**

CREATE TABLE public.notes (id uuid PRIMARY KEY);

**Fix:** ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
```

## Library API

```python
from auditor import scan_project
from auditor.reporter import render_json, render_markdown

findings = scan_project("./your-project")
print(render_markdown(findings))
```

## Tests

`pytest` is needed only for the test suite:

```sh
python -m pytest -q --basetemp=".pytest_tmp" -p no:cacheprovider
```
