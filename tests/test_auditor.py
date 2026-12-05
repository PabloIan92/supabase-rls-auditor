"""Behavioral checks for the five audit rules and report formats."""

import json

from auditor import scan_project
from auditor.cli import main
from auditor.reporter import render_json, render_markdown


def write(root, name, content):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def ids(root):
    return [finding.rule_id for finding in scan_project(root)]


def test_rls_001_missing_and_enabled_anywhere(tmp_path):
    write(tmp_path, "migrations/001.sql", "CREATE TABLE public.notes (id int);\nCREATE TABLE public.tasks (id int);")
    write(tmp_path, "migrations/002.sql", "ALTER TABLE IF EXISTS public.notes ENABLE ROW LEVEL SECURITY;")
    findings = scan_project(tmp_path)
    assert [(f.rule_id, f.file, f.line) for f in findings] == [("RLS-001", "migrations/001.sql", 2)]
    assert "ALTER TABLE public.tasks ENABLE ROW LEVEL SECURITY;" in findings[0].fix


def test_rls_002_public_true_policy_and_scoped_policy(tmp_path):
    write(tmp_path, "migrations/001.sql", """
CREATE POLICY open_read ON public.notes FOR SELECT TO anon USING (true);
CREATE POLICY open_write ON public.notes FOR INSERT WITH CHECK (true);
CREATE POLICY own_read ON public.notes FOR SELECT TO authenticated USING (user_id = auth.uid());
""")
    findings = [f for f in scan_project(tmp_path) if f.rule_id == "RLS-002"]
    assert len(findings) == 2
    assert all("TO authenticated" in f.fix and "auth.uid()" in f.fix for f in findings)


def test_rpc_001_definer_requires_path_and_guard(tmp_path):
    write(tmp_path, "migrations/001.sql", """
CREATE FUNCTION public.unsafe() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN PERFORM 1; END;
$$;
CREATE FUNCTION public.safe() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp AS $$
BEGIN IF auth.uid() IS NULL THEN RAISE EXCEPTION 'Unauthorized'; END IF; END;
$$;
""")
    findings = [f for f in scan_project(tmp_path) if f.rule_id == "RPC-001"]
    assert len(findings) == 1
    assert findings[0].line == 2
    assert "search_path" in findings[0].fix


def test_rpc_002_chronological_drop_then_recreate(tmp_path):
    write(tmp_path, "migrations/001_create.sql", "CREATE FUNCTION public.live() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;\nCREATE FUNCTION public.gone() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;")
    write(tmp_path, "migrations/002_drop.sql", "DROP FUNCTION public.live();\nDROP FUNCTION public.gone();")
    write(tmp_path, "migrations/003_recreate.sql", "CREATE FUNCTION public.live() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;")
    write(tmp_path, "src/api.ts", "db.rpc('live')\ndb.rpc('gone')\ndb.rpc('never_created')")
    findings = [f for f in scan_project(tmp_path) if f.rule_id == "RPC-002"]
    assert [(f.line, f.fix.count("gone"), f.fix.count("never_created")) for f in findings] == [(2, 2, 0), (3, 0, 2)]


def test_sec_001_redacts_secrets_and_checks_env_example(tmp_path):
    write(tmp_path, "src/client.ts", "const SUPABASE_SERVICE_ROLE_KEY = 'real-secret-value';\nconst role = 'service_role';\nconst token = 'eyJhbGciOiJIUzI1NiJ9.abc.def';")
    write(tmp_path, ".env.example", "VITE_API_SECRET=<your-secret>\nVITE_SERVICE_ROLE_KEY=actual-key\n")
    findings = [f for f in scan_project(tmp_path) if f.rule_id == "SEC-001"]
    assert len(findings) == 4
    report = render_json(findings)
    assert "real-secret-value" not in report
    assert "eyJhbGciOi" not in report
    assert "actual-key" not in report


def test_clean_project_and_skipped_directories(tmp_path):
    write(tmp_path, "migrations/001.sql", "CREATE TABLE public.notes (id int);\nALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;\nCREATE FUNCTION public.list_notes() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;")
    write(tmp_path, "src/api.ts", "db.rpc('list_notes')")
    write(tmp_path, "node_modules/bad.sql", "CREATE TABLE public.exposed (id int);")
    write(tmp_path, "dist/bad.ts", "const key = 'service_role'")
    assert scan_project(tmp_path) == []


def test_json_and_markdown_and_cli(tmp_path, capsys):
    write(tmp_path, "migrations/001.sql", "CREATE TABLE public.notes (id int);")
    findings = scan_project(tmp_path)
    data = json.loads(render_json(findings))
    assert data["summary"] == {"total": 1, "critical": 1, "high": 0}
    assert data["findings"][0]["file"] == "migrations/001.sql"
    markdown = render_markdown(findings)
    assert "RLS-001" in markdown and "migrations/001.sql:1" in markdown
    assert main([str(tmp_path), "--format", "json", "--fail-on", "critical"]) == 1
    assert json.loads(capsys.readouterr().out)["summary"]["critical"] == 1
    output = tmp_path / "report.md"
    assert main([str(tmp_path), "--out", str(output), "--fail-on", "none"]) == 0
    assert "RLS-001" in output.read_text(encoding="utf-8")
