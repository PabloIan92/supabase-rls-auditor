import test from 'node:test';
import assert from 'node:assert/strict';
import { auditSql, formatMarkdownReport, SAMPLES } from '../docs/js/rls-engine.js';

test('hardenedSchema sample passes with score 100 and 0 findings', () => {
  const res = auditSql(SAMPLES.hardenedSchema.sql, SAMPLES.hardenedSchema.filename);
  assert.equal(res.score, 100);
  assert.equal(res.grade, 'A+');
  assert.equal(res.findings.length, 0);
  assert.equal(res.stats.tablesFound, 1);
  assert.equal(res.stats.rlsEnabledTables, 1);
});

test('saasMultiTenant detects RLS-001, RLS-002, RLS-003, RLS-004, and RPC-001', () => {
  const res = auditSql(SAMPLES.saasMultiTenant.sql, SAMPLES.saasMultiTenant.filename);
  const rules = new Set(res.findings.map((f) => f.ruleId));
  assert.ok(rules.has('RLS-001'), 'expected RLS-001');
  assert.ok(rules.has('RLS-002'), 'expected RLS-002');
  assert.ok(rules.has('RLS-003'), 'expected RLS-003');
  assert.ok(rules.has('RLS-004'), 'expected RLS-004');
  assert.ok(rules.has('RPC-001'), 'expected RPC-001');
  assert.ok(res.score < 50);
});

test('vibeCodedAi detects RLS-005, RPC-002, and SEC-001 with masked secret', () => {
  const res = auditSql(SAMPLES.vibeCodedAi.sql, SAMPLES.vibeCodedAi.filename);
  const rules = new Set(res.findings.map((f) => f.ruleId));
  assert.ok(rules.has('RLS-001'));
  assert.ok(rules.has('RLS-005'));
  assert.ok(rules.has('RPC-002'));
  assert.ok(rules.has('SEC-001'));
  const sec = res.findings.find((f) => f.ruleId === 'SEC-001');
  assert.ok(!sec.excerpt.includes('demoSignatureOnly1234567890'), 'secret must be masked in excerpt');
});

test('SQL comments do not trigger false structural findings', () => {
  const sql = `
    -- CREATE TABLE public.fake_commented_table (id int);
    /* CREATE POLICY "p" ON public.x FOR SELECT USING (true); */
    CREATE TABLE public.real_ok (id uuid primary key);
    ALTER TABLE public.real_ok ENABLE ROW LEVEL SECURITY;
  `;
  const res = auditSql(sql, 'comments.sql');
  assert.equal(res.findings.length, 0);
  assert.equal(res.score, 100);
});

test('formatMarkdownReport produces valid markdown with findings and fix block', () => {
  const res = auditSql(SAMPLES.saasMultiTenant.sql, SAMPLES.saasMultiTenant.filename);
  const md = formatMarkdownReport(res);
  assert.ok(md.includes('Supabase RLS Guard Audit Report'));
  assert.ok(md.includes('RLS-001'));
  assert.ok(md.includes('```sql'));
});
