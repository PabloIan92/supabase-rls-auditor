// rls-engine.js — Deterministic Postgres / Supabase RLS & Migration Static Auditor
// Zero external dependencies. Runs identically in browsers and Node.js 20+.

export const RULES = Object.freeze({
  'RLS-001': Object.freeze({
    id: 'RLS-001',
    severity: 'CRITICAL',
    penalty: 22,
    title: 'Public table has Row Level Security disabled',
    description: 'CREATE TABLE in public schema has no matching ALTER TABLE ... ENABLE ROW LEVEL SECURITY statement.'
  }),
  'RLS-002': Object.freeze({
    id: 'RLS-002',
    severity: 'CRITICAL',
    penalty: 20,
    title: 'Permissive policy grants unrestricted row access',
    description: 'CREATE POLICY uses USING (true) or WITH CHECK (true), bypassing row-level tenant isolation.'
  }),
  'RLS-003': Object.freeze({
    id: 'RLS-003',
    severity: 'HIGH',
    penalty: 12,
    title: 'Policy missing explicit role scoping (defaults to PUBLIC/anon)',
    description: 'CREATE POLICY omits TO authenticated / TO service_role, applying the policy to anonymous requests.'
  }),
  'RLS-004': Object.freeze({
    id: 'RLS-004',
    severity: 'CRITICAL',
    penalty: 18,
    title: 'Broad GRANT privileges to anon or PUBLIC',
    description: 'GRANT ALL or write privileges (INSERT/UPDATE/DELETE) granted directly to anon or PUBLIC.'
  }),
  'RLS-005': Object.freeze({
    id: 'RLS-005',
    severity: 'HIGH',
    penalty: 14,
    title: 'Overly broad storage.objects bucket policy',
    description: 'Storage policy allows anonymous writes/deletes or unrestricted true predicate on storage.objects.'
  }),
  'RPC-001': Object.freeze({
    id: 'RPC-001',
    severity: 'HIGH',
    penalty: 15,
    title: 'SECURITY DEFINER function lacks search_path or auth guard',
    description: 'SECURITY DEFINER functions without SET search_path = public, pg_temp or caller checks risk privilege escalation.'
  }),
  'RPC-002': Object.freeze({
    id: 'RPC-002',
    severity: 'MEDIUM',
    penalty: 8,
    title: 'Destructive regression hazard (DISABLE RLS or DROP FUNCTION)',
    description: 'Migration disables RLS on a table or drops an RPC function that client code may still call.'
  }),
  'SEC-001': Object.freeze({
    id: 'SEC-001',
    severity: 'CRITICAL',
    penalty: 25,
    title: 'Hardcoded secret or service-role key detected',
    description: 'Sensitive credential (JWT, Stripe key, Postgres password URI, or service_role key) appears in SQL/config.'
  })
});

const SEVERITY_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2 };
const IGNORED_SCHEMAS = new Set(['auth', 'storage', 'pg_catalog', 'extensions', 'realtime', 'vault']);

const SECRET_PATTERNS = [
  { label: 'JWT / Supabase key', regex: /\beyJhbGciOi[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g },
  { label: 'Stripe live key', regex: /\bsk_live_[A-Za-z0-9]{16,}\b/g },
  { label: 'GitHub PAT', regex: /\bghp_[A-Za-z0-9]{20,}\b/g },
  { label: 'Slack token', regex: /\bxoxb-[A-Za-z0-9-]{16,}\b/g },
  { label: 'Postgres URI with password', regex: /\bpostgres(?:ql)?:\/\/[^:\s'"]+:[^@\s'"]+@[^\s'"]+/gi },
  { label: 'SUPABASE_SERVICE_ROLE_KEY assignment', regex: /\bSUPABASE_SERVICE_ROLE_KEY\s*=\s*['"]?[^\s'";]{12,}['"]?/gi }
];

function stripCommentsPreservingLines(rawLines) {
  const out = [];
  let inBlock = false;
  for (const rawLine of rawLines) {
    let line = rawLine;
    if (inBlock) {
      const endIdx = line.indexOf('*/');
      if (endIdx !== -1) {
        line = ' '.repeat(endIdx + 2) + line.slice(endIdx + 2);
        inBlock = false;
      } else {
        out.push(' '.repeat(line.length));
        continue;
      }
    }
    let idx = 0;
    let inSingle = false;
    let chars = line.split('');
    while (idx < chars.length) {
      const ch = chars[idx];
      const next = chars[idx + 1];
      if (inSingle) {
        if (ch === "'" && next === "'") {
          idx += 2;
          continue;
        }
        if (ch === "'") inSingle = false;
        idx += 1;
        continue;
      }
      if (ch === "'") {
        inSingle = true;
        idx += 1;
        continue;
      }
      if (ch === '-' && next === '-') {
        for (let k = idx; k < chars.length; k += 1) chars[k] = ' ';
        break;
      }
      if (ch === '/' && next === '*') {
        const endIdx = line.indexOf('*/', idx + 2);
        if (endIdx !== -1) {
          for (let k = idx; k < endIdx + 2; k += 1) chars[k] = ' ';
          idx = endIdx + 2;
          continue;
        }
        for (let k = idx; k < chars.length; k += 1) chars[k] = ' ';
        inBlock = true;
        break;
      }
      idx += 1;
    }
    out.push(chars.join(''));
  }
  return out;
}

function buildLineOffsets(lines) {
  const offsets = [];
  let acc = 0;
  for (let i = 0; i < lines.length; i += 1) {
    offsets.push(acc);
    acc += lines[i].length + 1;
  }
  return offsets;
}

function lineFromOffset(offsets, charIndex) {
  let lo = 0;
  let hi = offsets.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (offsets[mid] <= charIndex) lo = mid + 1;
    else hi = mid - 1;
  }
  return Math.max(1, hi + 1);
}

function getExcerpt(rawLines, lineNum, maxLen = 110) {
  const line = (rawLines[lineNum - 1] || '').trim();
  return line.length > maxLen ? `${line.slice(0, maxLen - 3)}...` : line;
}

function normalizeIdentifier(raw) {
  const cleaned = String(raw || '').replace(/"/g, '').trim().toLowerCase();
  const parts = cleaned.split('.');
  if (parts.length === 2) {
    return { schema: parts[0], table: parts[1], full: `${parts[0]}.${parts[1]}` };
  }
  return { schema: 'public', table: parts[0], full: `public.${parts[0]}` };
}

function splitStatements(strippedSql) {
  const statements = [];
  let start = 0;
  let inSingle = false;
  let inDollar = false;
  let dollarTag = '';

  for (let i = 0; i < strippedSql.length; i += 1) {
    const ch = strippedSql[i];
    const next = strippedSql[i + 1];
    if (inDollar) {
      if (strippedSql.startsWith(dollarTag, i)) {
        inDollar = false;
        i += dollarTag.length - 1;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'" && next === "'") {
        i += 1;
      } else if (ch === "'") {
        inSingle = false;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '$') {
      const m = strippedSql.slice(i, i + 32).match(/^\$[A-Za-z0-9_]*\$/);
      if (m) {
        dollarTag = m[0];
        inDollar = true;
        i += dollarTag.length - 1;
        continue;
      }
    }
    if (ch === ';') {
      const raw = strippedSql.slice(start, i + 1);
      const trimmedOffset = raw.search(/\S/);
      if (trimmedOffset !== -1) {
        statements.push({
          text: raw.slice(trimmedOffset).trim(),
          offset: start + trimmedOffset
        });
      }
      start = i + 1;
    }
  }
  const tail = strippedSql.slice(start);
  const tailOffset = tail.search(/\S/);
  if (tailOffset !== -1) {
    statements.push({
      text: tail.slice(tailOffset).trim(),
      offset: start + tailOffset
    });
  }
  return statements;
}

function gradeForScore(score) {
  if (score === 100) return 'A+';
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 55) return 'D';
  return 'F';
}

export function auditSql(sqlText, filename = 'migration.sql') {
  const source = typeof sqlText === 'string' ? sqlText.replace(/\r\n/g, '\n') : '';
  const rawLines = source.split('\n');
  const strippedLines = stripCommentsPreservingLines(rawLines);
  const strippedSql = strippedLines.join('\n');
  const offsets = buildLineOffsets(strippedLines);
  const statements = splitStatements(strippedSql);

  const findings = [];
  const createdTables = new Map();
  const rlsEnabled = new Set();
  let policiesFound = 0;
  let functionsFound = 0;
  let seq = 1;

  const pushFinding = (ruleId, line, explanation, fixSql, excerptOverride) => {
    const rule = RULES[ruleId];
    findings.push({
      id: `${ruleId}-${seq++}`,
      ruleId,
      severity: rule.severity,
      title: rule.title,
      line,
      excerpt: excerptOverride || getExcerpt(rawLines, line),
      explanation,
      fixSql
    });
  };

  // Pass 1: Collect CREATE TABLE and ALTER TABLE ... ENABLE ROW LEVEL SECURITY
  for (const stmt of statements) {
    const createTableMatch = stmt.text.match(
      /^CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?((?:"[^"]+"|[A-Za-z_][A-Za-z0-9_]*)(?:\.(?:"[^"]+"|[A-Za-z_][A-Za-z0-9_]*))?)/i
    );
    if (createTableMatch) {
      const ref = normalizeIdentifier(createTableMatch[1]);
      if (!IGNORED_SCHEMAS.has(ref.schema)) {
        createdTables.set(ref.full, {
          ref,
          line: lineFromOffset(offsets, stmt.offset)
        });
      }
      continue;
    }

    const enableRlsMatch = stmt.text.match(
      /^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?((?:"[^"]+"|[A-Za-z_][A-Za-z0-9_]*)(?:\.(?:"[^"]+"|[A-Za-z_][A-Za-z0-9_]*))?)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b/i
    );
    if (enableRlsMatch) {
      const ref = normalizeIdentifier(enableRlsMatch[1]);
      rlsEnabled.add(ref.full);
      continue;
    }

    const disableRlsMatch = stmt.text.match(
      /^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?((?:"[^"]+"|[A-Za-z_][A-Za-z0-9_]*)(?:\.(?:"[^"]+"|[A-Za-z_][A-Za-z0-9_]*))?)\s+DISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i
    );
    if (disableRlsMatch) {
      const ref = normalizeIdentifier(disableRlsMatch[1]);
      const line = lineFromOffset(offsets, stmt.offset);
      pushFinding(
        'RPC-002',
        line,
        `Table ${ref.full} explicitly disables Row Level Security, exposing all rows to PostgREST API callers.`,
        `ALTER TABLE ${ref.full} ENABLE ROW LEVEL SECURITY;`
      );
      continue;
    }
  }

  // Rule RLS-001: Public tables missing ENABLE ROW LEVEL SECURITY
  for (const [fullName, info] of createdTables.entries()) {
    if (!rlsEnabled.has(fullName)) {
      pushFinding(
        'RLS-001',
        info.line,
        `Table ${fullName} is created in the exposed schema without a matching ENABLE ROW LEVEL SECURITY statement.`,
        `ALTER TABLE ${fullName} ENABLE ROW LEVEL SECURITY;\nCREATE POLICY "${info.ref.table}_owner_select"\n  ON ${fullName}\n  FOR SELECT\n  TO authenticated\n  USING (user_id = auth.uid());`
      );
    }
  }

  // Pass 2: Inspect policies, grants, functions, drops
  for (const stmt of statements) {
    const line = lineFromOffset(offsets, stmt.offset);

    // CREATE POLICY
    const policyMatch = stmt.text.match(
      /^CREATE\s+POLICY\s+("[^"]+"|[A-Za-z_][A-Za-z0-9_]*)\s+ON\s+((?:"[^"]+"|[A-Za-z_][A-Za-z0-9_]*)(?:\.(?:"[^"]+"|[A-Za-z_][A-Za-z0-9_]*))?)/i
    );
    if (policyMatch) {
      policiesFound += 1;
      const policyName = policyMatch[1];
      const ref = normalizeIdentifier(policyMatch[2]);
      const isStorage = ref.full === 'storage.objects';
      const hasPermissiveTrue =
        /\bUSING\s*\(\s*true\s*\)/i.test(stmt.text) ||
        /\bWITH\s+CHECK\s*\(\s*true\s*\)/i.test(stmt.text);
      const hasExplicitRole = /\bTO\s+(?:authenticated|service_role)\b/i.test(stmt.text);
      const targetsAnonOrPublic = /\bTO\s+(?:anon|public)\b/i.test(stmt.text);
      const isWriteOp = /\bFOR\s+(?:ALL|INSERT|UPDATE|DELETE)\b/i.test(stmt.text) || !/\bFOR\s+SELECT\b/i.test(stmt.text);

      if (isStorage && (hasPermissiveTrue || (targetsAnonOrPublic && isWriteOp))) {
        pushFinding(
          'RLS-005',
          line,
          `Storage policy ${policyName} on storage.objects grants overly broad access (${hasPermissiveTrue ? 'true predicate' : 'anon/public write'}).`,
          `DROP POLICY IF EXISTS ${policyName} ON storage.objects;\nCREATE POLICY ${policyName}\n  ON storage.objects\n  FOR INSERT\n  TO authenticated\n  WITH CHECK (bucket_id = 'user-uploads' AND (storage.foldername(name))[1] = auth.uid()::text);`
        );
      } else if (hasPermissiveTrue) {
        pushFinding(
          'RLS-002',
          line,
          `Policy ${policyName} on ${ref.full} uses an always-true predicate (USING (true) or WITH CHECK (true)), bypassing row isolation.`,
          `DROP POLICY IF EXISTS ${policyName} ON ${ref.full};\nCREATE POLICY ${policyName}\n  ON ${ref.full}\n  FOR ALL\n  TO authenticated\n  USING (user_id = auth.uid())\n  WITH CHECK (user_id = auth.uid());`
        );
      }

      if (!hasExplicitRole && !isStorage) {
        pushFinding(
          'RLS-003',
          line,
          `Policy ${policyName} on ${ref.full} omits TO authenticated/service_role (or targets anon/PUBLIC directly), making it reachable by unauthenticated API clients.`,
          `ALTER POLICY ${policyName} ON ${ref.full} TO authenticated;`
        );
      }
      continue;
    }

    // GRANT ALL / write grants to anon or PUBLIC
    const grantMatch = stmt.text.match(
      /^GRANT\s+(ALL(?:\s+PRIVILEGES)?|(?:(?:SELECT|INSERT|UPDATE|DELETE|TRUNCATE)\s*,\s*)*(?:INSERT|UPDATE|DELETE|TRUNCATE))\s+ON\s+(?:TABLE\s+)?([^\s;]+(?:\s+[^\s;]+)?)\s+TO\s+([^\s;]+)/i
    );
    if (grantMatch) {
      const targetRoles = grantMatch[3].toLowerCase();
      if (/\b(?:anon|public)\b/.test(targetRoles)) {
        const targetObj = grantMatch[2];
        pushFinding(
          'RLS-004',
          line,
          `Direct privilege grant (${grantMatch[1].trim()}) on ${targetObj} to ${grantMatch[3]} widens attack surface for unauthenticated callers.`,
          `REVOKE ${grantMatch[1].trim()} ON ${targetObj} FROM ${grantMatch[3]};`
        );
      }
      continue;
    }

    // CREATE [OR REPLACE] FUNCTION ... SECURITY DEFINER
    const funcMatch = stmt.text.match(
      /^CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+((?:"[^"]+"|[A-Za-z_][A-Za-z0-9_]*)(?:\.(?:"[^"]+"|[A-Za-z_][A-Za-z0-9_]*))?)\s*\(/i
    );
    if (funcMatch) {
      functionsFound += 1;
      if (/\bSECURITY\s+DEFINER\b/i.test(stmt.text)) {
        const fnName = funcMatch[1];
        const hasSearchPath = /\bSET\s+search_path\s*(?:=|TO)\s*/i.test(stmt.text);
        const hasAuthGuard = /\bauth\.(?:uid|role|jwt)\s*\(/i.test(stmt.text);
        if (!hasSearchPath || !hasAuthGuard) {
          const missing = [];
          if (!hasSearchPath) missing.push('SET search_path = public, pg_temp');
          if (!hasAuthGuard) missing.push('auth.uid()/auth.role() authorization guard');
          pushFinding(
            'RPC-001',
            line,
            `SECURITY DEFINER function ${fnName} is missing ${missing.join(' and ')}.`,
            `ALTER FUNCTION ${fnName} SET search_path = public, pg_temp;\n-- Inside function body, enforce caller check:\n-- IF auth.uid() IS NULL THEN RAISE EXCEPTION 'Unauthorized'; END IF;`
          );
        }
      }
      continue;
    }

    // DROP FUNCTION
    const dropFnMatch = stmt.text.match(
      /^DROP\s+FUNCTION\s+(?:IF\s+EXISTS\s+)?((?:"[^"]+"|[A-Za-z_][A-Za-z0-9_]*)(?:\.(?:"[^"]+"|[A-Za-z_][A-Za-z0-9_]*))?)/i
    );
    if (dropFnMatch) {
      pushFinding(
        'RPC-002',
        line,
        `DROP FUNCTION ${dropFnMatch[1]} can break live frontend .rpc() callers if not audited first.`,
        `-- Verify zero client references before dropping ${dropFnMatch[1]}, or recreate with CREATE OR REPLACE FUNCTION.`
      );
    }
  }

  // Pass 3: Raw-line secret scanning (SEC-001)
  rawLines.forEach((rawLine, idx) => {
    for (const pat of SECRET_PATTERNS) {
      pat.regex.lastIndex = 0;
      const m = pat.regex.exec(rawLine);
      if (m) {
        const masked = m[0].length > 14 ? `${m[0].slice(0, 8)}...${m[0].slice(-4)}` : '[REDACTED]';
        pushFinding(
          'SEC-001',
          idx + 1,
          `Detected ${pat.label} (${masked}) hardcoded inside migration or config text.`,
          `-- Remove hardcoded secret (${pat.label}), rotate the credential immediately, and inject via server-only environment variables.`,
          rawLine.trim().replace(m[0], masked)
        );
        break;
      }
    }
  });

  findings.sort((a, b) => (SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]) || (a.line - b.line));

  let score = 100;
  let critical = 0;
  let high = 0;
  let medium = 0;
  for (const f of findings) {
    score -= RULES[f.ruleId].penalty;
    if (f.severity === 'CRITICAL') critical += 1;
    else if (f.severity === 'HIGH') high += 1;
    else medium += 1;
  }
  score = Math.max(0, Math.min(100, score));

  const combinedFixSql = findings.length
    ? [
        `-- Supabase RLS Guard Remediation Patch (${filename})`,
        '-- Review each statement against your tenant model before running in production.',
        '',
        ...findings.map((f) => `-- [${f.ruleId} | ${f.severity} | Line ${f.line}] ${f.title}\n${f.fixSql}`)
      ].join('\n\n')
    : '-- No remediation required. All checked static RLS and RPC rules passed.';

  return {
    filename,
    score,
    grade: gradeForScore(score),
    stats: {
      tablesFound: createdTables.size,
      rlsEnabledTables: [...createdTables.keys()].filter((t) => rlsEnabled.has(t)).length,
      policiesFound,
      functionsFound,
      critical,
      high,
      medium,
      totalFindings: findings.length
    },
    findings,
    combinedFixSql,
    limitations: [
      'Static SQL analysis runs 100% client-side; it does not connect to a live Postgres database.',
      'Does not evaluate runtime JWT claims, custom Postgres roles, or policies defined in separate unpasted migrations.',
      'Always verify generated SQL fixes in a staging branch before applying to production.'
    ]
  };
}

export function formatMarkdownReport(result) {
  const lines = [
    `# Supabase RLS Guard Audit Report — \`${result.filename}\``,
    '',
    `- **Security Score:** **${result.score}/100 (${result.grade})**`,
    `- **Tables Scanned:** ${result.stats.tablesFound} (${result.stats.rlsEnabledTables} with RLS enabled)`,
    `- **Findings:** ${result.stats.totalFindings} total (${result.stats.critical} CRITICAL, ${result.stats.high} HIGH, ${result.stats.medium} MEDIUM)`,
    ''
  ];

  if (result.findings.length === 0) {
    lines.push('No static RLS, RPC, or hardcoded-secret findings detected in this SQL snippet.');
  } else {
    lines.push('## Findings', '', '| Severity | Rule | Line | Summary |', '| :--- | :--- | :---: | :--- |');
    for (const f of result.findings) {
      lines.push(`| **${f.severity}** | \`${f.ruleId}\` | ${f.line} | ${f.title} |`);
    }
    lines.push('', '## Suggested Remediation SQL', '', '```sql', result.combinedFixSql, '```');
  }

  lines.push('', '---', '_Audited locally in browser via [Supabase RLS Guard](https://pabloian92.github.io/supabase-rls-auditor/)_');
  return lines.join('\n');
}

export const SAMPLES = Object.freeze({
  saasMultiTenant: {
    label: 'Leaky SaaS Billing',
    filename: '20260301_billing_invoices.sql',
    sql: `-- Sample 1: Multi-tenant SaaS migration with common RLS & RPC mistakes
CREATE TABLE public.organizations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  stripe_customer_id text
);

CREATE TABLE public.invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES public.organizations(id),
  amount_cents integer NOT NULL,
  status text NOT NULL DEFAULT 'draft'
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

-- Mistake: permissive policy + missing TO authenticated
CREATE POLICY "allow_all_invoices"
  ON public.invoices
  FOR SELECT
  USING (true);

-- Mistake: overly broad write grant to anon
GRANT INSERT, UPDATE ON public.organizations TO anon;

-- Mistake: SECURITY DEFINER without SET search_path or auth.uid() guard
CREATE OR REPLACE FUNCTION public.mark_invoice_paid(p_invoice_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  UPDATE public.invoices SET status = 'paid' WHERE id = p_invoice_id;
END;
$$;`
  },
  vibeCodedAi: {
    label: 'Vibe-Coded AI App',
    filename: '20260412_ai_notes_storage.sql',
    sql: `-- Sample 2: Fast prototype with open storage & leaked key
CREATE TABLE public.ai_prompts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  prompt text NOT NULL,
  created_at timestamptz DEFAULT now()
);

-- Storage bucket left wide open to anonymous writes
CREATE POLICY "public_upload_avatars"
  ON storage.objects
  FOR INSERT
  TO anon
  WITH CHECK (true);

-- Policy missing explicit role scope
CREATE POLICY "read_prompts"
  ON public.ai_prompts
  FOR SELECT
  USING (user_id = auth.uid());

-- Regression: dropping an active RPC
DROP FUNCTION IF EXISTS public.get_usage_quota;

-- Accidentally pasted seed config with service key
-- SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.demoSignatureOnly1234567890`
  },
  hardenedSchema: {
    label: 'Hardened Schema (A+)',
    filename: '20260501_hardened_saas.sql',
    sql: `-- Sample 3: Production-hardened multi-tenant schema
CREATE TABLE public.projects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users(id),
  name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;

CREATE POLICY "projects_owner_select"
  ON public.projects
  FOR SELECT
  TO authenticated
  USING (user_id = auth.uid());

CREATE POLICY "projects_owner_insert"
  ON public.projects
  FOR INSERT
  TO authenticated
  WITH CHECK (user_id = auth.uid());

CREATE POLICY "avatars_owner_upload"
  ON storage.objects
  FOR INSERT
  TO authenticated
  WITH CHECK (
    bucket_id = 'avatars'
    AND (storage.foldername(name))[1] = auth.uid()::text
  );

CREATE OR REPLACE FUNCTION public.rename_project(p_id uuid, p_name text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'Unauthorized';
  END IF;

  UPDATE public.projects
  SET name = p_name
  WHERE id = p_id AND user_id = auth.uid();
END;
$$;`
  }
});
