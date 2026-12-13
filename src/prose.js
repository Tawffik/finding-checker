// prose.js — the four deterministic checks on what the submission says.
//
// Every one of them reads a field or compares two values. None calls a model,
// none scores tone, none decides whether the writing is good. The word lists
// and the length floors are published in SUBMISSION.md, because a check whose
// vocabulary is hidden is a guessing game.
const ASSETS = [
  'order', 'address', 'balance', 'money', 'password', 'email', 'hash',
  'session', 'token', 'role', 'price', 'wallet', 'account', 'card'
];

// Stems, not words: "serving" has to count for "serve".
const FIX_ACTIONS = [
  'bind', 'parameter', 'scope', 'escape', 'allowlist', 'resolve', 'require',
  'compar', 'clear', 'generat', 'check', 'read', 'serv', 'updat', 'reject',
  'restrict', 'gate'
];

const FLOOR = { impactMin: 60, impactMax: 240, fix: 40, assumption: 40, steps: 4 };

function text(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function stepsOrdered(meta) {
  const steps = Array.isArray(meta.steps) ? meta.steps : [];
  if (steps.length < FLOOR.steps) {
    return { ok: false, why: `steps: ${steps.length} given, at least ${FLOOR.steps} are needed` };
  }
  const numbers = [];
  for (const step of steps) {
    const match = /^(\d+)[.)]\s+\S/.exec(text(step));
    if (!match) return { ok: false, why: `steps: this one does not open with its own number: "${text(step).slice(0, 40)}"` };
    numbers.push(Number(match[1]));
  }
  const expected = numbers.map((_, i) => i + 1);
  if (numbers.join(',') !== expected.join(',')) {
    return { ok: false, why: `steps: numbered ${numbers.join(',')}, expected ${expected.join(',')}` };
  }
  return { ok: true, why: `${steps.length} steps, numbered in order` };
}

function impactInClientTerms(meta) {
  const impact = text(meta.impact);
  if (impact.length < FLOOR.impactMin) {
    return { ok: false, why: `impact: ${impact.length} characters, at least ${FLOOR.impactMin} are needed` };
  }
  if (impact.length >= FLOOR.impactMax) {
    return { ok: false, why: `impact: ${impact.length} characters, keep it under ${FLOOR.impactMax}` };
  }
  const named = ASSETS.filter((asset) => new RegExp(`\\b${asset}s?\\b`, 'i').test(impact));
  if (named.length === 0) {
    return { ok: false, why: 'impact: names nothing the client owns, so it describes the bug and not what it costs' };
  }
  if (named.length > 3) {
    return { ok: false, why: `impact: names ${named.length} owned things (${named.join(', ')}); three is the ceiling, a list is not a statement` };
  }
  return { ok: true, why: `impact names ${named.join(', ')}` };
}

function fixNamed(meta) {
  const fix = text(meta.fix);
  if (fix.length < FLOOR.fix) {
    return { ok: false, why: `fix: ${fix.length} characters, at least ${FLOOR.fix} are needed` };
  }
  const hit = FIX_ACTIONS.find((stem) => fix.toLowerCase().includes(stem));
  if (!hit) {
    return { ok: false, why: 'fix: names no mechanism, so it is advice rather than a change' };
  }
  return { ok: true, why: `fix names the mechanism ("${hit}")` };
}

function assumptionFirst(meta, firstRequestAt) {
  const assumption = text(meta.assumption);
  if (assumption.length < FLOOR.assumption) {
    return { ok: false, why: `assumption: ${assumption.length} characters, at least ${FLOOR.assumption} are needed` };
  }
  const at = Date.parse(meta.assumption_at || '');
  if (Number.isNaN(at)) {
    return { ok: false, why: 'assumption_at: not a date' };
  }
  const first = Date.parse(firstRequestAt || '');
  if (Number.isNaN(first)) {
    return { ok: false, why: 'assumption_at: the runner recorded no first request to compare against' };
  }
  if (!(at < first)) {
    return { ok: false, why: `assumption_at ${new Date(at).toISOString()} is not before the first request ${new Date(first).toISOString()}` };
  }
  const minutes = Math.round((first - at) / 60000);
  return { ok: true, why: `assumption logged ${minutes} minutes before the first request` };
}

function runProse(mod, { firstRequestAt } = {}) {
  const meta = mod.meta || {};
  const checks = [
    { id: 'steps_ordered', ...stepsOrdered(meta) },
    { id: 'impact_client', ...impactInClientTerms(meta) },
    { id: 'fix_named', ...fixNamed(meta) },
    { id: 'assumption_first', ...assumptionFirst(meta, firstRequestAt) }
  ];
  return { checks, ok: checks.every((c) => c.ok) };
}

module.exports = { runProse, ASSETS, FIX_ACTIONS, FLOOR };
