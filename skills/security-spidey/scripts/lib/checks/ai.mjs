// Apps that call a paid AI model. OWASP Top 10 for LLM Applications 2026: Unbounded Consumption
// (LLM06), Excessive Agency (LLM03), Prompt Injection (LLM01). Output shown as HTML is in community.mjs.
import { SIGNALS } from '../gates.mjs';
import { finding, MODEL_CALL } from './common.mjs';

const LIMIT = /max_tokens|maxTokens|max_output_tokens|maxOutputTokens|max_completion_tokens|maxCompletionTokens|maxOutputTokenCount/;
const TOOLS = /\btools\s*:\s*[[{]|\bfunctions\s*:\s*\[|tool_choice|\btools\s*=\s*\[|\bfunction_call\b|\bmcpServers?\b|\bexecute\s*:\s*async/;

export function auditAi(project, ctx) {
  const findings = [];
  const add = (f) => findings.push(finding(f));
  for (const unit of ctx.units) {
    const text = unit.text;
    if (!MODEL_CALL.test(text)) continue;
    const login = SIGNALS.login.test(text) || SIGNALS.guard.test(text) || SIGNALS.signed.test(text);
    const limited = SIGNALS.rateLimit.test(text) || SIGNALS.botCheck.test(text);
    if (!login && !limited) {
      add({ severity: 'critical', title: 'Anyone can run up your AI bill', where: unit.where, impact: 'This endpoint calls a paid model with no login and no limit. A script can call it in a loop and spend your whole budget, or use your key as a free AI service.', fix: 'Require a login (or a server-verified bot check for a public demo), add a per-user and per-network limit, and set a hard spending cap in the provider dashboard.', verify: 'Call it signed out: refused. Call it 50 times quickly as one user: the limit kicks in.', sheet: 'llm' });
    } else if (!limited) {
      add({ severity: 'medium', title: 'No per-user limit on AI calls', where: unit.where, impact: 'Accounts are free to make, so one person with a script can still spend your budget.', fix: 'Count calls (or tokens) per user per day and refuse past a fair limit; set a hard spending cap at the provider.', sheet: 'llm' });
    } else if (!login) {
      add({ severity: 'high', title: 'AI endpoint relies on a rate limit alone', where: unit.where, impact: 'A limit per network is easy to spread across many networks, so the bill can still climb.', fix: 'Add a login or a server-verified bot check in front of the model call, and a hard spending cap at the provider.', sheet: 'llm' });
    }
    if (!LIMIT.test(text)) {
      add({ severity: 'low', title: 'No cap on how long an AI answer can be', where: unit.where, impact: 'One request can produce a very long, very expensive answer.', fix: 'Set max_tokens (or the SDK\'s equivalent) on every call.', sheet: 'llm' });
    }
    if (TOOLS.test(text)) {
      add({ severity: 'medium', title: 'User text reaches a model that can use tools', where: unit.where, impact: 'Instructions hidden in a message, page or file the model reads can make it call your tools: send mail, change records or reveal data.', fix: 'Give the model only the tools this user may use, check permissions inside each tool on the server, and ask the user to confirm anything that writes or sends.', verify: 'Trace each tool: it must check the signed-in user itself, not trust the model.', sheet: 'llm' });
    }
  }
  return findings;
}
