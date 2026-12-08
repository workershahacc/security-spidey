# Apps that call a paid AI model

What an attacker wants: free use of your model on your bill, your system prompt and data, and, if the model can use tools, the tools.

## Checked automatically

- AI endpoints with no login (anyone can run up the bill), or a rate limit as the only defence.
- No per-user limit, and no cap on answer length (`max_tokens`, `max_output_tokens`).
- Model output shown as HTML.
- User text reaching a model that can call tools.
- AI provider keys in code that reaches the browser.

## Trace by hand

1. **Who can call it, and how often.** Each AI route needs a login or a server-verified bot check, a per-user limit (requests and tokens per day), and a cap on input and output length.
2. **What the model can do.** List every tool and what it touches. A model that reads web pages, emails or uploaded files can be steered by text inside them (prompt injection). Tools that write, send or spend should need the user's own confirmation, and run with that user's rights, never an admin's.
3. **Where the output goes.** Treat it as untrusted text: never into HTML without cleaning, SQL, shell commands, or `eval`.
4. **What the model can see.** Do not put secrets or other users' data in the prompt. Assume the system prompt can be read.

## Fixes to recommend

- A login, then a per-user limit with a shared store (`@upstash/ratelimit`, `rate-limiter-flexible`). Count tokens per user per day as well as requests.
- Set `max_tokens` (or the provider's equivalent) on every call, and refuse oversized input before calling the model.
- A hard spending limit at the provider. Alerts only notify; a hard limit stops the bill.

## Spending limits (By hand)

- OpenAI: hard limits per organisation, project or key: <https://developers.openai.com/api/docs/guides/spend-limits>
- Anthropic: an organisation spend limit and per-workspace limits: <https://platform.claude.com/docs/en/api/rate-limits>
- Gemini: a per-project monthly cap in AI Studio (marked experimental, and it can be overshot by a few minutes of use): <https://aistudio.google.com/docs/billing>

Live-model testers (garak, promptfoo, PyRIT) probe a running model. This skill does not run them; point the user to them for prompt-injection testing. Background: OWASP Top 10 for LLM Applications, <https://genai.owasp.org/llm-top-10/>.
