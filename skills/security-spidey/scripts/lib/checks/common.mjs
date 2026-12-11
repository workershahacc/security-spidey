// Helpers shared by the code checks. Every check reads text; none runs the project.
import { CODE } from '../project.mjs';

/** A finding from a code check. Code checks match patterns, so they are "pattern" unless they say otherwise. */
export function finding({ severity, title, where, impact, detail, fix, verify, sheet, confidence = 'pattern' }) {
  return { tool: 'code', severity, title, where, impact, detail: detail ?? impact, fix, verify, sheet, confidence };
}

export const lineOf = (text, index) => text.slice(0, index).split('\n').length;
export const at = (file, text, index) => `${file.name}:${lineOf(text, index)}`;

/** Deployed source files: what visitors can reach, not tests or build scripts. */
export const codeFiles = (project) => project.files.filter((f) => f.deployed && CODE.test(f.name) && f.text);

// Files that run on a server, by convention. Everything else in a web project may be bundled for the browser.
const SERVER_PATH = /(?:^|\/)(?:api|server|functions|netlify|supabase\/functions|lambda|backend|routes|controllers|middleware|workers?|cron|jobs|lib\/server|src\/server|app\/api)\/|(?:^|\/)(?:server|worker|index)\.[cm]?[jt]s$|\.server\.[cm]?[jt]sx?$|(?:^|\/)(?:route|middleware)\.[cm]?[jt]s$|\.py$|\.php$|\.rb$|\.go$/;
export const isServerFile = (file) => SERVER_PATH.test(file.name) || /^\s*['"]use server['"]/m.test(file.text) || /\bimport\s+['"]server-only['"]/.test(file.text);
/** Shipped to the browser: plain front-end files, files marked 'use client', or anything under public/ or static/. */
export const isBrowserFile = (file) =>
  /(?:^|\/)(?:public|static)\//.test(file.name) || /^\s*['"]use client['"]/m.test(file.text) || (/\.(?:[cm]?[jt]sx?|vue|svelte|astro|html?)$/.test(file.name) && !isServerFile(file));

// Values that come straight from whoever sent the request.
const REQUEST = String.raw`(?:await\s+)?(?:req(?:uest)?\.(?:body|query|params|json\(\)|formData\(\))|ctx\.(?:request\.body|params|query)|c\.req\.(?:json\(\)|query\(\)|param\(\))|event\.body|JSON\.parse\(\s*(?:event\.body|body|raw\w*)\s*\)|body|payload|input|data|params|query|searchParams)`;
const DESTRUCTURE = new RegExp(String.raw`(?:const|let|var)\s*\{([^}]{1,400})\}\s*=\s*${REQUEST}`, 'g');
const ASSIGN = new RegExp(String.raw`(?:const|let|var)\s+([\w$]+)\s*=\s*(?:${REQUEST})\s*(?:\??\.\s*([\w$]+)|\[\s*['"]([\w$]+)['"]\s*\])`, 'g');
const GET_PARAM = /(?:const|let|var)\s+([\w$]+)\s*=\s*(?:[\w$.]*searchParams|url\.searchParams|req\.nextUrl\.searchParams)\.get\(\s*['"]([\w-]+)['"]\s*\)/g;

/** name -> the request field it came from, for variables taken from the request body, query or params. */
export function requestNames(text) {
  const names = new Map();
  for (const [, inner] of text.matchAll(DESTRUCTURE)) {
    for (const part of inner.split(',')) {
      const [field, alias] = part.split(':').map((s) => s.trim().replace(/\s*=.*$/, '').replace(/^\.\.\./, ''));
      if (/^[\w$]+$/.test(alias ?? field)) names.set(alias ?? field, field);
    }
  }
  for (const [, name, field, quoted] of text.matchAll(ASSIGN)) names.set(name, field ?? quoted);
  for (const [, name, field] of text.matchAll(GET_PARAM)) names.set(name, field);
  return names;
}

/** A regex source matching a direct request field (req.body.x, body.x) or one of the given request-derived names. */
export function fromRequest(names, fields) {
  const direct = String.raw`(?:req(?:uest)?\.(?:body|query|params)|body|payload|input|data|params|query)\??\.(?:${fields})\b`;
  const wanted = [...names].filter(([, field]) => new RegExp(`^(?:${fields})$`, 'i').test(field ?? '')).map(([name]) => name.replace(/\$/g, '\\$'));
  return wanted.length ? `(?:${direct}|\\b(?:${wanted.join('|')})\\b)` : direct;
}

export const MODEL_CALL =
  /\bchat\.completions\.create\s*\(|\bresponses\.create\s*\(|\bmessages\.(?:create|stream)\s*\(|\bgenerateContent(?:Stream)?\s*\(|\b(?:generateText|streamText|generateObject|streamObject)\s*\(|api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|openrouter\.ai\/api|api\.groq\.com|api\.mistral\.ai|\bcompletions\.create\s*\(/;

// A request handler: the shapes the bot-gate audit counts as endpoints, plus GET-only handlers.
export const HANDLER =
  /export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|onRequest\w*|handler|action|loader)\b|export\s+const\s+(?:GET|POST|onRequest\w*|handler)\b|export\s+default\s+(?:async\s+)?function|\b(?:app|router|server|fastify|hono|api)\s*\.\s*(?:get|post|put|patch|delete|all|use)\s*\(|\bDeno\.serve\s*\(|\bserve\s*\(\s*async|^\s*['"]use server['"]|module\.exports\s*=|\(\s*req\s*(?::\s*[\w.]+(?:<[^>]*>)?\s*)?,\s*res\s*(?::\s*[\w.]+(?:<[^>]*>)?\s*)?[,)]|export\s+default\s*\{[\s\S]{0,200}?\bfetch\s*\(/m;
