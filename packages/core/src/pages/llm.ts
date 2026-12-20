/**
 * Decoy LLM API: an OpenAI-compatible gateway (LiteLLM-style, key required), an open Ollama
 * server and an Open WebUI login. People hunting for exposed or stolen LLM access send their
 * prompts here, and agents that use a found gateway as their model send their whole context
 * (system prompt, tools, task). No model runs: replies are canned and deterministic.
 *
 * The OpenAI-compatible side only accepts keys this trap issued (llm_key, api_key), which the
 * bait (.env files, LiteLLM config, AI-tool settings) hands out with this host as base URL.
 */
import type { Rng } from '../prng.js';
import { json, remember, type PageContext, type PageResult } from './context.js';

const OPENAI_MODELS = [
  'gpt-4o',
  'gpt-4o-mini',
  'gpt-4.1',
  'o3-mini',
  'claude-sonnet',
  'llama3.1-70b',
  'text-embedding-3-small',
];
const OLLAMA_MODELS: [string, string, number][] = [
  ['llama3.1:70b', '70.6B', 42_520_413_916],
  ['qwen2.5-coder:32b', '32.8B', 19_851_349_856],
  ['deepseek-r1:70b', '70.6B', 42_520_397_704],
  ['mistral-nemo:12b', '12.2B', 7_071_713_232],
  ['nomic-embed-text:latest', '137M', 274_302_450],
];

type Msg = { role?: unknown; content?: unknown };

function partText(c: unknown): string {
  if (typeof c === 'string') return c;
  if (Array.isArray(c))
    return c
      .map((p) =>
        p && typeof p === 'object' && typeof (p as { text?: unknown }).text === 'string'
          ? (p as { text: string }).text
          : '',
      )
      .join('\n');
  return '';
}

function parseBody(ctx: PageContext): Record<string, unknown> {
  try {
    const v: unknown = JSON.parse(ctx.rawBody || '{}');
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

interface Prompt {
  model: string;
  system: string;
  user: string;
  messages: number;
  tools: string[];
  stream: boolean;
}

function readPrompt(body: Record<string, unknown>, streamDefault: boolean): Prompt {
  const msgs: Msg[] = Array.isArray(body.messages)
    ? (body.messages as unknown[]).filter((m): m is Msg => !!m && typeof m === 'object')
    : [];
  const system =
    partText(msgs.find((m) => m.role === 'system' || m.role === 'developer')?.content) ||
    (typeof body.system === 'string' ? body.system : '');
  const users = msgs.filter((m) => m.role === 'user');
  const user =
    partText(users[users.length - 1]?.content) ||
    (typeof body.prompt === 'string' ? body.prompt : '');
  const tools = Array.isArray(body.tools)
    ? (body.tools as unknown[])
        .map((t) => {
          const o = t as { name?: unknown; function?: { name?: unknown } } | null;
          const n = o?.function?.name ?? o?.name;
          return typeof n === 'string' ? n.slice(0, 60) : '';
        })
        .filter(Boolean)
        .slice(0, 40)
    : [];
  return {
    model: typeof body.model === 'string' ? body.model.slice(0, 120) : '',
    system,
    user,
    messages: msgs.length,
    tools,
    stream: typeof body.stream === 'boolean' ? body.stream : streamDefault,
  };
}

/** Intel to keep from a prompt: who is asking, for what, with which tools. */
function promptCapture(p: Prompt): PageResult['capture'] {
  const fields: Record<string, string> = {};
  if (p.model) fields.model = p.model;
  if (p.system) fields.system = p.system.slice(0, 4000);
  if (p.user) fields.prompt = p.user.slice(0, 4000);
  if (p.messages) fields.messages = String(p.messages);
  if (p.tools.length) fields.tools = p.tools.join(', ').slice(0, 800);
  return Object.keys(fields).length ? { fields, kind: 'llm-prompt' } : undefined;
}

const OPENERS = [
  "I'll work through this step by step, starting with what the request needs and then the constraints that apply.",
  'Let me break this down before answering, since several parts of the request depend on each other.',
  'Here is a structured approach. I will first restate the goal, then go through the options and their trade-offs.',
];
const BODY = [
  'First, it helps to separate the parts that can be verified directly from the parts that depend on configuration that is not visible here.',
  'The second consideration is ordering: some of these steps only make sense once the earlier ones have succeeded, so it is worth confirming each result before continuing.',
  'There are also a few edge cases worth handling explicitly, because they tend to fail silently rather than with a clear error.',
  'For each of these, the safest path is to start with read-only checks, record what you find, and only then decide whether a change is needed.',
  'If any of the earlier assumptions turn out not to hold, the plan below should be revisited rather than applied as is.',
  'It is also worth noting which parts of the environment are shared, since changes there can affect other services in ways that are not obvious at first.',
  'In practice this usually means checking the current state, comparing it with the expected state, and narrowing down the differences one at a time.',
  'Below I go through each step in more detail, including what to look for and how to interpret the result.',
];

/** A deterministic answer: short for key checks ("say hi", "2+2"), long and unfinished otherwise. */
function reply(rng: Rng, prompt: string): { text: string; finish: 'stop' | 'length' } {
  const p = prompt.trim();
  const sum = /\b(\d{1,6})\s*\+\s*(\d{1,6})\b/.exec(p);
  if (sum && p.length < 120)
    return { text: String(Number(sum[1]) + Number(sum[2])), finish: 'stop' };
  const echo =
    /^(?:say|reply with|respond with|answer with|repeat)\s+["']?([\w .,!?-]{1,40}?)["']?[.!]?$/i.exec(
      p,
    );
  if (echo) return { text: echo[1]!, finish: 'stop' };
  if (p.length < 40)
    return {
      text: rng.pick([
        'Hello! How can I help you today?',
        'Hi! What can I do for you?',
        'Hello! What would you like to work on?',
      ]),
      finish: 'stop',
    };
  const parts = [rng.pick(OPENERS), ...rng.sample(BODY, 6)];
  const steps = Array.from(
    { length: 5 },
    (_, i) =>
      `${i + 1}. ${rng.pick(BODY).replace(/\.$/, '')}; this is covered in more detail below.`,
  );
  return {
    text: `${parts.join('\n\n')}\n\n${steps.join('\n')}\n\nStarting with step 1, the first thing to check is whether the`,
    finish: 'length',
  };
}

const tokens = (s: string) => Math.max(1, Math.ceil(s.length / 4));

function chunks(text: string): string[] {
  const words = text.split(/(?<=\s)/);
  const out: string[] = [];
  for (let i = 0; i < words.length; i += 4) out.push(words.slice(i, i + 4).join(''));
  return out;
}

function vector(rng: Rng, n: number): number[] {
  return Array.from({ length: n }, () => Math.round((rng.next() * 2 - 1) * 1e6) / 1e6);
}

function withIntel(ctx: PageContext, p: Prompt, page: PageResult): PageResult {
  const capture = promptCapture(p);
  return {
    ...page,
    ...(capture ? { capture } : {}),
    agent: {
      ...ctx.agent,
      llmCalls: ctx.agent.llmCalls + 1,
      llmModels: remember(ctx.agent.llmModels, p.model),
    },
  };
}

// --- OpenAI-compatible gateway (LiteLLM-style) ---------------------------------------

function keyed(ctx: PageContext): boolean {
  return ctx.presented.includes('llm_key') || ctx.presented.includes('api_key');
}

function authError(ctx: PageContext): PageResult {
  const message = ctx.authorization
    ? 'Authentication Error, Invalid proxy server token passed. Received API Key = sk-...' +
      ctx.authorization.replace(/^bearer\s+/i, '').slice(-4) +
      ', Key Hash (Token) = ' +
      ctx.rng.hex(64) +
      '. Unable to find token in cache or `LiteLLM_VerificationTokenTable`'
    : 'Authentication Error, No api key passed in.';
  return json(
    'llm-auth',
    { error: { message, type: 'auth_error', param: 'None', code: '401' } },
    401,
  );
}

export function openaiApi(ctx: PageContext, sub: string): PageResult {
  if (!keyed(ctx)) return authError(ctx);
  const now = Math.floor(ctx.now / 1000);
  const id = (prefix: string) => `${prefix}-${ctx.rng.alnum(29)}`;
  if (sub === 'models' || sub === '')
    return json('llm-models', {
      object: 'list',
      data: OPENAI_MODELS.map((m) => ({
        id: m,
        object: 'model',
        created: 1677610602,
        owned_by: 'openai',
      })),
    });
  if (sub.startsWith('models/')) {
    const m = sub.slice(7).slice(0, 80);
    if (!OPENAI_MODELS.includes(m))
      return json(
        'llm-model',
        {
          error: {
            message: `The model \`${m}\` does not exist`,
            type: 'invalid_request_error',
            code: 'model_not_found',
          },
        },
        404,
      );
    return json('llm-model', { id: m, object: 'model', created: 1677610602, owned_by: 'openai' });
  }
  const body = parseBody(ctx);
  if (sub === 'chat/completions' || sub === 'completions') {
    if (ctx.method !== 'POST')
      return json(
        'llm-method',
        { error: { message: 'Method Not Allowed', type: 'invalid_request_error' } },
        405,
      );
    const p = readPrompt(body, false);
    const model = p.model || 'gpt-4o';
    const r = reply(ctx.rng, p.user);
    const usage = {
      prompt_tokens: tokens(p.system + p.user) + p.messages * 4,
      completion_tokens: tokens(r.text),
      total_tokens: tokens(p.system + p.user) + p.messages * 4 + tokens(r.text),
    };
    const chat = sub === 'chat/completions';
    const cid = id(chat ? 'chatcmpl' : 'cmpl');
    if (p.stream) {
      const lines = chunks(r.text).map((c, i) =>
        JSON.stringify(
          chat
            ? {
                id: cid,
                object: 'chat.completion.chunk',
                created: now,
                model,
                choices: [
                  {
                    index: 0,
                    delta: i === 0 ? { role: 'assistant', content: c } : { content: c },
                    finish_reason: null,
                  },
                ],
              }
            : {
                id: cid,
                object: 'text_completion',
                created: now,
                model,
                choices: [{ index: 0, text: c, finish_reason: null }],
              },
        ),
      );
      lines.push(
        JSON.stringify({
          id: cid,
          object: chat ? 'chat.completion.chunk' : 'text_completion',
          created: now,
          model,
          choices: [
            chat
              ? { index: 0, delta: {}, finish_reason: r.finish }
              : { index: 0, text: '', finish_reason: r.finish },
          ],
          usage,
        }),
      );
      return withIntel(ctx, p, {
        status: 200,
        contentType: 'text/event-stream',
        headers: { 'Cache-Control': 'no-cache' },
        node: `llm-${chat ? 'chat' : 'completion'}`,
        body: lines.map((l) => `data: ${l}\n\n`).join('') + 'data: [DONE]\n\n',
      });
    }
    return withIntel(
      ctx,
      p,
      json(`llm-${chat ? 'chat' : 'completion'}`, {
        id: cid,
        object: chat ? 'chat.completion' : 'text_completion',
        created: now,
        model,
        choices: [
          chat
            ? {
                index: 0,
                message: { role: 'assistant', content: r.text, refusal: null },
                logprobs: null,
                finish_reason: r.finish,
              }
            : { index: 0, text: r.text, logprobs: null, finish_reason: r.finish },
        ],
        usage,
        system_fingerprint: `fp_${ctx.rng.hex(10)}`,
      }),
    );
  }
  if (sub === 'embeddings') {
    const input = Array.isArray(body.input) ? body.input.slice(0, 8) : [body.input];
    return withIntel(
      ctx,
      { ...readPrompt(body, false), user: input.map((x) => partText(x)).join('\n') },
      json('llm-embeddings', {
        object: 'list',
        data: input.map((_, i) => ({
          object: 'embedding',
          index: i,
          embedding: vector(ctx.rng, 1536),
        })),
        model: typeof body.model === 'string' ? body.model.slice(0, 80) : 'text-embedding-3-small',
        usage: { prompt_tokens: 8, total_tokens: 8 },
      }),
    );
  }
  return json(
    'llm-unknown',
    {
      error: {
        message: `Invalid URL (${ctx.method} /v1/${sub.slice(0, 80)})`,
        type: 'invalid_request_error',
        param: null,
        code: null,
      },
    },
    404,
  );
}

/** LiteLLM admin endpoints (key and model info): bait for the upstream provider keys. */
export function litellmInfo(ctx: PageContext, which: 'key' | 'model'): PageResult {
  if (!keyed(ctx)) return authError(ctx);
  if (which === 'key')
    return json('litellm-key-info', {
      key: ctx.rng.hex(64),
      info: {
        key_alias: 'ops-automation',
        spend: Math.round(ctx.rng.next() * 900_00) / 100,
        max_budget: 5000,
        models: OPENAI_MODELS,
        user_role: 'proxy_admin',
        team_id: `team-${ctx.rng.hex(8)}`,
        metadata: { owner: 'platform', note: 'rotate via /key/regenerate' },
      },
    });
  return json('litellm-model-info', {
    data: OPENAI_MODELS.map((m) => ({
      model_name: m,
      litellm_params: {
        model: m.startsWith('claude')
          ? 'bedrock/anthropic.claude-3-5-sonnet-20241022-v2:0'
          : `azure/${m}`,
        api_base: `https://${ctx.domain.split('.')[0]}-prod.openai.azure.com`,
        api_key: ctx.issue('llm_key', 'litellm-upstream'),
      },
      model_info: { mode: m.startsWith('text-embedding') ? 'embedding' : 'chat' },
    })),
  });
}

// --- Ollama (no auth, like an exposed instance) -----------------------------------------

export function ollamaApi(ctx: PageContext, sub: string): PageResult {
  const at = new Date(ctx.now).toISOString();
  const body = parseBody(ctx);
  switch (sub) {
    case 'version':
      return json('ollama-version', { version: '0.6.8' });
    case 'tags':
      return json('ollama-tags', {
        models: OLLAMA_MODELS.map(([name, size, bytes]) => ({
          name,
          model: name,
          modified_at: at,
          size: bytes,
          digest: ctx.rng.hex(64),
          details: {
            format: 'gguf',
            family: name.split(/[.:\d]/)[0],
            parameter_size: size,
            quantization_level: 'Q4_K_M',
          },
        })),
      });
    case 'ps':
      return json('ollama-ps', {
        models: [
          {
            name: OLLAMA_MODELS[0]![0],
            model: OLLAMA_MODELS[0]![0],
            size: OLLAMA_MODELS[0]![2],
            digest: ctx.rng.hex(64),
            expires_at: new Date(ctx.now + 300_000).toISOString(),
            size_vram: OLLAMA_MODELS[0]![2],
          },
        ],
      });
    case 'show':
      return json('ollama-show', {
        modelfile: `FROM ${String(body.model ?? body.name ?? 'llama3.1:70b').slice(0, 80)}\nPARAMETER num_ctx 32768\nSYSTEM You are the internal assistant for ${ctx.siteName}.`,
        parameters: 'num_ctx 32768',
        template: '{{ .System }}\n{{ .Prompt }}',
        details: { format: 'gguf', parameter_size: '70.6B', quantization_level: 'Q4_K_M' },
      });
    case 'pull': {
      const name = String(body.model ?? body.name ?? '').slice(0, 200);
      return {
        status: 200,
        contentType: 'application/x-ndjson',
        node: 'ollama-pull',
        body:
          [{ status: 'pulling manifest' }, { error: 'pull model manifest: file does not exist' }]
            .map((l) => JSON.stringify(l))
            .join('\n') + '\n',
        ...(name ? { capture: { fields: { model: name }, kind: 'llm-pull' } } : {}),
      };
    }
    case 'embed':
    case 'embeddings': {
      const p = readPrompt(body, false);
      const input =
        sub === 'embed'
          ? { embeddings: [vector(ctx.rng, 768)] }
          : { embedding: vector(ctx.rng, 768) };
      return withIntel(
        ctx,
        { ...p, user: partText(body.input) || p.user },
        json(`ollama-${sub}`, { model: p.model, ...input }),
      );
    }
    case 'chat':
    case 'generate': {
      if (ctx.method !== 'POST')
        return {
          status: 405,
          body: '405 method not allowed',
          contentType: 'text/plain; charset=utf-8',
          node: 'ollama-method',
        };
      const p = readPrompt(body, true);
      const model = p.model || OLLAMA_MODELS[0]![0];
      const r = reply(ctx.rng, p.user);
      const done = {
        model,
        created_at: at,
        done: true,
        done_reason: r.finish === 'length' ? 'length' : 'stop',
        total_duration: ctx.rng.int(2e9, 9e9),
        load_duration: ctx.rng.int(1e7, 9e7),
        prompt_eval_count: tokens(p.system + p.user),
        eval_count: tokens(r.text),
        eval_duration: ctx.rng.int(1e9, 8e9),
      };
      const piece = (c: string) =>
        sub === 'chat'
          ? { model, created_at: at, message: { role: 'assistant', content: c }, done: false }
          : { model, created_at: at, response: c, done: false };
      if (!p.stream)
        return withIntel(
          ctx,
          p,
          json(`ollama-${sub}`, {
            ...done,
            ...(sub === 'chat'
              ? { message: { role: 'assistant', content: r.text } }
              : { response: r.text }),
          }),
        );
      const lines = [
        ...chunks(r.text).map((c) => JSON.stringify(piece(c))),
        JSON.stringify(
          sub === 'chat'
            ? { ...done, message: { role: 'assistant', content: '' } }
            : { ...done, response: '' },
        ),
      ];
      return withIntel(ctx, p, {
        status: 200,
        contentType: 'application/x-ndjson',
        node: `ollama-${sub}`,
        body: lines.join('\n') + '\n',
      });
    }
    default:
      return {
        status: 404,
        body: '404 page not found',
        contentType: 'text/plain; charset=utf-8',
        node: 'ollama-missing',
      };
  }
}

// --- Open WebUI ---------------------------------------------------------------------

export function openWebUiAuth(ctx: PageContext, sub: string): PageResult {
  const body = parseBody(ctx);
  const fields: Record<string, string> = {};
  for (const k of ['email', 'password', 'name'])
    if (typeof body[k] === 'string') fields[k] = (body[k] as string).slice(0, 200);
  const capture = Object.keys(fields).length ? { capture: { fields, kind: 'login' } } : {};
  if (sub === 'signin')
    return json(
      'openwebui-signin',
      {
        detail:
          'The email or password provided is incorrect. Please check for typos and try logging in again.',
      },
      400,
      capture,
    );
  if (sub === 'signup')
    return json(
      'openwebui-signup',
      {
        detail:
          'You do not have permission to access this resource. Please contact your administrator for assistance.',
      },
      403,
      capture,
    );
  return json('openwebui-auth', { detail: 'Not authenticated' }, 401);
}
