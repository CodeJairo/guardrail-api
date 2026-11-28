import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import {
  buildRequestUrl,
  createHttpClient,
  describeNetworkError,
  HttpStatusError,
  isNetworkError,
  isTimeoutError,
  USER_AGENT,
} from '../../src/engine/http-client.js';

interface Recorded {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

function startServer() {
  const requests: Recorded[] = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      requests.push({ method: req.method || 'GET', url: req.url || '/', headers: req.headers, body });
      const pathname = new URL(req.url || '/', 'http://localhost').pathname;

      switch (pathname) {
        case '/json':
          return void res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' }).end('{"ok":true}');
        case '/problem':
          return void res.writeHead(400, { 'Content-Type': 'application/problem+json' }).end('{"title":"bad"}');
        case '/bad-json':
          return void res.writeHead(200, { 'Content-Type': 'application/json' }).end('{not json');
        case '/text':
          return void res.writeHead(500, { 'Content-Type': 'text/plain' }).end('boom');
        case '/redirect':
          return void res.writeHead(302, { Location: '/json' }).end();
        case '/headers':
          res.setHeader('X-Multi', ['a', 'b']);
          res.setHeader('Set-Cookie', ['a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT', 'b=2; HttpOnly']);
          return void res.writeHead(204).end();
        case '/big':
          res.writeHead(200, { 'Content-Type': 'application/json' });
          return void res.end('x'.repeat(4096));
        case '/slow':
          return void setTimeout(() => res.writeHead(200).end('late'), 500);
        default:
          return void res.writeHead(200).end('ok');
      }
    });
  });

  return new Promise<{ baseUrl: string; requests: Recorded[]; close: () => Promise<void> }>((resolve) => {
    server.listen(0, () => {
      const { port } = server.address() as AddressInfo;
      resolve({
        baseUrl: `http://127.0.0.1:${port}`,
        requests,
        close: () =>
          new Promise<void>((r) => {
            server.closeAllConnections();
            server.close(() => r());
          }),
      });
    });
  });
}

async function unusedBaseUrl(): Promise<string> {
  const server = http.createServer();
  await new Promise<void>((r) => server.listen(0, () => r()));
  const { port } = server.address() as AddressInfo;
  await new Promise<void>((r) => server.close(() => r()));
  return `http://127.0.0.1:${port}`;
}

describe('fetch-based HTTP client', () => {
  let server: Awaited<ReturnType<typeof startServer>>;

  beforeAll(async () => {
    server = await startServer();
  });

  afterAll(async () => {
    await server.close();
  });

  it('parses JSON bodies (including +json types) and keeps text otherwise', async () => {
    const client = createHttpClient({ baseUrl: server.baseUrl });

    const json = await client.request({ method: 'get', url: '/json' });
    expect(json.status).toBe(200);
    expect(json.data).toEqual({ ok: true });

    const problem = await client.request({ method: 'get', url: '/problem' });
    expect(problem.status).toBe(400);
    expect(problem.data).toEqual({ title: 'bad' });

    expect((await client.request({ method: 'get', url: '/bad-json' })).data).toBe('{not json');

    const text = await client.request({ method: 'get', url: '/text' });
    expect(text.status).toBe(500);
    expect(text.data).toBe('boom');
  });

  it('does not follow redirects', async () => {
    const client = createHttpClient({ baseUrl: server.baseUrl });
    server.requests.length = 0;
    const res = await client.request({ method: 'get', url: '/redirect' });
    expect(res.status).toBe(302);
    expect(res.headers.location).toBe('/json');
    expect(server.requests.map((r) => r.url)).toEqual(['/redirect']);
  });

  it('exposes lower-case headers, joins repeated ones and keeps Set-Cookie values apart', async () => {
    const client = createHttpClient({ baseUrl: server.baseUrl });
    const res = await client.request({ method: 'get', url: '/headers' });
    expect(res.status).toBe(204);
    expect(res.headers['x-multi']).toBe('a, b');
    expect(res.setCookies).toEqual(['a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT', 'b=2; HttpOnly']);
    expect(res.headers['set-cookie']).toContain('b=2; HttpOnly');
    expect(Object.keys(res.headers).every((k) => k === k.toLowerCase())).toBe(true);
  });

  it('sends User-Agent, custom headers, query params and JSON bodies', async () => {
    const client = createHttpClient({
      baseUrl: `${server.baseUrl}/`,
      customHeaders: { 'X-Trace': 't1' },
      allowDestructive: true,
    });
    server.requests.length = 0;
    await client.request({
      method: 'post',
      url: 'echo?fixed=1',
      params: { q: "' OR '1'='1", tags: ['a', 'b'], skip: undefined },
      data: { a: 1 },
    });
    await client.request({ method: 'put', url: '/echo', data: 'raw', headers: { 'Content-Type': 'text/plain' } });

    const [post, put] = server.requests;
    expect(post.method).toBe('POST');
    expect(post.headers['user-agent']).toBe(USER_AGENT);
    expect(post.headers['x-trace']).toBe('t1');
    expect(post.headers['content-type']).toBe('application/json');
    expect(post.body).toBe('{"a":1}');
    const url = new URL(post.url, 'http://x');
    expect(url.pathname).toBe('/echo');
    expect(url.searchParams.get('fixed')).toBe('1');
    expect(url.searchParams.get('q')).toBe("' OR '1'='1");
    expect(url.searchParams.getAll('tags')).toEqual(['a', 'b']);
    expect(url.searchParams.has('skip')).toBe(false);

    expect(put.body).toBe('raw');
    expect(put.headers['content-type']).toBe('text/plain');
  });

  it('truncates bodies over the size limit', async () => {
    const client = createHttpClient({ baseUrl: server.baseUrl, maxResponseBytes: 1000 });
    const res = await client.request({ method: 'get', url: '/big' });
    expect(res.status).toBe(200);
    expect(res.bodyTruncated).toBe(true);
    expect(res.data).toHaveLength(1000);
  });

  it('only rejects on status when a validateStatus callback is given', async () => {
    const client = createHttpClient({ baseUrl: server.baseUrl });
    const err = await client
      .request({ method: 'get', url: '/text', validateStatus: (s) => s < 500 })
      .catch((e) => e);
    expect(err).toBeInstanceOf(HttpStatusError);
    expect(err.response.status).toBe(500);
    expect(isNetworkError(err)).toBe(false);
    expect(client.getStats()).toMatchObject({ sent: 1, responded: 1, networkErrors: 0 });
  });

  it('classifies timeouts as network errors', async () => {
    const client = createHttpClient({ baseUrl: server.baseUrl, timeout: 5000 });
    const err = await client.request({ method: 'get', url: '/slow', timeout: 50 }).catch((e) => e);
    expect(isNetworkError(err)).toBe(true);
    expect(isTimeoutError(err)).toBe(true);
    expect(describeNetworkError(err)).toBe('timeout of 50ms exceeded');
    expect(client.getStats()).toMatchObject({ sent: 1, responded: 0, networkErrors: 1, timeouts: 1 });
  });

  it('classifies refused connections as network errors with their code', async () => {
    const client = createHttpClient({ baseUrl: await unusedBaseUrl() });
    const err = await client.request({ method: 'get', url: '/' }).catch((e) => e);
    expect(isNetworkError(err)).toBe(true);
    expect(isTimeoutError(err)).toBe(false);
    expect(describeNetworkError(err)).toBe('ECONNREFUSED');
    expect(client.getStats()).toMatchObject({ sent: 1, responded: 0, networkErrors: 1, timeouts: 0 });
  });

  it('does not treat programming errors as network errors', async () => {
    const client = createHttpClient({ baseUrl: server.baseUrl });
    const err = await client.request({ method: 'get', url: '/', data: { a: 1 } }).catch((e) => e);
    expect(err).toBeInstanceOf(Error);
    expect(isNetworkError(err)).toBe(false);
    expect(client.getStats().sent).toBe(0);
  });

  it('sends TRACE (forbidden by fetch) through node:http with the same header handling', async () => {
    const client = createHttpClient({
      baseUrl: server.baseUrl,
      customHeaders: { Authorization: 'Bearer secret', 'X-Trace': 't1' },
      allowDestructive: true,
    });
    server.requests.length = 0;

    const res = await client.request({ method: 'trace', url: '/headers', withoutCredentials: true });
    expect(res.status).toBe(204);
    expect(res.headers['x-multi']).toBe('a, b');
    expect(res.setCookies).toHaveLength(2);

    const [trace] = server.requests;
    expect(trace.method).toBe('TRACE');
    expect(trace.headers['user-agent']).toBe(USER_AGENT);
    expect(trace.headers['x-trace']).toBe('t1');
    expect(trace.headers.authorization).toBeUndefined();
    expect(client.getStats()).toMatchObject({ sent: 1, responded: 1, statusCodes: { '204': 1 } });
  });

  it('keeps safe mode, timeouts and network errors for TRACE', async () => {
    const safe = createHttpClient({ baseUrl: server.baseUrl });
    await expect(safe.request({ method: 'trace', url: '/' })).rejects.toThrow(/safe mode/);

    const slow = createHttpClient({ baseUrl: server.baseUrl, allowDestructive: true });
    const timeout = await slow.request({ method: 'trace', url: '/slow', timeout: 50 }).catch((e) => e);
    expect(isTimeoutError(timeout)).toBe(true);

    const refused = createHttpClient({ baseUrl: await unusedBaseUrl(), allowDestructive: true });
    const err = await refused.request({ method: 'trace', url: '/' }).catch((e) => e);
    expect(isNetworkError(err)).toBe(true);
    expect(describeNetworkError(err)).toBe('ECONNREFUSED');
  });
});

describe('buildRequestUrl', () => {
  it('joins relative URLs to the base and keeps absolute ones', () => {
    expect(buildRequestUrl('http://h/api', '/pets')).toBe('http://h/api/pets');
    expect(buildRequestUrl('http://h/api', 'pets')).toBe('http://h/api/pets');
    expect(buildRequestUrl('http://h/api', 'https://other/x')).toBe('https://other/x');
    expect(buildRequestUrl('http://h', '/p?a=1', { b: 2 })).toBe('http://h/p?a=1&b=2');
  });
});
