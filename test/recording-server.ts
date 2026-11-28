import http from 'node:http';
import type { AddressInfo } from 'node:net';

export interface RecordedRequest {
  method: string;
  path: string;
  query: URLSearchParams;
  headers: http.IncomingHttpHeaders;
  body: string;
}

export interface StubResponse {
  status: number;
  headers?: Record<string, string>;
  /** Objects are sent as JSON (with a JSON content type unless one is given). */
  body?: unknown;
}

export interface RecordingServer {
  baseUrl: string;
  requests: RecordedRequest[];
  close: () => Promise<void>;
}

/** Test HTTP server on an ephemeral port (0) that records every request it receives. */
export function startRecordingServer(
  handler: (req: RecordedRequest) => StubResponse
): Promise<RecordingServer> {
  const requests: RecordedRequest[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url || '/', 'http://localhost');
      const recorded: RecordedRequest = {
        method: req.method || 'GET',
        path: url.pathname,
        query: url.searchParams,
        headers: req.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      };
      requests.push(recorded);

      const stub = handler(recorded);
      const headers: Record<string, string> = { ...stub.headers };
      let body = '';
      if (typeof stub.body === 'string') {
        body = stub.body;
      } else if (stub.body !== undefined) {
        body = JSON.stringify(stub.body);
        headers['Content-Type'] ??= 'application/json';
      }
      res.writeHead(stub.status, headers).end(body);
    });
  });

  return new Promise((resolve) => {
    server.listen(0, () => {
      const { port } = server.address() as AddressInfo;
      resolve({
        baseUrl: `http://localhost:${port}`,
        requests,
        close: () => new Promise<void>((r) => server.close(() => r())),
      });
    });
  });
}
