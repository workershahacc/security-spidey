// A page with a signup form. Every request is appended to the log file given as the first argument.
import { appendFileSync } from 'node:fs';
import { createServer } from 'node:http';

const log = process.argv[2];
const server = createServer((req, res) => {
  appendFileSync(log, `${req.method} ${req.url}\n`);
  res.writeHead(200, { 'content-type': 'text/html' });
  res.end('<!doctype html><a href="/about">about</a><form method="post" action="/signup"><input name="email"><button>Join</button></form><form action="/search"><input name="q"><button>Go</button></form>');
});
server.listen(0, '127.0.0.1', () => console.log(server.address().port));
