import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFile } from "node:fs/promises";
import worker from "../src/index.js";

async function database() {
  const db = new DatabaseSync(":memory:");
  // Exercise the production SQL against SQLite, rather than imitating query results.
  db.exec(await readFile(new URL("../schema.sql", import.meta.url), "utf8"));
  return { db, env: { LOG_API_TOKEN: "test-only", VISITOR_DB: {
    async batch(statements) { return Promise.all(statements.map(statement => statement.run())); },
    prepare(sql) {
      let params = [];
      const execute = () => db.prepare(sql);
      // D1's numbered placeholders bind positional values; node:sqlite uses named bindings.
      const bindings = () => Object.fromEntries(params.map((value, i) => [String(i + 1), value]));
      return {
        bind(...values) { params = values; return this; },
        async first() { return execute().get(bindings()) ?? null; },
        async all() { return { results: execute().all(bindings()) }; },
        async run() { return { meta: execute().run(bindings()) }; },
      };
    },
  } } };
}

function request(query, authorized = true) {
  return new Request(`https://matspoems.com/_visitor-export?${query}`, { headers: authorized ? { Authorization: "Bearer test-only" } : {} });
}

test("export requires authentication and rejects SQL table injection", async () => {
  const { db, env } = await database();
  try {
    assert.equal((await worker.fetch(request("", false), env, {})).status, 401);
    const bad = request("table=visits%3BDROP%20TABLE%20visits");
    assert.equal((await worker.fetch(bad, env, {})).status, 400);
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM visits").get().n, 0);
  } finally { db.close(); }
});

test("keyset export includes old bot and blocked records and excludes new inserts until next export", async () => {
  const { db, env } = await database();
  try {
    const insert = db.prepare("INSERT INTO visits (visited_at, ip_address, path, category) VALUES ('2020-01-01T00:00:00Z', '203.0.113.1', '/', ?)");
    for (let i = 0; i < 7; i++) insert.run(i % 2 ? "bot" : "uncertain");
    const first = await (await worker.fetch(request("limit=3"), env, {})).json();
    assert.equal(first.through, 7);
    insert.run("bot");
    const rows = [...first.records];
    let cursor = first.next_cursor;
    while (cursor !== null) {
      const page = await (await worker.fetch(request(`limit=3&after=${cursor}&through=${first.through}`), env, {})).json();
      rows.push(...page.records);
      cursor = page.next_cursor;
    }
    assert.deepEqual(rows.map(row => row.id), [1, 2, 3, 4, 5, 6, 7]);
    assert.equal(rows.filter(row => row.category === "bot").length, 3);
    db.exec("INSERT INTO security_events (occurred_at, ip_address, path, category) VALUES ('2020-01-01T00:00:00Z', '203.0.113.2', '/.env', 'scanner')");
    const blocked = await (await worker.fetch(request("table=security_events"), env, {})).json();
    assert.equal(blocked.records[0].category, "scanner");
  } finally { db.close(); }
});

test("scheduled reporting keeps old records in all six tables even with the former retention setting", async () => {
  const { db, env } = await database();
  try {
    db.exec(`
      INSERT INTO visits (visited_at, ip_address, path) VALUES ('2020-01-01T00:00:00Z', '203.0.113.1', '/');
      INSERT INTO security_events (occurred_at, ip_address, path, category) VALUES ('2020-01-01T00:00:00Z', '203.0.113.1', '/.env', 'scanner');
      INSERT INTO analytics_events (occurred_at, visitor_id, session_id, event_type, classifier_version) VALUES ('2020-01-01T00:00:00Z', 'v1', 's1', 'page_view', '3');
      INSERT INTO classification_events (occurred_at, visitor_id, session_id, event_type, classifier_version) VALUES ('2020-01-01T00:00:00Z', 'v1', 's1', 'observed', '3');
      INSERT INTO sessions (session_id, visitor_id, started_at, last_event_at, status, score, classifier_version) VALUES ('s1', 'v1', '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z', 'uncertain', 20, '3');
      INSERT INTO visitor_profiles (visitor_id, first_seen_at, last_seen_at) VALUES ('v1', '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z');
    `);
    let pending;
    await worker.scheduled({}, { ...env, RETENTION_DAYS: "1" }, { waitUntil(task) { pending = task; } });
    await pending;
    for (const table of ["visits", "security_events", "analytics_events", "classification_events", "sessions", "visitor_profiles"]) {
      assert.equal(db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n, 1, table);
    }
  } finally { db.close(); }
});

test("crawler page visits without Accept headers and HEAD visits are actually recorded", async () => {
  const { db, env } = await database();
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response("test page");
  try {
    for (const method of ["GET", "HEAD"]) {
      const pending = [];
      const req = new Request("https://matspoems.com/", { method, headers: { "User-Agent": "Googlebot", "CF-Connecting-IP": "203.0.113.7" } });
      req.cf = { botManagement: { verifiedBot: true } };
      assert.equal((await worker.fetch(req, env, { waitUntil(task) { pending.push(task); } })).status, 200);
      await Promise.all(pending);
    }
    const rows = db.prepare("SELECT category, verified_bot FROM visits").all();
    assert.equal(rows.length, 2);
    assert.ok(rows.every(row => row.category === "verified_bot" && row.verified_bot === 1));
  } finally { globalThis.fetch = originalFetch; db.close(); }
});
