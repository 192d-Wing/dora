import assert from "node:assert/strict";
import { afterEach, beforeEach, test } from "node:test";
import { editableConfig, keepsHiddenKeys, listAll, pendingCandidates, stageConfig, type ConfigCandidate } from "../src/api.ts";

const candidate = (candidate_id: string, status: string) =>
  ({ candidate_id, status, created_at: "" }) as ConfigCandidate;

const realFetch = globalThis.fetch;
let requests: string[];
let answers: Record<string, unknown>;

beforeEach(() => {
  requests = [];
  answers = {};
  (globalThis as any).localStorage = { getItem: () => null };
  (globalThis as any).window = { location: { origin: "http://dora" } };
  globalThis.fetch = (async (url: unknown, init?: RequestInit) => {
    const path = new URL(String(url), "http://dora").pathname;
    const request = `${init?.method ?? "GET"} ${path}`;
    requests.push(request);
    return Response.json(answers[request]);
  }) as typeof fetch;
});
afterEach(() => {
  globalThis.fetch = realFetch;
});

test("candidates older than the last activated one are not pending", () => {
  const list = [candidate("d", "invalid"), candidate("c", "valid"), candidate("b", "activated"), candidate("a", "valid")];
  assert.deepEqual(pendingCandidates(list).map((c) => c.candidate_id), ["c"]);
  assert.deepEqual(pendingCandidates(list.slice(3)).map((c) => c.candidate_id), ["a"]);
});

test("a config with hidden keys is only sent to a dora that keeps them", async () => {
  const document = { v4: { ddns: { tsig_keys: { k: { data: "**REDACTED**" } } } } };
  answers["GET /v1/server"] = { version: "0.10.0" };
  await assert.rejects(stageConfig(document), /TSIG/);
  assert.deepEqual(requests, ["GET /v1/server"]);

  answers["GET /v1/server"] = { version: "0.11.0" };
  answers["POST /v1/config/candidates"] = { operation_id: "x", status: "accepted" };
  answers["GET /v1/config/candidates/x"] = candidate("x", "valid");
  await stageConfig(document);
  assert.ok(requests.includes("POST /v1/config/candidates"));
});

test("dora keeps hidden keys after 0.10.0", () => {
  for (const version of ["0.10.1", "0.11.0", "1.0.0", "1.0.0-rc.1"]) assert.ok(keepsHiddenKeys(version), version);
  for (const version of ["0.10.0", "0.9.9", "0.2.0", "", "unknown"]) assert.ok(!keepsHiddenKeys(version), version);
});

test("staging reports why dora rejects a config", async () => {
  answers["POST /v1/config/candidates"] = { operation_id: "x", status: "accepted" };
  answers["GET /v1/config/candidates/x"] = {
    ...candidate("x", "invalid"),
    validation: [{ level: "error", message: "bad range" }],
  };
  await assert.rejects(stageConfig({}), /bad range/);
  answers["GET /v1/config/candidates/x"] = candidate("x", "valid");
  await stageConfig({});
});

test("an edit starts from the staged config, if there is one", async () => {
  answers["GET /v1/config"] = { version: "1", redacted: true, document: { from: "active" } };
  answers["GET /v1/config/candidates"] = { meta: {}, items: [] };
  assert.deepEqual((await editableConfig()).config.document, { from: "active" });
  answers["GET /v1/config/candidates"] = { meta: {}, items: [candidate("x", "valid")] };
  answers["GET /v1/config/candidates/x"] = { ...candidate("x", "valid"), document: { from: "staged" } };
  const { config, staged } = await editableConfig();
  assert.deepEqual(config.document, { from: "staged" });
  assert.equal(staged, true);
});

test("a list is read to its end", async () => {
  const all = Array.from({ length: 2500 }, (_, i) => i);
  const page = async (params?: Record<string, string>) => {
    const offset = Number(params?.offset);
    const items = all.slice(offset, offset + Number(params?.limit));
    return { meta: { total: all.length } as any, items };
  };
  assert.deepEqual(await listAll(page), all);
});
