import test from "node:test";
import assert from "node:assert/strict";
import {
  canManageProxyCard,
  resolveExportWithFallback,
  suggestClonedNodeName,
} from "./nodeClone.mjs";

test("suggestClonedNodeName appends -copy when available", () => {
  assert.equal(suggestClonedNodeName("HK Edge 01", ["HK Edge 01"]), "HK Edge 01-copy");
  assert.equal(suggestClonedNodeName("香港节点", []), "香港节点-copy");
});

test("suggestClonedNodeName increments -copy-2, -copy-3 when taken", () => {
  assert.equal(
    suggestClonedNodeName("HK-01", ["HK-01", "HK-01-copy"]),
    "HK-01-copy-2",
  );
  assert.equal(
    suggestClonedNodeName("HK-01", ["HK-01", "HK-01-copy", "HK-01-copy-2", "HK-01-copy-3"]),
    "HK-01-copy-4",
  );
  assert.equal(
    suggestClonedNodeName("  US Node  ", ["US Node-copy"]),
    "US Node-copy-2",
  );
});

test("suggestClonedNodeName handles blank or missing source name", () => {
  assert.equal(suggestClonedNodeName("", []), "node-copy");
  assert.equal(suggestClonedNodeName("   ", ["node-copy"]), "node-copy-2");
});

test("canManageProxyCard returns true only for concrete managed nodes", () => {
  const sampleNode = { type: "vless", name: "HK-01", server: "1.2.3.4", port: 443 };
  assert.equal(canManageProxyCard(sampleNode, "VLESS"), true);
  assert.equal(canManageProxyCard(sampleNode, undefined), true);
  assert.equal(canManageProxyCard(undefined, "Direct"), false);
  assert.equal(canManageProxyCard(null, "Reject"), false);
  assert.equal(canManageProxyCard(sampleNode, "Direct"), false);
  assert.equal(canManageProxyCard(sampleNode, "Reject"), false);
  assert.equal(canManageProxyCard(sampleNode, "Selector"), false);
  assert.equal(canManageProxyCard(sampleNode, "URLTest"), false);
  assert.equal(canManageProxyCard(sampleNode, "Fallback"), false);
  assert.equal(canManageProxyCard(sampleNode, "LoadBalance"), false);
});

test("resolveExportWithFallback returns unredacted payload on 200", async () => {
  const calls = [];
  const res = await resolveExportWithFallback(
    async (name, includeSensitive) => {
      calls.push({ name, includeSensitive });
      return { name, protocol: "vless", uri: "vless://real", yaml: "name: real", redacted: !includeSensitive };
    },
    "HK-01",
    (err) => err?.status === 403,
  );
  assert.deepEqual(calls, [{ name: "HK-01", includeSensitive: true }]);
  assert.equal(res.fellBackToRedacted, false);
  assert.equal(res.payload.redacted, false);
  assert.equal(res.payload.uri, "vless://real");
});

test("resolveExportWithFallback falls back to includeSensitive=false on 403", async () => {
  const calls = [];
  const res = await resolveExportWithFallback(
    async (name, includeSensitive) => {
      calls.push({ name, includeSensitive });
      if (includeSensitive) {
        const err = new Error("Forbidden");
        err.status = 403;
        throw err;
      }
      return { name, protocol: "vless", uri: "vless://***REDACTED***", yaml: "redacted", redacted: true };
    },
    "HK-01",
    (err) => err?.status === 403,
  );
  assert.deepEqual(calls, [
    { name: "HK-01", includeSensitive: true },
    { name: "HK-01", includeSensitive: false },
  ]);
  assert.equal(res.fellBackToRedacted, true);
  assert.equal(res.payload.redacted, true);
});

test("resolveExportWithFallback rethrows non-403 errors without retrying", async () => {
  const calls = [];
  await assert.rejects(
    resolveExportWithFallback(
      async (name, includeSensitive) => {
        calls.push({ name, includeSensitive });
        const err = new Error("Not found");
        err.status = 404;
        throw err;
      },
      "MissingNode",
      (err) => err?.status === 403,
    ),
    /Not found/,
  );
  assert.deepEqual(calls, [{ name: "MissingNode", includeSensitive: true }]);
});
