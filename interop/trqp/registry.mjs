// A TRQP 2.0 trust registry for the Rust agent's tests: the stack consent-a-tron's registry runs
// (@cognitiveproof/cawg-trqp's HTTPTRQPService answering from @cognitiveproof/cawg-trqp-plugin-admin's grants,
// time-aware), with an in-memory store instead of MongoDB.
//
// Its authority is did:web for its host, with a DID document naming the registry and a governance framework, as
// consent-a-tron's registry publishes it. Tests manage grants over /test/*. Recognition: the authority recognizes
// did:web:peer.example to `govern` `consent`.
//
// Prints one JSON line when ready: {"ready":true,"url":…,"authority":…}.

import { HTTPTRQPService } from "@cognitiveproof/cawg-trqp";
import { AdminPolicyService, InMemoryAdminStore, RegistryAdmin } from "@cognitiveproof/cawg-trqp-plugin-admin";
import { createFeedTransportMetadata, createRecognitionResponse } from "@cognitiveproof/cawg-trqp-plugin-types";

const store = new InMemoryAdminStore();
const admin = new RegistryAdmin({ store, requestable: [], policyEpoch: "owt-test-v1" });

let authority = "";
const recognition = {
  transportMetadata: createFeedTransportMetadata({ mode: "http", integrity: "tls", available: true, channel: "live" }),
  async authorization() {
    throw new Error("not used");
  },
  async recognition(entityId, authorityId, action, resource) {
    const yes = authorityId === authority && entityId === "did:web:peer.example" && action === "govern" && resource === "consent";
    return createRecognitionResponse({ recognized: yes, reason: yes ? null : "not_recognized", evidence: yes ? ["recognition:peer"] : [] });
  },
};

const service = new HTTPTRQPService(new AdminPolicyService({ store, recognition }));
const app = service.app;

app.get("/.well-known/did.json", (_req, res) => {
  const url = `http://${_req.headers.host}`;
  res.json({
    "@context": ["https://www.w3.org/ns/did/v1"],
    id: authority,
    service: [
      { id: `${authority}#trqp`, type: "TrustRegistryQueryProtocol", serviceEndpoint: url },
      { id: `${authority}#governance`, type: "GovernanceFramework", serviceEndpoint: `${url}/governance` },
    ],
  });
});

// Grant `entity_id` permission to `action` on `resource` under this authority (or `authority_id`), from now.
app.post("/test/grant", async (req, res) => {
  const { entity_id, action, resource, authority_id } = req.body;
  const grant = await admin.grantDirectly(entity_id, { authority_id: authority_id ?? authority, action, resource }, "test");
  res.json(grant);
});

// Revoke a grant from now on (earlier times still answer authorized).
app.post("/test/revoke", async (req, res) => {
  res.json(await admin.revoke(req.body.grant_id, "test", req.body.reason ?? null));
});

const server = app.listen(0, "127.0.0.1", () => {
  const { port } = server.address();
  authority = `did:web:127.0.0.1%3A${port}`;
  process.stdout.write(`${JSON.stringify({ ready: true, url: `http://127.0.0.1:${port}`, authority })}\n`);
});
process.stdin.on("end", () => process.exit(0));
process.stdin.resume();
