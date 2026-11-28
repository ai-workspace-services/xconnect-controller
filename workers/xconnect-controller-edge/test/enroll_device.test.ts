import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { enrollUserDevice, OverlayError, serviceOptionsFromEnv } from "../src/db.ts";
import { loadSigningContext } from "../src/crypto.ts";

const TEST_SEED_B64 = Buffer.alloc(32, 7).toString("base64");
const TEST_WG_PUB_B64 = Buffer.alloc(32, 9).toString("base64");

function makeMockClient(opts: { ownerUserId: string; isMember?: boolean }) {
  const queries: string[] = [];
  return {
    queries,
    async query(sql: string, params?: unknown[]) {
      queries.push(sql.trim().split(/\s+/).slice(0, 4).join(" "));
      if (sql.includes("FROM overlay_networks")) {
        return {
          rows: [
            {
              id: "net-jp-01",
              owner_user_id: opts.ownerUserId,
              display_name: "JP Net",
              cidr: "10.67.0.0/16",
              gateway_id: "jp-gw-01",
              gateway_wireguard_key: Buffer.alloc(32, 1).toString("base64"),
              gateway_endpoint_host: "jp-gw-01.svc.plus",
              gateway_endpoint_port: 443,
              transport_kind: "vless-xhttp",
              transport_server_name: "jp-gw-01.svc.plus",
              transport_port: 443,
              transport_path: "/xconnect",
              transport_mode: "auto",
              transport_auth_id: "11111111-1111-1111-1111-111111111111",
              loopback_host: "127.0.0.1",
              loopback_port: 51830,
              mtu: 1420,
              connection_mode: "vless-xhttp",
              generation: 10,
              policy_generation: 10,
              created_at: new Date().toISOString(),
              updated_at: new Date().toISOString(),
            },
          ],
        };
      }
      if (sql.includes("FROM overlay_network_members")) {
        return { rows: [{ cnt: opts.isMember ? "1" : "0" }] };
      }
      if (sql.includes("SELECT * FROM overlay_devices WHERE id = $1")) {
        return { rows: [] };
      }
      if (sql.includes("SELECT COUNT(*)::text AS cnt FROM overlay_devices")) {
        return { rows: [{ cnt: "0" }] };
      }
      if (sql.includes("SELECT wireguard_address FROM overlay_devices")) {
        return { rows: [{ wireguard_address: "10.67.0.1/32" }] };
      }
      if (sql.includes("INSERT INTO overlay_devices")) {
        return {
          rows: [
            {
              id: params?.[0],
              user_uuid: params?.[1],
              user_id: params?.[2],
              network_id: params?.[3],
              role: params?.[4],
              name: params?.[5],
              platform: params?.[6],
              hostname: params?.[7],
              wireguard_public_key: params?.[8],
              wireguard_address: params?.[9],
              status: "active",
              created_at: params?.[10],
              updated_at: params?.[10],
            },
          ],
        };
      }
      if (sql.includes("UPDATE overlay_networks")) {
        return { rowCount: 1, rows: [{ generation: 11 }] };
      }
      return { rows: [] };
    },
  };
}

const testEnv = {
  HYPERDRIVE: {} as never,
  XCONNECT_OVERLAY_SIGNING_KEY_ID: "k1",
  XCONNECT_OVERLAY_SIGNING_PRIVATE_KEY: TEST_SEED_B64,
};

describe("enrollUserDevice", () => {
  it("enrolls a new device for the network owner and returns credentials", async () => {
    const signingCtx = await loadSigningContext(testEnv);
    const client = makeMockClient({ ownerUserId: "user-1" });
    const resp = await enrollUserDevice(
      client as never,
      signingCtx,
      serviceOptionsFromEnv(testEnv),
      "user-1",
      {
        network_id: "net-jp-01",
        gateway_id: "jp-gw-01",
        device_id: "xconnect-darwin-test-01",
        platform: "darwin",
        wireguard_public_key: TEST_WG_PUB_B64,
      },
    );

    assert.equal(resp.token_type, "Bearer");
    assert.ok(resp.enrollment_token.startsWith("xenr_"));
    assert.ok(resp.device_credential.credential.startsWith("xdc_"));
    assert.equal(resp.device.id, "xconnect-darwin-test-01");
    assert.equal(resp.device.wireguard_address, "10.67.0.2/32");
    assert.equal(resp.network.id, "net-jp-01");
  });

  it("rejects non-member users with 403 forbidden", async () => {
    const signingCtx = await loadSigningContext(testEnv);
    const client = makeMockClient({ ownerUserId: "owner-1", isMember: false });
    await assert.rejects(
      () =>
        enrollUserDevice(
          client as never,
          signingCtx,
          serviceOptionsFromEnv(testEnv),
          "stranger-2",
          {
            network_id: "net-jp-01",
            device_id: "xconnect-darwin-test-02",
            platform: "darwin",
            wireguard_public_key: TEST_WG_PUB_B64,
          },
        ),
      (err: unknown) => err instanceof OverlayError && err.status === 403,
    );
  });
});
