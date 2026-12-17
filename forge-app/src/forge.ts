/**
 * The Forge runtime behind the service: KVS for storage, Forge's fetch for egress (only the hosts in manifest.yml can
 * be reached), and Jira's REST API as the person using the app, falling back to the app's own identity where Jira has
 * no user for the call.
 */
import api, { assumeTrustedRoute, fetch } from "@forge/api";
import { kvs } from "@forge/kvs";
import type { HttpFetch } from "./engine/deps";
import type { JiraClient, JiraResponse } from "./service";
import { VibeScanService } from "./service";
import type { Store } from "./storage/store";

export const forgeStore: Store = {
  get: <T>(key: string) => kvs.get<T>(key),
  set: (key, value) => kvs.set(key, value),
  delete: (key) => kvs.delete(key),
  getSecret: (key) => kvs.getSecret<string>(key),
  setSecret: (key, value) => kvs.setSecret(key, value),
  deleteSecret: (key) => kvs.deleteSecret(key),
};

export const forgeHttp: HttpFetch = async (url, init) => {
  const res = await fetch(url, { ...(init?.method ? { method: init.method } : {}), ...(init?.headers ? { headers: init.headers } : {}), ...(init?.body !== undefined ? { body: init.body } : {}) });
  return res;
};

type Requester = (path: string, init: { method: string; headers: Record<string, string>; body?: string }) => Promise<JiraResponse>;

function requester(as: "user" | "app"): Requester {
  return (path, init) => {
    const client = as === "user" ? api.asUser() : api.asApp();
    // Every path is built here from validated project and issue keys, so it is safe to treat as a route.
    return client.requestJira(assumeTrustedRoute(path), init);
  };
}

/**
 * Calls Jira as the person who asked, so issues and comments are theirs and respect their permissions. Where there is
 * no person behind the call (an external MCP client without user context), the app's own identity is used.
 */
export function jiraClient(mode: "user" | "app" | "user-then-app" = "user-then-app"): JiraClient {
  return {
    async request(path, init) {
      const options = {
        method: init?.method ?? "GET",
        headers: { Accept: "application/json", ...(init?.body !== undefined ? { "Content-Type": "application/json" } : {}) },
        ...(init?.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
      };
      if (mode === "app") return requester("app")(path, options);
      try {
        return await requester("user")(path, options);
      } catch (e) {
        if (mode === "user") throw e;
        return requester("app")(path, options);
      }
    },
  };
}

export function makeService(jiraMode: "user" | "app" | "user-then-app" = "user-then-app"): VibeScanService {
  return new VibeScanService({ store: forgeStore, http: forgeHttp, jira: jiraClient(jiraMode) });
}
