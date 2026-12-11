// Compile-time check that the generated client can call the operations a v0.1 integration needs.
// It never runs: `tsc --noEmit` is the test. The key `reports/q3.pdf` is passed as one value, so the
// client sends `reports%2Fq3.pdf`, which the server accepts (ADR 0007 section 5).
import createClient from "openapi-fetch";
import type { paths } from "./schema.gen.js";

const client = createClient<paths>({ baseUrl: "http://127.0.0.1:8080" });
const headers = { Authorization: "Bearer rmb_example" };

export async function check(): Promise<void> {
  // Operation 1: getObject (GET /v1/stores/{store}/objects/{key}).
  const got = await client.GET("/v1/stores/{store}/objects/{key}", {
    params: { path: { store: "media", key: "reports/q3.pdf" }, header: { Range: "bytes=0-99" } },
    headers,
    parseAs: "blob",
  });
  if (got.error) {
    // Error bodies are Problem; `code` is a closed enum.
    const code: string = got.error.code;
    console.log(code, got.error.request_id);
  }

  // Operation 2: listObjects (GET /v1/stores/{store}/objects).
  const page = await client.GET("/v1/stores/{store}/objects", {
    params: { path: { store: "media" }, query: { prefix: "reports/", delimiter: "/", sort: "name", include: "access" } },
    headers,
  });
  for (const entry of page.data?.entries ?? []) {
    console.log(entry.kind, entry.key, entry.access?.classification);
  }
  const next: string | undefined = page.data?.next_cursor;
  console.log(next);

  // Operation 3: mintDownloadUrl (POST /v1/stores/{store}/download-urls).
  const minted = await client.POST("/v1/stores/{store}/download-urls", {
    params: { path: { store: "media" } },
    body: { key: "reports/q3.pdf", ttl_seconds: 300 },
    headers,
  });
  console.log(minted.data?.url, minted.data?.expires_at);

  // Operation 4: getObjectAccess (GET /v1/stores/{store}/access/{key}, R36).
  const access = await client.GET("/v1/stores/{store}/access/{key}", {
    params: { path: { store: "media", key: "reports/q3.pdf" } },
    headers,
  });
  console.log(access.data?.visibility, access.data?.classification, access.data?.classification_source);
}
