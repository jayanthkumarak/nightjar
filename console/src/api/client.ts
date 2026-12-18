// Typed Nightjar API client (T0.7). Types are generated from
// api/openapi.yaml into ./schema.d.ts by `make generate-ts`;
// openapi-fetch provides the runtime client. baseUrl is empty so
// requests go to the same origin (/api/v1/...), which dev proxies
// and production serves directly.
import createClient from "openapi-fetch";

import type { paths } from "./schema";

export const api = createClient<paths>({ baseUrl: "" });

export type { paths };
