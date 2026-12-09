use axum::response::IntoResponse;

pub async fn handler() -> impl IntoResponse {
    axum::Json(serde_json::json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Star Control API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Star control plane (the single source of truth — the Rust control plane is the only real backend). W-ID OAuth web product, agent registry, and tunnel-token issuance under /v1. Data-plane agents (separate star-agent binary) terminate the /ws tunnel and call back to /v1/control/* with their enrollment-token bearer.",
            "x-trace-context": {
                "request-header": "traceparent",
                "response-header": "traceparent",
                "format": "W3C Trace Context version 00",
                "telemetry-route-values": "Static route labels only; request paths and queries are not collected."
            }
        },
        "servers": [
            { "url": "https://http.vg", "description": "Star control plane" }
        ],
        "components": {
            "securitySchemes": {
                "wIdBearer": {"type": "http", "scheme": "bearer", "description": "W-ID user access token"},
                "starSession": {"type": "apiKey", "in": "cookie", "name": "star_session"},
                "machineBearer": {"type": "http", "scheme": "bearer", "description": "Per-machine token returned once during machine creation"},
                "routeBearer": {"type":"http","scheme":"bearer","description":"Owner-issued route_ credential scoped to one binding"},
                "p2pToken": {"type": "apiKey", "in": "header", "name": "X-P2P-Token"}
            },
            "schemas": {
                "PeerCandidate": {
                    "type": "object",
                    "required": ["addr", "kind"],
                    "properties": {
                        "addr": {
                            "type": "string",
                            "description": "IP socket address such as 192.0.2.1:50000 or [2001:db8::1]:50000; nonzero port; no unspecified or multicast address."
                        },
                        "kind": {"type": "string", "enum": ["host", "srflx", "relay"]},
                        "priority": {"type": "integer", "minimum": 0, "maximum": u32::MAX, "default": 0}
                    }
                }
            }
        },
        "paths": {
            "/v1/tunnels/route-binding": {
                "post": {
                    "summary": "Bind one HTTP tunnel to one CDN hostname and an Agent pool",
                    "description": "Body {auth_token,domain,agents:[node_id],enabled:true}. Tunnel credential authorizes the operation. External tunnels must use the freshly verified W-Domain FQDN. Only online lease-capable Agents with configured dedicated origins are admitted. Generates a new read_token, stored hashed; calling again rotates the reader credential. Static debug credentials cannot bind.",
                    "responses": {
                        "200": {
                            "description": "{tunnel_id,domain,enabled,read_token}; read_token returned once"
                        },
                        "400": {
                            "description": "Unsupported protocol, domain or pool"
                        },
                        "403": {
                            "description": "Permission denied"
                        },
                        "503": {
                            "description": "External authority unavailable"
                        }
                    }
                }
            },
            "/v1/routing/snapshot": {
                "get": {
                    "summary": "Read one complete owner-authorized binding snapshot",
                    "security": [
                        {
                            "routeBearer": []
                        }
                    ],
                    "description": "Scoped route_ bearer only. Consistent SQLite snapshot with fresh external permission verification. Durable revision increases even for expiry observations. route:null is authoritative unavailability/revocation; transport or permission-service failure is not an empty snapshot. No access to other tunnels or mutation APIs.",
                    "responses": {
                        "200": {
                            "description": "Complete binding snapshot",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": [
                                            "complete",
                                            "authority_epoch",
                                            "revision",
                                            "tunnel_id",
                                            "domain",
                                            "route"
                                        ],
                                        "properties": {
                                            "complete": {
                                                "const": true
                                            },
                                            "authority_epoch": {
                                                "type": "string"
                                            },
                                            "revision": {
                                                "type": "integer",
                                                "minimum": 1
                                            },
                                            "tunnel_id": {
                                                "type": "integer"
                                            },
                                            "domain": {
                                                "type": "string"
                                            },
                                            "route": {
                                                "oneOf": [
                                                    {
                                                        "type": "null"
                                                    },
                                                    {
                                                        "type": "object",
                                                        "required": [
                                                            "tunnel_id",
                                                            "generation",
                                                            "session_id",
                                                            "authority_epoch",
                                                            "node_id",
                                                            "origin_url",
                                                            "origin_host",
                                                            "valid_for_secs"
                                                        ],
                                                        "properties": {
                                                            "session_id": {
                                                                "type": "string"
                                                            },
                                                            "authority_epoch": {
                                                                "type": "string"
                                                            },
                                                            "node_id": {
                                                                "type": "string"
                                                            },
                                                            "origin_url": {
                                                                "type": "string"
                                                            },
                                                            "origin_host": {
                                                                "type": "string"
                                                            },
                                                            "tunnel_id": {
                                                                "type": "integer",
                                                                "minimum": 1
                                                            },
                                                            "generation": {
                                                                "type": "integer",
                                                                "minimum": 1
                                                            },
                                                            "valid_for_secs": {
                                                                "type": "integer",
                                                                "minimum": 1,
                                                                "maximum": 55
                                                            }
                                                        }
                                                    }
                                                ]
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        "401": {
                            "description": "Unknown or rotated scoped token"
                        },
                        "503": {
                            "description": "Authority unavailable; prior lease is not extended"
                        }
                    }
                }
            },
            "/v1/agents/{id}/drain": {
                "post": {
                    "summary": "Stop renewing and assigning a draining Agent",
                    "security": [
                        {
                            "wIdBearer": []
                        },
                        {
                            "starSession": []
                        }
                    ],
                    "description": "Super-admin only. Body {draining:boolean}. Existing granted leases are not shortened; managed clients re-resolve after they disconnect. No automatic failback.",
                    "parameters": [
                        {
                            "in": "path",
                            "name": "id",
                            "required": true,
                            "schema": {
                                "type": "string"
                            }
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "{agent_id,draining}"
                        },
                        "403": {
                            "description": "Admin required"
                        }
                    }
                }
            },
            "/v1/machines": {
                "get": {
                    "summary": "List the current user's machines",
                    "description": "Owner-scoped. Responses use Cache-Control: no-store and Referrer-Policy: no-referrer.",
                    "security": [{"wIdBearer": []}, {"starSession": []}],
                    "responses": {
                        "200": {
                            "description": "{machines,total}; each machine includes id, name, status (online/offline), os, arch, hostname, hw_encoder, agent_id, last_seen, last_rtt_p99_ms, created_at. Online means a heartbeat within 45 seconds."
                        },
                        "401": {"description": "Missing or invalid user credentials"},
                        "503": {"description": "W-ID identity service unavailable"}
                    }
                },
                "post": {
                    "summary": "Bind a machine and issue its host token",
                    "description": "Atomically enforces at most 32 machines per user. The machine_token is returned once and stored only as SHA-256. Response must not be cached.",
                    "security": [{"wIdBearer": []}, {"starSession": []}],
                    "responses": {
                        "201": {"description": "{machine,machine_token}"},
                        "400": {"description": "Invalid name"},
                        "429": {"description": "Machine quota exceeded {error,limit,current}"},
                        "401": {"description": "Missing or invalid user credentials"},
                        "503": {"description": "W-ID identity service unavailable"}
                    },
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "name": {
                                            "type": "string",
                                            "minLength": 1,
                                            "maxLength": 64,
                                            "description": "Trimmed name; length counts Unicode characters."
                                        },
                                        "os": {"type": "string"},
                                        "arch": {"type": "string"},
                                        "hostname": {"type": "string"},
                                        "hw_encoder": {"type": "string"}
                                    },
                                    "required": ["name"]
                                }
                            }
                        }
                    }
                }
            },
            "/v1/machines/{id}": {
                "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                "patch": {
                    "summary": "Rename an owned machine",
                    "description": "Another owner's machine returns 404.",
                    "security": [{"wIdBearer": []}, {"starSession": []}],
                    "responses": {
                        "200": {"description": "{machine}"},
                        "400": {"description": "Invalid name"},
                        "404": {"description": "Machine not found"},
                        "401": {"description": "Missing or invalid user credentials"},
                        "503": {"description": "W-ID identity service unavailable"}
                    },
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "name": {
                                            "type": "string",
                                            "minLength": 1,
                                            "maxLength": 64,
                                            "description": "Trimmed name; length counts Unicode characters."
                                        }
                                    },
                                    "required": ["name"]
                                }
                            }
                        }
                    }
                },
                "delete": {
                    "summary": "Revoke and delete an owned machine",
                    "description": "Revokes its host token and clears a pending invitation. A running host observes revocation on its next heartbeat.",
                    "security": [{"wIdBearer": []}, {"starSession": []}],
                    "responses": {
                        "200": {"description": "{ok:true,deleted:id}"},
                        "404": {"description": "Machine not found"},
                        "401": {"description": "Missing or invalid user credentials"},
                        "503": {"description": "W-ID identity service unavailable"}
                    }
                }
            },
            "/v1/machines/{id}/connect": {
                "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                "post": {
                    "summary": "Create a machine rendezvous and queue its invitation",
                    "description": "Creates a 60-second signaling session. The host supplies initiator candidates; the viewer supplies responder candidates here or through /answer. A machine with an unconsumed invitation returns 409 without replacing it. This endpoint does not itself establish a transport or start a desktop.",
                    "security": [{"wIdBearer": []}, {"starSession": []}],
                    "responses": {
                        "200": {
                            "description": "{session_id,session_token,expires_in_secs:60,machine,stun_servers,relay}; relay may be null."
                        },
                        "400": {"description": "Invalid candidates"},
                        "404": {"description": "Machine not found"},
                        "409": {"description": "Machine already has a pending invitation"},
                        "429": {"description": "Signaling capacity reached"},
                        "401": {"description": "Missing or invalid user credentials"},
                        "503": {"description": "W-ID identity service unavailable"}
                    },
                    "requestBody": {
                        "required": false,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "candidates": {"type": "array", "maxItems": 16, "items": {"$ref": "#/components/schemas/PeerCandidate"}},
                                        "region": {"type": "string"}
                                    }
                                }
                            }
                        }
                    }
                }
            },
            "/v1/machines/heartbeat": {
                "post": {
                    "summary": "Report host liveness and receive a pending invitation",
                    "description": "Requires the per-machine bearer, not the owner's W-ID token. Optional fields update machine metadata. A successful heartbeat consumes at most one unexpired pending invitation. accept_connections=false rejects that invitation as host busy instead of returning it; its viewer receives 409 when polling or answering. Omission preserves older hosts' accepting behavior.",
                    "security": [{"machineBearer": []}],
                    "responses": {
                        "200": {
                            "description": "{ok:true,machine_id,machine_name,pending_connect}; pending_connect is null or {session_id,session_token,stun_servers,relay_ws_url,relay_quic_url,relay_kcp_url}."
                        },
                        "400": {"description": "Invalid candidates or RTT"},
                        "401": {"description": "Missing, invalid or revoked machine token"},
                        "500": {"description": "Database error; invitation is not consumed"}
                    },
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "accept_connections": {"type": "boolean", "default": true},
                                        "os": {"type": "string"},
                                        "arch": {"type": "string"},
                                        "hostname": {"type": "string"},
                                        "hw_encoder": {"type": "string"},
                                        "agent_id": {"type": "string"},
                                        "rtt_p99_ms": {"type": "number", "minimum": 0},
                                        "candidates": {"type": "array", "maxItems": 16, "items": {"$ref": "#/components/schemas/PeerCandidate"}}
                                    }
                                }
                            }
                        }
                    }
                }
            },
            "/v1/p2p/sessions": {
                "post": {
                    "summary": "Create a P2P rendezvous",
                    "description": "Owner authentication is required to create a session. Sessions expire after 60 seconds and are capped at 4096. No automatic relay fallback is performed by this signaling endpoint.",
                    "security": [{"wIdBearer": []}, {"starSession": []}],
                    "responses": {
                        "201": {"description": "{session_id,session_token,expires_in_secs:60,stun_servers,relay}; relay may be null."},
                        "400": {"description": "Invalid candidates"},
                        "429": {"description": "Signaling capacity reached"},
                        "401": {"description": "Missing or invalid user credentials"},
                        "503": {"description": "W-ID identity service unavailable"}
                    },
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "candidates": {"type": "array", "maxItems": 16, "items": {"$ref": "#/components/schemas/PeerCandidate"}},
                                        "region": {"type": "string"}
                                    }
                                }
                            }
                        }
                    }
                }
            },
            "/v1/p2p/sessions/{id}": {
                "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                "get": {
                    "summary": "Poll P2P candidates",
                    "description": "Authenticates with X-P2P-Token, not W-ID. Only the requested session is checked for expiration.",
                    "security": [{"p2pToken": []}],
                    "responses": {
                        "200": {
                            "description": "{session_id,answered,initiator_candidates,responder_candidates}; responder_candidates may be null."
                        },
                        "401": {"description": "Missing X-P2P-Token"},
                        "403": {"description": "Invalid session token"},
                        "404": {"description": "Session not found or expired"},
                        "409": {"description": "Machine host is busy"}
                    }
                }
            },
            "/v1/p2p/sessions/{id}/answer": {
                "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                "post": {
                    "summary": "Submit one peer's candidates",
                    "description": "The JSON session_token authenticates this operation. initiator=true fills the host's offer; false (default) fills the viewer's answer. Repeating identical candidates is idempotent; replacing an already nonempty set returns 409.",
                    "security": [],
                    "responses": {
                        "200": {"description": "{session_id,initiator_candidates,responder_candidates}"},
                        "400": {"description": "Invalid candidates"},
                        "403": {"description": "Invalid session token"},
                        "404": {"description": "Session not found or expired"},
                        "409": {"description": "Peer candidates already registered or machine host is busy"}
                    },
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "session_token": {"type": "string"},
                                        "initiator": {"type": "boolean", "default": false},
                                        "candidates": {"type": "array", "maxItems": 16, "items": {"$ref": "#/components/schemas/PeerCandidate"}}
                                    },
                                    "required": ["session_token"]
                                }
                            }
                        }
                    }
                }
            },
            "/v1/health": {
                "get": {
                    "summary": "Control-plane health",
                    "description": "Returns {status, mode:\"control\", version, agents} where `agents` is the count of currently-online agents.",
                    "responses": {
                        "200": {
                            "description": "Health snapshot",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "status": { "type": "string" },
                                            "mode": { "type": "string", "const": "control" },
                                            "version": { "type": "string" },
                                            "agents": { "type": "integer" }
                                        },
                                        "required": ["status", "mode", "version", "agents"]
                                    }
                                }
                            }
                        }
                    }
                }
            },
            "/v1/tunnels": {
                "get": {
                    "summary": "List the current user's tunnels (owner-scoped)",
                    "description": "Auth: locally verified session cookie OR Authorization: Bearer <W-ID access_token>. Verified Bearer identities are cached for at most 300 seconds and never past token exp, with a 4096-entry bound. Opaque or missing-exp tokens use fresh W-ID userinfo without caching.",
                    "responses": {
                        "200": { "description": "Owned tunnel records {tunnels,total}" },
                        "401": { "description": "Anonymous" },
                        "503": { "description": "W-ID identity service unavailable; retry without forcing a new login" }
                    }
                },
                "post": {
                    "summary": "Create a tunnel record and mint a W-ID-bound credential",
                    "description": "Body {subdomain, agent_id, protocol}. Auth: session cookie OR W-ID bearer. Returns {tunnel, authtoken, public_url, ws_url, tcp_url?, quic_url?, kcp_url?}; `authtoken` is the opaque tunnel credential the client sends to the agent, which the agent verifies via /v1/control/tunnels/verify.",
                    "responses": {
                        "201": { "description": "Created {tunnel,authtoken,public_url,ws_url,tcp_url?,quic_url?,kcp_url?}" },
                        "400": { "description": "Unknown or offline agent" },
                        "401": { "description": "Anonymous" },
                        "503": { "description": "W-ID identity service unavailable; retry without forcing a new login" },
                        "409": { "description": "Subdomain taken on agent" }
                    }
                }
            },
            "/v1/tunnel-setups": {
                "post": {
                    "summary": "Mint a short-lived one-time Star tunnel setup code for an existing W-ID account",
                    "description": "Auth: Authorization: Bearer <W-ID access_token> only; Star validates the token with W-ID and binds the code to that identity. Body {subdomain?}; omitted subdomain receives a random DNS label. Returns {schema_version:'star.tunnel.setup.v1',setup_code,expires_at,subdomain}. The 64-hex setup_code is shown once, valid for 10 minutes, stored only as SHA-256, and can be redeemed once at /v1/tunnel-setups/consume. It is not a W-ID token or a tunnel credential.",
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": { "subdomain": { "type": "string", "maxLength": 63 } }
                                }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "Created setup code",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "schema_version": { "type": "string", "const": "star.tunnel.setup.v1" },
                                            "setup_code": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
                                            "expires_at": { "type": "string", "format": "date-time" },
                                            "subdomain": { "type": "string" },
                                            "membership": {
                                                "type": "object",
                                                "properties": {
                                                    "tier": { "type": "string", "const": "member" },
                                                    "source": { "type": "string", "const": "login-promotion" },
                                                    "persistent_tunnels": { "type": "boolean", "const": true },
                                                    "expires_at": { "type": "null" }
                                                },
                                                "required": ["tier", "source", "persistent_tunnels", "expires_at"]
                                            }
                                        },
                                        "required": ["schema_version", "setup_code", "expires_at", "subdomain", "membership"]
                                    }
                                }
                            }
                        },
                        "400": { "description": "Invalid subdomain" },
                        "401": { "description": "Missing or invalid W-ID access token" },
                        "503": { "description": "W-ID identity service unavailable or timed out" }
                    }
                }
            },
            "/v1/tunnel-setups/consume": {
                "post": {
                    "summary": "Redeem a one-time Star tunnel setup code",
                    "description": "Public bearer capability: body {setup_code}. Atomically consumes a valid, unused code and creates an owner-scoped HTTP tunnel for the W-ID subject that minted it. Returns {schema_version:'star.tunnel.authorization.v1',authtoken,public_url,ws_url,subdomain,tunnel}. The returned authtoken is the long-lived tunnel-only credential, not a W-ID access token. Never log either secret.",
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": { "setup_code": { "type": "string", "pattern": "^[0-9a-fA-F]{64}$" } },
                                    "required": ["setup_code"]
                                }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "Tunnel authorization created",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "schema_version": { "type": "string", "const": "star.tunnel.authorization.v1" },
                                            "authtoken": { "type": "string" },
                                            "public_url": { "type": "string", "format": "uri" },
                                            "ws_url": { "type": "string", "format": "uri" },
                                            "subdomain": { "type": "string" },
                                            "tunnel": { "type": "object" },
                                            "persistent": { "type": "boolean", "const": true },
                                            "tunnel_id": { "type": "integer" }
                                        },
                                        "required": ["schema_version", "authtoken", "public_url", "ws_url", "subdomain", "tunnel", "persistent", "tunnel_id"]
                                    }
                                }
                            }
                        },
                        "400": { "description": "Malformed setup code" },
                        "404": { "description": "Unknown or already used setup code" },
                        "410": { "description": "Setup code expired" },
                        "409": { "description": "Subdomain already taken" },
                        "429": { "description": "User tunnel quota exceeded" },
                        "503": { "description": "No online Star agent or temporary control-plane failure" }
                    }
                }
            },
            "/v1/tunnels/temp": {
                "post": {
                    "summary": "Create a guest temporary tunnel (no login)",
                    "description": "Public; no session required. Body fields optional: {protocol default http, agent_id default auto, subdomain optional random slug}. Persists owner_user_id=0 is_temporary=1 with claim_token + expires_at. Returns {tunnel, authtoken, claim_token, public_url, ws_url, expires_at, is_temporary:true}. Enforces STAR_MAX_TEMP_TUNNELS_GLOBAL / STAR_MAX_TEMP_TUNNELS_PER_IP; disabled when STAR_TEMP_TUNNELS_ENABLED=false.",
                    "responses": {
                        "201": { "description": "Created guest tunnel + one-time claim_token" },
                        "400": { "description": "Unknown or offline agent" },
                        "403": { "description": "Temporary tunnels disabled" },
                        "409": { "description": "Subdomain taken on agent" },
                        "429": { "description": "Global or per-IP temp quota exceeded" }
                    }
                }
            },
            "/v1/tunnels/claim": {
                "post": {
                    "summary": "Claim a temporary tunnel into the logged-in account",
                    "description": "Auth: session cookie OR W-ID bearer. Body {claim_token}. Finds an unclaimed non-expired temp tunnel, enforces max_tunnels_per_user, then sets owner_user_id, clears is_temporary/claim_token/expires_at. Existing authtoken keeps working. Returns {tunnel}.",
                    "responses": {
                        "200": { "description": "Claimed {tunnel}" },
                        "401": { "description": "Anonymous" },
                        "503": { "description": "W-ID identity service unavailable; retry without forcing a new login" },
                        "404": { "description": "Unknown or already-used claim token" },
                        "409": { "description": "Already claimed (race)" },
                        "410": { "description": "Claim token expired" },
                        "429": { "description": "User tunnel quota exceeded" }
                    }
                }
            },
            "/v1/connect": {
                "post": {
                    "summary": "Resolve connection info from a tunnel connection token (no W-ID)",
                    "description": "Body {auth_token,failed_ws_url?,failed_session_id?}. Resolves native or configured W-Domain credentials; never marks a session ready. Managed HTTP bindings select only eligible lease-capable Agents and wait for all old grants before migrating. Report failed_ws_url and failed_session_id only after an actual connection failure. A stale session report cannot drain a replacement with a live grant. Failed nodes cool down for 120s, migration spacing is at least 30s, recovered old nodes do not reclaim a healthy owner. Unmanaged tunnels remain fixed. The response includes ws_url, optional tcp_url/quic_url/kcp_url, subdomain/public_url/protocol.",
                    "responses": {
                        "200": {
                            "description": "Connection info",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "ws_url": { "type": "string" },
                                            "tcp_url": { "type": ["string", "null"] },
                                            "quic_url": { "type": ["string", "null"] },
                                            "kcp_url": { "type": ["string", "null"] },
                                            "subdomain": { "type": "string" },
                                            "public_url": { "type": "string" },
                                            "protocol": { "type": "string" }
                                        },
                                        "required": ["ws_url", "subdomain", "public_url", "protocol"]
                                    }
                                }
                            }
                        },
                        "404": { "description": "Unknown token or fixed agent offline" },
                        "403": { "description": "External permission denied" },
                        "451": { "description": "Native tunnel suspended or rejected" },
                        "503": { "description": "Migration waiting or external authority unavailable" }
                    }
                }
            },
            "/v1/reports": {
                "post": {
                    "summary": "Report abuse on a Star tunnel",
                    "description": "Public endpoint. Body {site,reason,details,screenshot_base64?,screenshot_content_type?}. The site must resolve to a tunnel already stored by Star. Optional PNG/JPEG/WebP evidence is size-limited and stored privately. A report moves the tunnel to manual_review without interrupting traffic.",
                    "responses": {
                        "201": { "description": "Report accepted for manual review" },
                        "400": { "description": "Invalid report or screenshot" },
                        "404": { "description": "Tunnel not found" },
                        "429": { "description": "Reporter rate limit exceeded" }
                    }
                }
            },
            "/v1/admin/moderation": {
                "get": {
                    "summary": "List moderation queue, reports, and review history",
                    "description": "W-ID super-admin session required. Screenshot paths and provider credentials are never returned.",
                    "responses": {
                        "200": { "description": "Moderation overview" },
                        "401": { "description": "Anonymous" },
                        "503": { "description": "W-ID identity service unavailable; retry without forcing a new login" },
                        "403": { "description": "Not a super-admin" }
                    }
                }
            },
            "/v1/admin/moderation/tunnels/{id}/{action}": {
                "post": {
                    "summary": "Apply a reversible moderation decision",
                    "description": "W-ID super-admin session required. action is approve, restore, suspend, reject, or manual-review. Body {reason,screenshot_id?}. Suspended/rejected tunnels are denied on connect and revoked from online Agents by heartbeat.",
                    "responses": {
                        "200": { "description": "Decision recorded and enforcement state updated" },
                        "403": { "description": "Not a super-admin" },
                        "503": { "description": "W-ID identity service unavailable" }
                    }
                }
            },
            "/v1/admin/moderation/tunnels/{id}/screenshot": {
                "post": {
                    "summary": "Capture private screenshot evidence",
                    "description": "W-ID super-admin session required. Uses the optional browser-rendering provider and only the Star-generated HTTPS URL loaded from the database.",
                    "responses": {
                        "200": { "description": "Screenshot captured" },
                        "503": { "description": "W-ID identity service or screenshot provider unavailable or not configured" }
                    }
                }
            },
            "/v1/admin/moderation/screenshots/{id}": {
                "get": {
                    "summary": "Read private screenshot evidence",
                    "description": "W-ID super-admin session required. Returns a validated image with private,no-store cache policy.",
                    "responses": {
                        "200": { "description": "Screenshot image" },
                        "403": { "description": "Not a super-admin" },
                        "404": { "description": "Evidence not found" },
                        "503": { "description": "W-ID identity service unavailable" }
                    }
                }
            },
            "/v1/audit": {
                "get": {
                    "summary": "List recent request-audit events for the caller's tunnels",
                    "description": "Auth: session cookie OR W-ID bearer. Owner-scoped; super-admins see all. Query: limit (1..1000, default 100). Returns {events:[{id,ts,agent_id,subdomain,owner_user_id,wid_sub_hash,method,host,path,status,req_bytes,resp_bytes,latency_ms,caller_ip}], total}. wid_sub_hash is an HMAC-SHA256 of the visitor's W-ID subject (never the raw subject); request/response bodies are never stored.",
                    "responses": {
                        "200": { "description": "Audit events {events,total}" },
                        "401": { "description": "Anonymous" },
                        "503": { "description": "W-ID identity service unavailable; retry without forcing a new login" }
                    }
                }
            },
            "/v1/agents": {
                "get": {
                    "summary": "List agents and their online status",
                    "description": "Auth: session cookie OR W-ID bearer. Returns {agents:[{id,name,region,l2_domain,status,last_seen_secs_ago}], total}.",
                    "responses": {
                        "200": { "description": "Known agents" },
                        "401": { "description": "Anonymous" },
                        "503": { "description": "W-ID identity service unavailable; retry without forcing a new login" }
                    }
                }
            },
            "/v1/agents/enroll": {
                "post": {
                    "summary": "Enroll a new agent (admin only)",
                    "description": "Admin session (super-admin) required. Body {name, region, l2_domain}. Returns {agent_id, enrollment_token}; the enrollment token is shown only once and stored hashed.",
                    "responses": {
                        "201": { "description": "Created {agent_id, enrollment_token}" },
                        "401": { "description": "Anonymous" },
                        "403": { "description": "Not an admin" }
                    }
                }
            },
            "/v1/regions": {
                "get": {
                    "summary": "List online agents (region discovery)",
                    "responses": {
                        "200": {
                            "description": "Online agents",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "regions": {
                                                "type": "array",
                                                "items": {
                                                    "type": "object",
                                                    "properties": {
                                                        "id": { "type": "string" },
                                                        "agent_id": { "type": "string" },
                                                        "l2_domain": { "type": "string" },
                                                        "ws_url": { "type": "string" },
                                                        "tcp_url": { "type": ["string", "null"] },
                                                        "quic_url": { "type": ["string", "null"] },
                                                        "kcp_url": { "type": ["string", "null"] },
                                                        "status": { "type": "string" }
                                                    },
                                                    "required": ["id", "agent_id", "l2_domain", "ws_url", "status"]
                                                }
                                            }
                                        },
                                        "required": ["regions"]
                                    }
                                }
                            }
                        }
                    }
                }
            },
            "/v1/control/register": {
                "post": {
                    "summary": "Agent registers with the control plane",
                    "description": "Agent auth: Authorization: Bearer <enrollment_token>. Body {agent_id, region, l2_domain, ws_url, tcp_url?, quic_url?, kcp_url?}. Marks the agent online.",
                    "responses": {
                        "200": { "description": "Agent registered" },
                        "401": { "description": "Bad enrollment token" }
                    }
                }
            },
            "/v1/control/heartbeat": {
                "post": {
                    "summary": "Agent heartbeat + active-tunnel report",
                    "description": "Agent auth (enrollment-token bearer). Body {agent_id, active_subdomains:[..], active_tunnel_ids:[..]}. Refreshes liveness and last_seen, and returns revoked_tunnel_ids so suspended/rejected tunnels are removed online.",
                    "responses": {
                        "200": { "description": "Heartbeat accepted with revoked_tunnel_ids" },
                        "401": { "description": "Bad enrollment token" }
                    }
                }
            },
            "/v1/control/audit": {
                "post": {
                    "summary": "Agent ships request-audit events",
                    "description": "Agent auth (enrollment-token bearer). Body {agent_id, events:[{ts,subdomain,wid_sub,method,host,path,status,req_bytes,resp_bytes,latency_ms,caller_ip}]}. The agent truncates path to 256B and redacts secret query-param values before sending; bodies are never captured. Control resolves owner_user_id by subdomain and HMACs each wid_sub before persisting. Returns {accepted:n}.",
                    "responses": {
                        "200": { "description": "{accepted:n}" },
                        "401": { "description": "Bad enrollment token" }
                    }
                }
            },
            "/v1/control/tunnels/verify": {
                "post": {
                    "summary": "Verify a client tunnel token (agent admission)",
                    "description": "Agent bearer must match the bound node. Body {agent_id, auth_token, subdomain, protocol, session_id(UUID)} acquires an idempotent pending lease. Response adds lease {tunnel_id,generation,session_id,authority_epoch,node_id,ttl_secs}. TTL is at most 60 seconds; Agents subtract elapsed request time and a 5-second safety margin using a monotonic clock. Omitting session_id is legacy verification, rejected after a tunnel first acquires a lease. Conflicts/restart holdoff return 409; denied credentials return ok:false; wrong Agent returns 401.",
                    "responses": {
                        "200": { "description": "{ok,wid_sub,subdomain,tunnel_id}" },
                        "401": { "description": "Missing or wrong bound-Agent enrollment token" },
                        "409": { "description": "Stale session, lease required, or control restart holdoff" }
                    }
                }
            },
            "/v1/control/tunnels/lease": {
                "post": {
                    "summary": "Conditionally activate, renew or release a tunnel session",
                    "description": "Agent bearer matching lease.node_id. Body {lease:{tunnel_id,generation,session_id,authority_epoch,node_id,ttl_secs}, action:ready|renew|release}. The identity must be the latest unexpired session. Renew requires ready state; ready and renew recheck tunnel permissions. Release preserves the durable tunnel and credentials. Successful response is the same identity with bounded remaining TTL. A stale/expired/released identity or prior authority epoch returns 409 and never changes a replacement. Control restart waits the full maximum lease TTL before reacquiring an earlier epoch.",
                    "responses": {
                        "200": {"description":"Updated lease identity"},
                        "401": {"description":"Wrong Agent bearer"},
                        "409": {"description":"Stale, expired or revoked session"},
                        "403": {"description":"External permission denied; terminate session"},
                        "503": {"description":"Authority temporarily unavailable; do not extend the current lease"}
                    }
                }
            },
            "/ws": {
                "get": {
                    "summary": "WebSocket tunnel endpoint (served by the agent, not the control plane)",
                    "description": "WebSocket upgrade endpoint for tunnel clients (wss://<agent>/ws). Served by the star-agent data plane, not the control plane. Not a REST resource; clients hardcode this path, intentionally unversioned.",
                    "responses": {
                        "101": { "description": "Switching Protocols (WebSocket upgrade)" }
                    }
                }
            },
            "/v1/auth/login": {
                "get": {
                    "summary": "Begin W-ID OAuth login",
                    "description": "Sets PKCE+state cookies and 302-redirects to the W-ID authorize endpoint.",
                    "responses": { "302": { "description": "Redirect to W-ID" } }
                }
            },
            "/v1/auth/callback": {
                "get": {
                    "summary": "W-ID OAuth callback",
                    "description": "Exchanges the authorization code (PKCE), fetches userinfo, upserts the user, sets the session cookie, and 302-redirects to /.",
                    "responses": { "302": { "description": "Redirect to dashboard" } }
                }
            },
            "/v1/auth/me": {
                "get": {
                    "summary": "Current session user",
                    "description": "Returns the Star product-local free member promotion for every authenticated personal user: {tier:'member',source:'login-promotion',persistent_tunnels:true,expires_at:null}. This membership is independent of platform-admin status and is not a paid organization entitlement.",
                    "responses": {
                        "200": {
                            "description": "Current Star user and product membership",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "id": { "type": "string" },
                                            "wid_sub": { "type": "string" },
                                            "is_super_admin": { "type": "boolean" },
                                            "membership": {
                                                "type": "object",
                                                "properties": {
                                                    "tier": { "type": "string", "const": "member" },
                                                    "source": { "type": "string", "const": "login-promotion" },
                                                    "persistent_tunnels": { "type": "boolean", "const": true },
                                                    "expires_at": { "type": "null" }
                                                },
                                                "required": ["tier", "source", "persistent_tunnels", "expires_at"]
                                            }
                                        },
                                        "required": ["id", "wid_sub", "is_super_admin", "membership"]
                                    }
                                }
                            }
                        },
                        "401": { "description": "Anonymous" }
                    }
                }
            },
            "/v1/auth/logout": {
                "post": {
                    "summary": "Clear the session cookie",
                    "responses": { "200": { "description": "Logged out" } }
                }
            }
        }
    }))
}
