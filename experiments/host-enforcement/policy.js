"use strict";

// Trusted sandbox policy, not caller-configurable lifetime or manifest input.
const APPROVAL_POLICY = Object.freeze({ id: "host-confirmation-60s-v1", ttl_ms: 60000 });
module.exports = { APPROVAL_POLICY };
