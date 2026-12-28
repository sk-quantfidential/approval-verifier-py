# feature.epic-CCR-0023.dev-deploy-acceptance

## Summary

A container image so the service runs in the local DEVELOPMENT stack and, later, on Hetzner Dev (epic-CCR-0023
dev-deploy-acceptance). The stack itself (Compose file, Keycloak realm, ingress) lives in crypto-credit-dev-env.

- Multi-stage build; the runtime image runs as an unprivileged user with no build tools.
- Settings come from environment variables at run time. Nothing secret is copied into the image, and
  `.dockerignore` keeps `.env` files, tests and local databases out of the build context.

## Testing

Built and run in the local stack: sign-in through Keycloak, then Screens A, F and G render with the demo data.
