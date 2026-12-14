# Task 0 dependency audit

Audit date: 2026-08-04

## Commands

```text
npm audit --json
npm explain react-router
npm explain react-router-dom
```

## High findings

### react-router

- Advisory: GHSA-qwww-vcr4-c8h2, RSC Mode CSRF bypass allowing action execution before a 400 response.
- Relationship: transitive production dependency of `react-router-dom`.
- Installed path: `security-console -> react-router-dom@7.18.2 -> react-router@7.18.2`.
- Affected range: `>=7.12.0 <8.3.0`.
- Safe version reported by npm: `react-router-dom@8.3.0`, which resolves `react-router` to a fixed release.

### react-router-dom

- Advisory: inherited from the vulnerable `react-router` dependency above.
- Relationship: direct production dependency.
- Installed version: 7.18.2.
- Affected range reported by npm: `>=7.12.0-pre.0` for the currently resolvable 7.x chain.
- Safe version reported by npm: 8.3.0.

## Decision

The findings are temporarily accepted for Task 0.1 rather than applying `npm audit fix --force`. The available fix is a major update from React Router 7 to 8, and the task explicitly prohibits an unapproved major update. A trial downgrade to 7.11.0 was rejected and reverted because the older release reintroduced multiple XSS, RCE, open-redirect, and denial-of-service advisories.

The current console uses only client-side `BrowserRouter`; it has no React Server Components, server actions, SSR, data routers, forms, loaders, or actions. Therefore the vulnerable RSC action-processing path is not reachable in the current deployment. This limits current exposure but does not remove the vulnerable production package.

React remains at 19.2 and Vite remains at 7.x. The follow-up is to evaluate React Router 8.3 in a dedicated compatibility change, checking imports, TypeScript types, BrowserRouter navigation, tests, and the production build before adoption. Until then, server-side router features must not be introduced.

