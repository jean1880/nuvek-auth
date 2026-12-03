# Security policy

## Supported versions

Only the latest release (and `master`) receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/jean1880/nuvek-auth/security/advisories/new),
not in a public issue. Only the maintainers see the report.

Include the version, the steps to reproduce and the impact you expect. Leave out real secrets,
tokens, tenant names and hostnames: a placeholder shows the problem just as well.

You should get an acknowledgement within a week. Once a fix is released, the advisory is published
with credit to the reporter unless you prefer otherwise.

## Scope

nuvek-auth decides who may call an API, so almost any flaw in it is a security problem. Of
particular interest:

- a request accepted with a token that is expired, not yet valid, signed by the wrong key, issued
  by another tenant or meant for another audience;
- a permission check (`require_permission`) that passes without the permission;
- the static machine token compared in a way that leaks its value or its length through timing;
- a ticket for a stream that can be reused, outlives its lifetime or works on another route;
- a token or the static API token reaching a log line, an error message or a `Debug` print;
- the Vue package writing a token to `localStorage`, `sessionStorage`, a cookie or the URL.

Vulnerabilities in Auth0 itself belong with Auth0.
