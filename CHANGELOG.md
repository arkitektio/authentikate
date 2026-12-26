# CHANGELOG


## v7.2.0 (2026-12-26)

### Features

- A provenance token gives out the args it carries
  ([`0ba3b19`](https://github.com/arkitektio/authentikate/commit/0ba3b193fb524676a7dcf3386ea8433efe4fa219))

Rekuest signs a task's args into its token (arg) when they are small. ProvenanceToken.args gives
  them out once they match the token's args hash, and None otherwise.

Co-Authored-By: Claude Code <noreply@anthropic.com>


## v7.1.0 (2026-12-01)

### Features

- Provenance tokens name the action that ran (aid, ach, anm)
  ([`dbaeec6`](https://github.com/arkitektio/authentikate/commit/dbaeec64440db46a46c5f3af213b02602e1349da))

Optional claims: an older issuer's tokens still decode, with all three None.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>

### Testing

- Narrow the optional provenance settings in test_empty_audience
  ([`89b9fa2`](https://github.com/arkitektio/authentikate/commit/89b9fa218ab073e98678336a4d65ad7c4dda4c91))


## v7.0.1 (2026-11-30)

### Bug Fixes

- An empty aud claim stays an empty list
  ([`3e6e2dd`](https://github.com/arkitektio/authentikate/commit/3e6e2dd490e307d5a345ad0b2da9ebf855c1e062))

coerce_aud_to_list turned [] into None, which aud: list[str] then refused, so a provenance token
  rekuest minted for an action naming no service in its ports (aud: []) was reported as malformed.
  Only a missing aud is None now; an empty one is left to the audience check (accepted under "*",
  refused otherwise).

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>


## v7.0.0 (2026-11-23)

### Features

- A guest's collabs name lok's collaboration keys, one across the hub
  ([`7fbc136`](https://github.com/arkitektio/authentikate/commit/7fbc1361a9d7bdfd97063405da7425aa8685659b))

The collabs claim is {key: [roles]} instead of {instance: {id: [roles]}}: a collaboration is lok's
  and every service of the organization reads the same entry. token.collab_roles() replaces
  token.collabs_here(instance); a service serving guests no longer needs its audience to name an
  instance.

BREAKING CHANGE: JWTToken.collabs is dict[str, list[str]] (collaboration key to roles);
  collabs_here(instance) and authentikate.scoped.current_instance are gone. A token with the old
  per-instance shape is refused.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>

### Breaking Changes

- Jwttoken.collabs is dict[str, list[str]] (collaboration key to roles); collabs_here(instance) and
  authentikate.scoped.current_instance are gone. A token with the old per-instance shape is refused.


## v6.1.1 (2026-11-23)

### Bug Fixes

- Every argument and return annotated, no Any; DTZ, bugbear and logging findings fixed
  ([`6f080b1`](https://github.com/arkitektio/authentikate/commit/6f080b1a6a15b6d5042e5f91966920dd374f16cf))

The rest of the arkitekt standard by hand. The package was nearly clean under its old config (which
  ignored ANN401 and left the tests out); now: - Parameters that took Any take `object` (widening,
  so every caller still type-checks): the args of canonicalize_v1 / args_hash / verify_args /
  ProvenanceToken.verify_args, the revocation payload, the collabs validator's input, the auth
  extensions' resolver source; the lazy module __getattr__ returns `object` (the exported names are
  declared under TYPE_CHECKING, so their types are unchanged); full_members_only's wrapper takes an
  HttpRequest and returns an HttpResponseBase. - The two re-raises inside except blocks chain to the
  caught error; the authentication-failure log passes the exception itself as exc_info. - The tests
  (now linted) are annotated with their fixtures' real types; the SimpleNamespace stand-ins for Info
  are cast to the Info they stand in for; token timestamps come from an aware now() (same epoch
  seconds). kraph's type check against this authentikate is unchanged (0 beyond its baseline). No
  behaviour change: the suite passes as before (292) and the test project's SDL is byte-identical.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>

### Code Style

- Adopt the arkitekt Python standard (ruff format, safe fixes)
  ([`a4c20a7`](https://github.com/arkitektio/authentikate/commit/a4c20a777df2608ae52735860badcd4d62c4e997))

ruff.shared.toml / pyright.shared.json synced from arkitektio/.github; the repo's own settings move
  to ruff.toml / pyrightconfig.json (migrations excluded; the tests and the test project are now
  linted and type-checked too; the documented reportIncompatibleVariableOverride exemption for
  pydantic discriminators carries over); ruff and basedpyright pinned in the dev group, which takes
  over the deprecated tool.uv.dev-dependencies; the old [tool.ruff] / [tool.basedpyright] sections
  go, and the repo's own quality.yaml becomes one call to the shared python-quality workflow. The
  code is reformatted (line length 88, as Black) and ruff's safe fixes applied (import order, unused
  imports in the tests, datetime.UTC). No behaviour change: the suite passes as before (292) and the
  test project's SDL is byte-identical.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>

Claude-Session: https://claude.ai/code/session_011cg5eFTPpZkvu6HSjH3Bwp

### Continuous Integration

- The shared quality workflow, required, with a type-check baseline
  ([`0c689de`](https://github.com/arkitektio/authentikate/commit/0c689def5e37e835ce778a27a464b0fc5bfebeec))

.basedpyright/baseline.json holds the 141 errors the repo had when it adopted the standard, tests
  included (written with Python 3.12, as CI runs it): CI fails on any other. .git-blame-ignore-revs
  lists the formatting-only commit.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>

### Refactoring

- Adopt Python 3.11 typing (X | None, builtin generics, collections.abc)
  ([`abe7167`](https://github.com/arkitektio/authentikate/commit/abe716784aad7f21b48f425117935dd5d46d8b36))

Rewrite Optional[X]/Union[A, B] to X | None / A | B, List/Dict/Tuple/Type/Set to builtins,
  typing.Callable & co. to collections.abc, and other pyupgrade rewrites for the >=3.11 floor.
  Enforce it with ruff's UP rules (UP037, UP038 and UP042 ignored; generated api/schema.py keeps
  typing imports).

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>


## v6.1.0 (2026-10-28)

### Chores

- Refresh the lock
  ([`261657f`](https://github.com/arkitektio/authentikate/commit/261657f10a73a93a93adab3a142e63542a3dc6a5))

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>

### Features

- A service's catch-all scope and admin role pass every check
  ([`9b4b70a`](https://github.com/arkitektio/authentikate/commit/9b4b70ae8d6b93c5d0ffff25bd1ab3ec12a42b7b))

`declare_catch_alls(scope=..., role=...)` names the scope that grants an app everything a service
  offers and the role that lets a member do everything in it. Fields keep publishing the specific
  scope or role they need. The check lets the catch-alls through wherever one is asked for. A guest
  never passes on a role this way.

`enforce_scopes` (default on) can turn the runtime scope check off while apps' clients catch up. The
  `@auth` directive publishes the scopes either way.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>


## v6.0.0 (2026-10-27)

### Features

- An organization is named by its issuer and the issuer's id
  ([`df64687`](https://github.com/arkitektio/authentikate/commit/df646874ff70ed6376d119c32a903a7824b353ce))

The org claim is only unique per issuer: a service that trusts two loks saw both organizations "1"
  as one row. Organization.slug becomes `identifier`, holding "<iss>#<org>"
  (JWTToken.org_identifier), and the allow-list matches it. An issuer containing "#" is refused.
  ProvenanceToken gains an optional `org` claim.

BREAKING CHANGE: Organization.slug is renamed `identifier` and holds "<iss>#<org>";
  allowed_organizations entries must name the issuer too.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>

### Breaking Changes

- Organization.slug is renamed `identifier` and holds "<iss>#<org>"; allowed_organizations entries
  must name the issuer too.


## v5.1.0 (2026-10-19)

### Features

- A service that knows its hub accepts only tokens minted for that hub
  ([`23baa3a`](https://github.com/arkitektio/authentikate/commit/23baa3a26cc19afff5c998d0651983e983ada200))

AUTHENTIKATE.HUB (the hub's uuid) makes the token's hub claim essential and equal to it. An audience
  names a service only within its hub (aud: mikro), so the hub is what tells two hubs' services
  apart. A service of no hub (the coordination server) does not check it.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>

### Testing

- No longer check for a directive that is gone
  ([`8517fa0`](https://github.com/arkitektio/authentikate/commit/8517fa015d745dc47b1a31431e7871ec01e39e82))

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>


## v5.0.0 (2026-10-18)

### Features

- A guest is granted collaborations, with roles that hold only inside them
  ([`08a4030`](https://github.com/arkitektio/authentikate/commit/08a4030c56c97625577d0992f5238bfdf6f4ccb1))

A guest's token carries a collabs claim, by service instance, with the roles held in each
  collaboration ({"12": {"5": ["editor"], "9": []}}), instead of per-object grants.
  token.collabs_here(instance) reads them, for this service's own instance: its audience (one that
  is * names no instance, and serves no guests). On an allow_scoped field a guest passes the role
  requirements when one of their collaborations holds them; the resolver checks the target is in
  such a collaboration.

BREAKING CHANGE: the objects claim, ObjectGrant/parse_grant, grants_for, sharers and their
  narrowing, the HUB setting, current_hub, the @shared directive and AuthExtension(shared_by=...)
  are removed, and enforce_scoped() takes no resolver.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>

### Breaking Changes

- The objects claim, ObjectGrant/parse_grant, grants_for, sharers and their narrowing, the HUB
  setting, current_hub, the @shared directive and AuthExtension(shared_by=...) are removed, and
  enforce_scoped() takes no resolver.


## v4.4.2 (2026-10-18)

### Bug Fixes

- An authentikate error a resolver raises reaches the client with its code
  ([`b1759b8`](https://github.com/arkitektio/authentikate/commit/b1759b8fa917b06cd6348119a92bee6223a2d3c5))

A resolver refusing a scoped member (ShareInsufficient from `require_shared`,
  FullMembershipRequired) raised the plain exception, so its client saw the server-side message and
  no `code`/`reason`. AuthentikateExtension now rewrites such errors after execution, as
  strawberry's MaskErrors does: `PERMISSION_DENIED`/`SHARE_INSUFFICIENT` and the client message, the
  detail left in the log.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>


## v4.4.1 (2026-10-18)

### Bug Fixes

- @auth prints only what a field requires
  ([`94e95d0`](https://github.com/arkitektio/authentikate/commit/94e95d028b9057df12b4094bc4fcebdc354cb9f0))

Every argument of `@auth` was printed, as `null` when unset, so each field's requirements were
  buried in seven nulls. Unset ones are left out now: `@auth(any_role_of: ["editor"])`, or a bare
  `@auth` for authentication alone.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>


## v4.4.0 (2026-10-18)

### Features

- A grant names who shared it, and reaches no further than they may
  ([`a8febbc`](https://github.com/arkitektio/authentikate/commit/a8febbcea5d9a6d2808c75d62d15708a378d3ffd))

A grant in the `objects` claim may end in `~<sharer>`, the sharer's sub:
  `@mikro/image:42#derived~8`. `ObjectGrant.sharer` carries it, `parse_grant` and `str()` round-trip
  it, and grants without one still parse.

Where a sharer's membership in this service is blocked, the GraphQL extension drops their grants
  from the request's token (`anarrow_scoped_token`, and its sync twin) before anything reads it; a
  sharer with no membership here has never used the service and is not blocked. `JWTToken.sharers`
  and `without_sharers` do the bookkeeping.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>

- A share can permit a write, and the schema says what each field requires and which share reaches
  it
  ([`c832c96`](https://github.com/arkitektio/authentikate/commit/c832c96a28fff2ab44875ab2622e07f4bda70ea5))

`@auth` now publishes every requirement: `any_scope_of`, `any_role_of` and `any_org_role_of` were
  checked but never shown. A new `@shared(by: [...])` schema directive (OBJECT, FIELD_DEFINITION)
  speaks the grant notation: which shares reveal a type, which reach of the parent's share reveals a
  field, which shares permit a mutation.

`AuthExtension(..., shared_by=["@mikro/scene#annotate"])` opens a mutation to scoped members holding
  a grant of a listed structure, publishes `@shared`, and refuses everyone else among them
  (SCOPED_READ_ONLY). For a scoped member the field's roles are their sharer's to hold: the resolver
  checks the object, the reach and the sharer (SHARE_INSUFFICIENT, raised by arkitekt-service's
  `require_shared`). Full members are checked as before.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>


## v4.3.0 (2026-10-17)

### Bug Fixes

- A WebSocket operation closed from another task tears down without an error
  ([`cc57275`](https://github.com/arkitektio/authentikate/commit/cc572752e3d3bada87ee5b68919c7b2da65a5d33))

When a subscription errors and the client disconnects, strawberry closes the operation's stream from
  another task, so on_operation's finally ran in a context that never set the auth context
  variables, and resetting them raised "created in a different Context". The context that set them
  ends with the operation: there is nothing left to undo, and nothing else is reset.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>

### Features

- Scoped members, who were shared a few objects, are served read-only where reads are narrowed
  ([`cd784a1`](https://github.com/arkitektio/authentikate/commit/cd784a10698ae154cea9103daa92ad93433e392d))

lok marks a member shared only some objects of an organization with an `objects` claim, keyed by
  hub. A token now reads it: `is_scoped`, `grants_for(hub)` and `ObjectGrant`/`parse_grant`, with
  lok's own patterns. An unreadable grant is dropped, never widened.

Which rows a shared object covers is the hosting service's business, so authentikate only decides
  whether such a token is served:

- `authenticate_token` rejects it (SCOPED_TOKEN_UNSUPPORTED) unless something in the process narrows
  reads and said so (`authentikate.scoped.enforce_scoped`), and knows its hub (`HUB`, or the
  enforcer's resolver). - Where served it is read-only: its mutations and subscriptions are refused
  at validation (SCOPED_READ_ONLY), unless every root field of a mutation opted in with
  `AuthExtension(allow_scoped=True)`. Fields requiring roles, `require_full_member` and
  `@full_members_only` refuse it (FULL_MEMBERSHIP_REQUIRED). - `SCOPED_TOKENS: auto | reject | self`
  (default auto): `self` leaves every rule to a service that applies its own (lok).

Full members are unaffected.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>


## v4.2.0 (2026-09-26)

### Features

- Mirror the OIDC profile claims onto User; preferred_username gets its own column
  ([`35df79a`](https://github.com/arkitektio/authentikate/commit/35df79a15ae6257233064a79de941c413cc63502))

The token's preferred_username was stored on Django's first_name, so User had no preferred_username
  attribute. authentikate's own GraphQL type papered over that with a field_name mapping, but every
  service declaring its own narrow User type (mikro, bank) wrote `preferred_username: str` and
  failed at query time with "'User' object has no attribute 'preferred_username'".

- User.preferred_username is a real column; migration 0007 moves existing values off first_name and
  resets changed_hash so each profile re-syncs from the next token. - The optional OIDC standard
  profile claims (name, given_name, family_name, nickname, email, email_verified, picture, locale,
  zoneinfo) are parsed from the token and mirrored onto User on every metadata change:
  first_name/last_name/email now carry given_name/family_name/email, the rest have their own
  nullable columns. A claim the issuer stops sending is cleared. Profile changes alone now trigger a
  re-sync. - The User GraphQL type exposes the display fields (email is kept off the schema).

Note: first_name no longer holds the username. Code that read user.first_name as the username must
  read user.preferred_username.

Co-Authored-By: Claude Opus 5.5 (1M context) <noreply@anthropic.com>


## v4.1.1 (2026-09-16)

### Bug Fixes

- Drop the never-populated name from the Client GraphQL type
  ([`5fc13af`](https://github.com/arkitektio/authentikate/commit/5fc13af4a623d5842d46e6d613015c62cc36be40))

Clients are created from tokens in expand.py, which carry no display name, so Client.name was null
  on every row while the type declared it String!. Any selection of client { name } therefore failed
  with "Cannot return null for non-nullable field Client.name". Remove the field instead of making
  it nullable: nothing ever writes it.

Also sync uv.lock with the 4.1.0 version bump.

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>


## v4.1.0 (2026-09-02)

### Chores

- Sync uv.lock with the 4.0.1 version bump
  ([`291c03c`](https://github.com/arkitektio/authentikate/commit/291c03c812192dc8b63452b9a71be5fc6db7eae1))

semantic-release updates `project.version` in pyproject.toml but does not refresh uv.lock, so the
  lock's record of this project's own version trails the release that just happened -- it said 4.0.0
  against a pyproject on 4.0.1. The same drift was already there before 4.0.1 (lock on 3.2.0 against
  a pyproject on 4.0.0), so it has been accumulating for several releases and reappears on the next
  `uv sync` for whoever runs one first.

Only the `[[package]] name = "authentikate"` version entry changes; no dependency is added, removed,
  or re-resolved.

This will recur on every release until the lock is refreshed as part of the release commit -- worth
  pointing `[tool.semantic_release]` at it rather than fixing by hand each time.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>

Claude-Session: https://claude.ai/code/session_01HWdmAQbwdmj8AfJ9vVend9

### Continuous Integration

- Fix the chronically-red quality workflow
  ([`6158c61`](https://github.com/arkitektio/authentikate/commit/6158c610abd503b1e30d9356930b90269d2a95d5))

The quality workflow has failed on every run on main since July 2025 -- 30 consecutive red runs --
  so the ruff and basedpyright gates have been reporting nothing for a year.

The cause was two ruff versions. CI ran `uvx ruff check .`, which resolves the *latest* ruff at run
  time, while pyproject pinned `ruff>=0.0.282,<0.0.283` from 2023 for contributors. The config was
  written for the old one, so the new one rejected it: `extend-select` and `extend-ignore` moved
  under `[tool.ruff.lint]`, and ANN101/ANN102 were removed outright, making them warn as no-ops. CI
  also lints `.` while the exclude list covers `tests` but not `test_project`, which is how four
  real findings there went unseen.

So: the config moves to `[tool.ruff.lint]`, the two removed rules are dropped, and the
  dev-dependency adopts the ruff generation CI actually runs. CI switches from `uvx ruff` to `uv run
  ruff` so the lockfile is the single version and a contributor's local run matches CI -- a floating
  linter can turn the build red with no commit, which is how this started. The four findings in
  test_project/schema.py are fixed rather than excluded: one unused import, three missing
  docstrings.

Also removes `tests/test_expand copy.py`, a stray duplicate whose only test was byte-identical to
  `test_expand.py::test_authenticate_token`.

Finally, guards the two publish steps in the release workflow. They ran unconditionally, but
  semantic-release only builds when the commits since the last tag warrant a version -- so on a
  non-releasing commit like this one, `semantic-release publish` would re-attach assets to an
  already published tag and `uv publish` would find nothing in dist/ to upload, failing the
  workflow. A non-empty dist/ is exactly the signal that a release was cut, so both steps now key
  off it.

Verified locally with the workflows' own commands: ruff, basedpyright, and 218 tests all pass.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>

Claude-Session: https://claude.ai/code/session_01HWdmAQbwdmj8AfJ9vVend9

### Features

- Check verified tokens against the issuer's revocation list
  ([`15d3695`](https://github.com/arkitektio/authentikate/commit/15d3695702a7752340df10dacb70fa67c2ac96e0))

A JWT is verified offline, so once issued it stayed valid until `exp` whatever lok decided in the
  meantime. lok now publishes the `jti`s of the access tokens it has revoked but which have not yet
  expired; an issuer configured with `revocation_uri` has every verified auth token checked against
  that list and refused with the new `TokenRevokedError` (`UNAUTHENTICATED`/`TOKEN_REVOKED`) while
  its `jti` is on it.

The cost model is one number. The list is fetched at most once per `revocation_refresh_interval`
  (default 60s) per issuer and every check in between is answered from the cached copy, so the
  outbound request rate is set by configuration, not by inbound traffic: a thousand tokens presented
  within one interval cost one fetch, and concurrent first-callers share it. A failed fetch keeps
  the stale copy and is not retried before the next interval; until a first load succeeds no token
  is treated as revoked. Both are logged.

The check runs after signature and claims validation, so a forged token can never trigger a fetch or
  a revocation error. A token without a `jti` is refused when its issuer checks revocation, since it
  could never be revoked. Static tokens are never checked.

Non-breaking: the setting is off unless `revocation_uri` is set, on any issuer

kind. Expected document shape: `{"revoked": ["<jti>", ...]}` (a bare list is accepted too).

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>

Claude-Session: https://claude.ai/code/session_015Eocy8dkcPk1EALbZMLK2X


## v4.0.1 (2026-08-21)

### Bug Fixes

- Reject a blank AUDIENCE and throttle failed JWKS loads
  ([`1b1315c`](https://github.com/arkitektio/authentikate/commit/1b1315c4b724c43ca2423f144e96f41377119880))

Findings from a security audit of the token verification path.

**A blank AUDIENCE silently disabled the provenance audience check.** `_check_audience` guarded
  itself with `if provenance.audience`, so an empty string -- an unset environment variable,
  typically -- skipped the check entirely and accepted a provenance token minted for any other
  service. The auth path read the same value as a literal audience no token could match, so it
  failed every request with an opaque claim error instead. Neither reading is what an operator
  means, so a blank audience is now rejected as configuration, at startup, on both the
  `AUTHENTIKATE` and `PROVENANCE` blocks; `"*"` remains the way to accept any audience deliberately.
  The truthiness guard is gone as well, so a future blank value cannot re-open the check.

Released as a patch rather than a break: a deployment configured with `AUDIENCE: ""` now fails at
  startup instead of booting, but it was already either failing closed on every request or silently
  accepting another service's provenance tokens, so nothing that worked before stops working.

**An unreachable issuer turned inbound requests into outbound ones.** Refreshes were throttled but
  the initial load was not, and the initial load is what runs while the issuer has been unreachable
  since startup. Each attempt held the cache lock for the full request timeout, so concurrent
  requests queued behind one another: 20 concurrent requests produced 20 outbound fetches, fully
  serialized. An unauthenticated caller could stall authentication for everyone while hammering an
  issuer that was already struggling. A failed load is now remembered for `min_refresh_interval` and
  reused as a failure, so requests fail fast; recovery is delayed by at most that interval. The same
  20 requests now produce one fetch. The JWKS request timeout is also stated explicitly
  (`request_timeout`, default 5s) rather than inherited from httpx.

Also documents two residual risks that are configuration decisions rather than defects: the default
  header alias lists let a client route a credential around a proxy that only knows about
  `Authorization`, and `App`/`Release`/`Device` rows are created from token claims with no
  equivalent of `ALLOWED_ORGANIZATIONS` to bound them.

Corrects an overstatement in `_select_key_hints`: the post-verification `iss` assertion compares the
  payload against a claim read from that same payload, so it restates the issuer binding that key
  selection plus the signature already establish, rather than adding to it.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>

Claude-Session: https://claude.ai/code/session_01HWdmAQbwdmj8AfJ9vVend9


## v4.0.0 (2026-08-21)

### Features

- Jwt changes to harden security
  ([`c1484e8`](https://github.com/arkitektio/authentikate/commit/c1484e89745fd459b8aa98e6ac72f31011fde543))


## v3.2.0 (2026-08-20)

### Features

- Accept AUDIENCE="*" as an explicit "any audience"
  ([`4855a59`](https://github.com/arkitektio/authentikate/commit/4855a59f08aab7c0bd26d65cba10a1d2afc4483e))

3.0.0 made the `aud` claim checkable, but left no way to say "this service deliberately accepts any
  audience". The only way to get that behaviour was to leave AUDIENCE unset, which is
  indistinguishable from having forgotten it -- and which 4.0 will reject outright.

AUDIENCE="*" now means accept any audience, on the auth-token check and the provenance one alike. It
  carries the same security posture as leaving the setting unset, so it still warns at startup, but
  it reads as a decision rather than an oversight and will satisfy the 4.0 requirement. For
  provenance, where AUDIENCE is required, it is simply how you spell "any" -- the choice still has
  to be written down.

The wildcard drops the `aud` constraint entirely rather than widening it, so a token with no `aud`
  at all is accepted too. That is deliberate: "*" must never end up *stricter* than omitting the
  setting, which is what would happen if `aud` stayed an essential claim.

"*" is config-side only. It says what this service accepts; a token whose own `aud` claim contains
  "*" gains nothing, and a service configured with a literal audience still rejects it. A token-side
  wildcard would let an issuer mint one credential valid at every service, re-opening exactly the
  cross-service replay that audience checking exists to prevent. Two tests pin that distinction --
  one per check -- so the two readings cannot be conflated later.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>


## v3.1.0 (2026-08-20)

### Features

- Report auth failures with a machine-readable code and reason
  ([`fad68c2`](https://github.com/arkitektio/authentikate/commit/fad68c2d9d24466b8d007f7533efbd0fc16fc3b2))

Authentication and authorization failures reached the client as prose and nothing else: a bare
  GraphQLError whose message was the only signal. A client could not tell an expired token (refresh
  and retry) from a missing scope (never going to work) without parsing English.

Every failure now carries kante's coarse `extensions.code` (UNAUTHENTICATED / PERMISSION_DENIED /
  INTERNAL_ERROR) plus `extensions.reason` for the specific one (TOKEN_EXPIRED, INSUFFICIENT_SCOPE,
  MEMBERSHIP_BLOCKED, PROVENANCE_ACTOR_MISMATCH, ...). Two levels rather than one flat vocabulary:
  `code` is the branch clients act on, so a new `reason` can be added without breaking a handler
  that switches on `code`. This reuses kante.errors rather than forking a parallel set of codes.

`code`, `reason` and `client_message` are plain class attributes on the exceptions, so
  authentikate.errors stays free of any GraphQL import -- those exceptions must remain django
  PermissionDenied subclasses for the non-GraphQL callers documented in the README. The translation
  lives in authentikate.strawberry.errors and is applied in exactly two places: the field
  directives, and the schema extension's authenticate/expand block (deliberately not around the
  yield, so a resolver's own failure is not relabelled as an auth failure).

Authorization failures name the requirement and carry it in extensions (requiredScopes,
  requiredRoles, requiredOrganizationRoles). That discloses nothing new -- the Auth schema directive
  already publishes required scopes and roles into the introspectable schema.

Authentication failures no longer echo the rejected value. The issuer, audience or key id in a bad
  token is attacker-supplied, and reflecting it turns the error surface into a probe for what this
  service trusts; the detail is logged at WARNING instead. Callers asserting on authentication
  message text should assert on extensions.reason.

Also fixes a latent test-isolation bug: get_settings() memoises into a module global while several
  tests mutate settings.AUTHENTIKATE in place, so whichever test ran first decided the cached value
  for the whole session. An autouse fixture now clears it around each test.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>


## v3.0.0 (2026-08-20)

### Features

- Bind tokens to their issuer, enforce audience, ship a typed API
  ([`d74aaad`](https://github.com/arkitektio/authentikate/commit/d74aaadb93518a7086cef08286f3a9ed6a8f88a3))

Security audit remediation plus API hardening.

Two authentication bypasses are fixed:

* Cross-issuer token forgery. Every configured issuer's JWKS was merged into one flat key set
  indexed by kid, and the iss claim was never checked against the issuer that owned the key -- so
  with two or more issuers configured, any one of them could mint a token claiming to be another and
  impersonate its users with arbitrary roles and organization. Keys are now resolved *from* the iss
  claim and scoped to that single issuer, and an unknown issuer is rejected before any I/O. * No
  audience validation. Only exp was validated, so a token an issuer minted for one service was
  accepted verbatim by every other. AUDIENCE is now enforced when configured (warned about when
  not).

Also fixed: provenance actor binding was never enforced (verify_actor existed but nothing called it,
  so a valid provenance token could be replayed under another agent's credentials); two rsa issuers
  on the default key_id broke every authentication with JwksError; static tokens ignored exp and had
  no production guard; a debug print leaked the full signed provenance token on every decode;
  blocked memberships were skipped on several expansion paths; and usernames derived from a URL
  issuer failed Django's own username validator, leaving token-provisioned users uneditable in the
  admin.

API: the package now ships py.typed -- under PEP 561 consumers of this fully annotated, strictly
  typed package previously got no types at all -- and exports a curated public API from the package
  root. Those exports resolve lazily (PEP 562) because Django imports the app before the registry is
  ready.

BREAKING CHANGE: token roles are no longer mirrored onto Django Groups; an IdP role matching a
  permission-bearing group silently granted those permissions. Use AuthExtension(roles=...) or the
  new AuthExtension(org_roles=...) instead. expand_user_from_token and aexpand_user_from_token now
  require an active_org claim and enforce blocked memberships. AuthentikateSettings.load_key /
  aload_key are removed in favour of resolve_key_set(iss, kid) -- they were the mechanism behind the
  cross-issuer forgery. Provenance AUDIENCE is now required. Static tokens raise
  ImproperlyConfigured when DEBUG is False. Minimum kante is now 2.1.1. See docs/UPGRADING.md.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>

### Breaking Changes

- Token roles are no longer mirrored onto Django Groups; an IdP role matching a permission-bearing
  group silently granted those permissions. Use AuthExtension(roles=...) or the new
  AuthExtension(org_roles=...) instead. expand_user_from_token and aexpand_user_from_token now
  require an active_org claim and enforce blocked memberships. AuthentikateSettings.load_key /
  aload_key are removed in favour of resolve_key_set(iss, kid) -- they were the mechanism behind the
  cross-issuer forgery. Provenance AUDIENCE is now required. Static tokens raise
  ImproperlyConfigured when DEBUG is False. Minimum kante is now 2.1.1. See docs/UPGRADING.md.


## v2.2.1 (2026-06-29)

### Bug Fixes

- Make concurrent authentication race-safe
  ([`47a6c48`](https://github.com/arkitektio/authentikate/commit/47a6c4803a79a0b4ecb1c2724842f63218cd364c))

Concurrent requests authenticating the same not-yet-existing token could race in
  expand_user_from_token / aexpand_user_from_token: both passed the get() lookup, both attempted an
  INSERT, and the loser hit the (sub, iss) unique constraint with an IntegrityError ("cannot create
  because it exists"). Wrap the create save in try/except IntegrityError and re-fetch the winner's
  row on conflict, mirroring what get_or_create does internally while preserving the existing
  creation side-effects (unusable password, group sync, active-org resolution). No lock needed.

Also add unique constraints so the App/Release get_or_create paths cannot silently create duplicate
  rows under concurrency: - App.identifier is now unique - Release is now unique per (app, version)
  (migration 0006). Note: applying 0006 to a database that already contains duplicate App/Release
  rows will fail and requires manual dedup first.

Add tests/test_concurrent_access.py covering the recovery path (async and sync), repeated-expansion
  idempotency, and the new uniqueness constraints.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>

Claude-Session: https://claude.ai/code/session_01TXJvUceiFdV5on23ct7tjz

### Chores

- Replace mypy with basedpyright
  ([`ccc5f8b`](https://github.com/arkitektio/authentikate/commit/ccc5f8b159e3df7e2ba66cd79940b5eac24765d4))

Swap the type checker from mypy (with mypy_django_plugin + pydantic.mypy) to basedpyright:

- Drop django-stubs; add basedpyright and django-types (the pyright-compatible Django stubs that
  teach the checker about Model.objects, field descriptors, etc.). - Replace
  [tool.mypy]/[tool.django-stubs] config with [tool.basedpyright] (standard mode,
  migrations/tests/examples excluded). Disable reportIncompatibleVariableOverride since Pydantic
  models intentionally narrow inherited fields (discriminator literals, optional->required in
  subclasses). - Update the CI quality workflow to run `uv run basedpyright`.

Code fixes to satisfy the new checker (no behavior change): - Convert pydantic field_validators to
  the idiomatic `@classmethod` form with a bare `cls`, dropping the explicit `cls: Type[...]`
  annotations; remove the now unused `Type` imports. - Ignore ANN102 in ruff (consistent with the
  already-ignored ANN101) now that `cls` is unannotated. - Add a targeted pyright ignore on
  set_provenance for the cross-library ProvenanceToken/Provenance protocol invariance.

basedpyright, ruff, and the full test suite (103) all pass.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>

Claude-Session: https://claude.ai/code/session_01TXJvUceiFdV5on23ct7tjz


## v2.2.0 (2026-06-24)

### Features

- Fix to new Ed22519
  ([`6b1a241`](https://github.com/arkitektio/authentikate/commit/6b1a241cfef566641b3189dea21df6aaa065622c))


## v2.1.2 (2026-06-18)

### Bug Fixes

- With strict proevenance
  ([`07764d3`](https://github.com/arkitektio/authentikate/commit/07764d3054532e4d15b8ae2f2a436a8a55794fc8))


## v2.1.1 (2026-06-18)

### Bug Fixes

- New stuff
  ([`0c03627`](https://github.com/arkitektio/authentikate/commit/0c036277dcd8f530ffd6c7af9677c7c4d3ec2955))


## v2.1.0 (2026-06-18)

### Features

- Add provenance-token verification for the consuming/audience end. A new
  ([`dde9dcb`](https://github.com/arkitektio/authentikate/commit/dde9dcb24e2e206285dca8edfa241ffb2c9ab138))


## v2.0.1 (2026-06-12)

### Bug Fixes

- Search lowercase rekuest task header names (ASGI lowercases headers)
  ([`20342b5`](https://github.com/arkitektio/authentikate/commit/20342b52b4bead1c750d6bf410665688a0650869))

ASGI servers and strawberry's channels handler deliver header names lowercased, so the default
  rekuest_header candidates never matched a real Rekuest-Task header over HTTP.

Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>


## v2.0.0 (2026-06-12)

### Features

- Major fixes for types and stuff
  ([`01b9bc1`](https://github.com/arkitektio/authentikate/commit/01b9bc19faa8407c7bea0808ac1b5105772dae7d))


## v1.3.0 (2026-06-01)


## v1.2.0 (2026-06-01)

### Features

- Harden malformed headers
  ([`62f6ab1`](https://github.com/arkitektio/authentikate/commit/62f6ab1b0c72ba218257c011eb0ee6c25a4a4c8d))

- Task framework
  ([`b03f235`](https://github.com/arkitektio/authentikate/commit/b03f235b309492ed16db9be4b3675bf8e0d8fd01))


## v1.1.0 (2026-04-27)

### Features

- Fix the aiohttp error?
  ([`65330b0`](https://github.com/arkitektio/authentikate/commit/65330b045ffe4482a1d45266e497491f16579e3e))

Co-authored-by: Copilot <copilot@github.com>


## v1.0.1 (2026-03-17)

### Bug Fixes

- Add ids to fit the new kante federation types
  ([`f3dd6fe`](https://github.com/arkitektio/authentikate/commit/f3dd6fea3d51368bc7cfe919bbda4aec3f9e30e9))


## v1.0.0 (2026-03-11)

### Features

- Removal of the protocols and bake to just the device
  ([`2ed271d`](https://github.com/arkitektio/authentikate/commit/2ed271df3e7d14420e00b3539dbcc92fe56ef683))


## v0.32.0 (2026-01-17)

### Features

- Better raise errors
  ([`22c630d`](https://github.com/arkitektio/authentikate/commit/22c630dd19fe3a9943bb29472cab47a0e0121473))


## v0.31.0 (2026-01-17)

### Features

- Implement jwks_uri
  ([`82198f5`](https://github.com/arkitektio/authentikate/commit/82198f5ea2c045881365a30b65e3484dd186ef2b))


## v0.30.0 (2025-12-05)

### Features

- Add device id
  ([`b20ae20`](https://github.com/arkitektio/authentikate/commit/b20ae2038f50ae6f161f77b0cf75e85290823554))


## v0.29.0 (2025-12-05)

### Features

- Add app and release fields
  ([`88e7816`](https://github.com/arkitektio/authentikate/commit/88e7816be504828db7bdeffcf460808d5a76ae7f))


## v0.28.0 (2025-09-25)


## v0.27.0 (2025-09-25)

### Features

- Add membership blocked feature
  ([`305ccf3`](https://github.com/arkitektio/authentikate/commit/305ccf38b13ec8e73463d0076617e45465127677))

- Update kante
  ([`9ee5640`](https://github.com/arkitektio/authentikate/commit/9ee56409df887b1c3227c17d6dfc78719da82d0c))


## v0.26.0 (2025-09-25)


## v0.25.0 (2025-09-25)

### Features

- We now have memberships
  ([`f78ae6a`](https://github.com/arkitektio/authentikate/commit/f78ae6a672fbc61a81c73f71f590efe69051f06e))

- With membership
  ([`e50663e`](https://github.com/arkitektio/authentikate/commit/e50663ea72e3c857faedeac6face8f8b00a8cc3c))


## v0.24.0 (2025-08-07)

### Features

- Add highest kante
  ([`0b61811`](https://github.com/arkitektio/authentikate/commit/0b618112c6b61c6685641830997ddc5c46269615))


## v0.23.0 (2025-07-18)

### Features

- Add any of role
  ([`a1fcc48`](https://github.com/arkitektio/authentikate/commit/a1fcc48a58ec89ddf09023e5281d78482d4f34ba))


## v0.22.0 (2025-07-18)

### Features

- Add static token with organization
  ([`1ad00b7`](https://github.com/arkitektio/authentikate/commit/1ad00b777a132d9388e3925db4a5636149530202))


## v0.21.1 (2025-07-17)

### Bug Fixes

- Add reset_orgniation initialization
  ([`9d161d7`](https://github.com/arkitektio/authentikate/commit/9d161d781ad414f8833febfa2a373f742d13f1b6))


## v0.21.0 (2025-07-16)

### Features

- Fix lack of ogrgniazion in request
  ([`cf56d99`](https://github.com/arkitektio/authentikate/commit/cf56d9982477449b6da327e07f9bca53cdf585c8))


## v0.20.0 (2025-07-16)


## v0.19.0 (2025-07-11)

### Features

- Add organization
  ([`0206f7e`](https://github.com/arkitektio/authentikate/commit/0206f7e02e5aad99e1e2b5d78309ca0052f4d712))


## v0.18.2 (2025-07-11)

### Features

- Added support for async stuff
  ([`06e9383`](https://github.com/arkitektio/authentikate/commit/06e9383268afc7f4501fdcdec411cb6f539b5afa))


## v0.18.1 (2025-07-11)

### Bug Fixes

- Maybe this time?
  ([`4090136`](https://github.com/arkitektio/authentikate/commit/409013653e1aca11d9c1256def9788ca438fc992))


## v0.18.0 (2025-07-11)

### Bug Fixes

- Hopefully fix subscriptions
  ([`cdf6a12`](https://github.com/arkitektio/authentikate/commit/cdf6a1273dca29c85e7f6cc83e8eb2053e2be744))

### Features

- Add new kante
  ([`227ced2`](https://github.com/arkitektio/authentikate/commit/227ced26a3e127fe7e4028c94c766b540be72e66))


## v0.17.1 (2025-07-11)

### Chores

- Add tests
  ([`d4b1fa7`](https://github.com/arkitektio/authentikate/commit/d4b1fa7a200ad254709415b6403aff220e14736a))


## v0.17.0 (2025-07-11)

### Bug Fixes

- Add resolve async
  ([`fdbcfbf`](https://github.com/arkitektio/authentikate/commit/fdbcfbfd3b1fd7f2b858ced5938afe547c50e283))

### Features

- Update kante
  ([`911e9c5`](https://github.com/arkitektio/authentikate/commit/911e9c5120313a88e360e1d206663f2468de3c9f))


## v0.16.0 (2025-07-11)

### Features

- Add auth
  ([`48064a4`](https://github.com/arkitektio/authentikate/commit/48064a479c5f7b789765340a37034e80e61e0028))


## v0.15.0 (2025-07-10)

### Features

- Add organization support
  ([`40e5dca`](https://github.com/arkitektio/authentikate/commit/40e5dca8adfc8441ecee505ecf7577e1094bfcc1))


## v0.14.0 (2025-05-09)

### Bug Fixes

- Correct function name typos in user and client token expansion
  ([`bde2677`](https://github.com/arkitektio/authentikate/commit/bde26775893b8bb184934ed9f7fccb26090464d7))


## v0.13.0 (2025-05-09)

### Features

- Simplify user creation logic in aexpand_user_from_token
  ([`111f201`](https://github.com/arkitektio/authentikate/commit/111f201368d490474a2edc1fca811a1e8c17c3f2))


## v0.12.0 (2025-05-09)

### Features

- Refactor so that we dont need to rely on a specific model
  ([`be30139`](https://github.com/arkitektio/authentikate/commit/be301397f432d23f3c4551e26df1367286978be1))


## v0.11.0 (2025-05-09)

### Features

- Update JWTToken audience field to support list and add tests
  ([`919487f`](https://github.com/arkitektio/authentikate/commit/919487f15251a5901660e25c64268628e1869aa7))


## v0.10.0 (2025-05-06)

### Features

- Enhance issuer models and settings integration for JWT handling
  ([`4e3438b`](https://github.com/arkitektio/authentikate/commit/4e3438b67c9e6ea44f1efef6687225e4c9a2f56a))


## v0.9.1 (2025-05-06)

### Features

- Refactor user and client types into separate file and
  ([`72602a4`](https://github.com/arkitektio/authentikate/commit/72602a415b5b2ef495f5d1cf251446a253c53432))


## v0.9.0 (2025-05-06)

### Bug Fixes

- Update kante dependency version to >=0.9.0 in pyproject.toml and uv.lock
  ([`28d4269`](https://github.com/arkitektio/authentikate/commit/28d42697aa02c69f575cd2f3d7870c3d8b79d404))

### Features

- Enhance Authentikate extension with user and client context management, update dependencies, and
  add subscription support
  ([`f59a70b`](https://github.com/arkitektio/authentikate/commit/f59a70b031992a8cf62c182f8e2b355f3bab0205))


## v0.8.1 (2025-05-05)

### Bug Fixes

- Ensure user groups are updated correctly in aexpand_user_from_token
  ([`d8775f2`](https://github.com/arkitektio/authentikate/commit/d8775f210a08d1da68c8ca8b226a1e18b10418b7))


## v0.8.0 (2025-05-05)


## v0.7.0 (2025-05-05)

### Features

- Add client expansion from JWT token and update related functions
  ([`4c4d95c`](https://github.com/arkitektio/authentikate/commit/4c4d95cbd0ac9128bd69cf7c32b5a77b141425e0))

- Restructure token management and update version to 0.6.0
  ([`8890001`](https://github.com/arkitektio/authentikate/commit/8890001229efe5488619906a8f2a39161d51850d))


## v0.6.0 (2025-05-05)

### Features

- Disbled imitate and refactored a lot to acommotated kante
  ([`f87c334`](https://github.com/arkitektio/authentikate/commit/f87c3343454fa49d4c00c325dd69c57ca6d3b6cd))

### Refactoring

- Remove unused imports and enhance docstrings for clarity
  ([`e89dd98`](https://github.com/arkitektio/authentikate/commit/e89dd9852cb2d51bf2f3b05282b2382a65ead6d0))


## v0.5.0 (2025-05-05)


## v0.4.0 (2025-05-05)

### Features

- Rename App model to Client and update related references
  ([`3c17425`](https://github.com/arkitektio/authentikate/commit/3c17425fc17d2766c8aa9becb50e9a916f45760b))


## v0.3.0 (2025-05-05)

### Features

- Add semantic release configuration to pyproject.toml
  ([`49105c6`](https://github.com/arkitektio/authentikate/commit/49105c6ad15752373d471a8cf7c155d8182433bb))


## v0.2.0 (2025-05-05)

### Features

- Refactor code structure for improved readability and maintainability
  ([`b64c9e6`](https://github.com/arkitektio/authentikate/commit/b64c9e6bff3192949076eea6e2f0091d92905705))

- Remove unused strawberry integration modules and update coverage settings
  ([`128b5ee`](https://github.com/arkitektio/authentikate/commit/128b5eefc295bccf8ae77d5a2a1980c43e7ae541))


## v0.1.11 (2024-01-31)
