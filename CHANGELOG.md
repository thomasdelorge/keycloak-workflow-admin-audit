# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-09-09

### Added

- Audit workflow steps on `CLIENTS` resources (`disable-client`, `delete-client`).
- Optional `include-definition-snapshot` provider setting.
- Action parameters (`role`, `group`, `attribute`, `action`, `subject`, `message`, `reason`) in admin event details and representation.
- CI compile matrix for Keycloak 26.6.4, 26.7.3, and nightly snapshots.
- Unit tests for allowlist parsing and audit helper utilities.
- JAR manifest entries: `Keycloak-Version`, `Keycloak-Min-Version`, `Implementation-Version`.

### Changed

- Default build targets Keycloak 26.7.3; supported range is 26.6.0+ (single JAR).
- All workflow step provider IDs are audited by default; `step-allowlist` is now an optional filter.
- Admin events are emitted even when realm admin event persistence is disabled (realm listeners such as `jboss-logging` still receive them).
- Admin event `details` carry short scalar fields only; full JSON remains in `representation`.
- Refactored emission logic into `WorkflowAuditEmitter` and shared helpers into `WorkflowAuditSupport`.

### Removed

- Built-in default step allowlist (replaced by audit-all-by-default semantics).

## [1.0.0] - 2026-05-14

### Added

- Initial `workflow-admin-audit` global event listener for user-scoped workflow steps.

[Unreleased]: https://github.com/thomasdelorge/keycloak-workflow-admin-audit/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/thomasdelorge/keycloak-workflow-admin-audit/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/thomasdelorge/keycloak-workflow-admin-audit/releases/tag/v1.0.0
