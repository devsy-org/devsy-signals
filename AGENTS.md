# AGENTS.md

Shared observability contract for Devsy. Core, the SDK, providers and Desktop pin released tags of this module.

## Layout

- Root: Go module `github.com/devsy-org/devsy-signals`, Go 1.26 minimum, standard library only. `go.mod` has no requirements and must stay that way. The root package holds `doc.go` only.
- `envelope/`, `codes/`, `attrkey/`, `tracectx/`, `redact/`, `schema/`: public packages. Importers pin released tags, so moving or renaming a package or an exported name is a breaking change.
- `schema/`: JSON Schemas and the error registry (`errors.yaml`). `errors.published.yaml` is append-only. Add new codes at the end and keep published entries in order. To retire a code, set its status to `retired` in `errors.published.yaml`, keep that entry, remove the code from `errors.yaml` and regenerate.
- `fixtures/`: golden JSON files read by tests in `envelope/`, `redact/` and `tools/schematest`. `tools/schematest/go_only.json` lists the fixtures only Go rejects.
- `tools/`: a separate Go module (Go 1.26 minimum) with its own dependencies. It is not a public library. It holds the generators and the registry check.
- `ts/`: `src/codes.ts` only, generated for the planned Desktop package. There is no `package.json` yet.

## Generated files

Do not edit `codes/codes_gen.go`, `ts/src/codes.ts`, `schema/audit-data.schema.json` or `schema/record-depth.schema.json`. After a change to `schema/errors.yaml`, `schema/audit-allowlist.json` or `MaxRecordDepth` in `schema/limits.go`, run from `tools/`:

```sh
go run ./cmd/gencodes && go run ./cmd/genauditschema && go run ./cmd/gendepthschema
```

CI fails when a generated file differs from a fresh run.

## Rules

- Library code consumers import goes in a public package. Code they must not import goes in `tools/`.
- Keep the root module free of third-party imports. Tests that need a third-party library go in `tools/`.
- Error codes are never renamed or reused. See the README for the registry rules.
- Use Go 1.27 for development. Run `go test ./...` in the root and in `tools/`. CI lints both modules with Go 1.27 and tests and vets the root module with Go 1.26.
