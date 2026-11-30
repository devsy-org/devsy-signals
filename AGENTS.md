# AGENTS.md

Shared observability contract for Devsy. Core, the SDK, providers and Desktop pin released tags of this module.

## Layout

- Root: Go module `github.com/devsy-org/devsy-signals`, Go 1.23, standard library only. `go.mod` has no requirements and must stay that way. The root package holds `doc.go` only.
- `envelope/`, `codes/`, `attrkey/`, `tracectx/`, `redact/`, `schema/`: public packages. Importers pin released tags, so moving or renaming a package or an exported name is a breaking change.
- `schema/`: JSON Schemas and the error registry (`errors.yaml`). `errors.published.yaml` is append-only; never edit it by hand to remove or change a published code.
- `fixtures/`: golden JSON files read by tests in `envelope/`, `redact/` and `tools/schematest`. `tools/schematest/go_only.json` lists the fixtures only Go rejects.
- `tools/`: a separate Go module (Go 1.24) with its own dependencies. Consumers cannot import it. It holds the generators and the registry check.
- `ts/`: `src/codes.ts` only, generated for the planned Desktop package. There is no `package.json` yet.

## Generated files

Do not edit `codes/codes_gen.go`, `ts/src/codes.ts`, `schema/audit-data.schema.json` or `schema/record-depth.schema.json`. After a change to `schema/errors.yaml` or `schema/audit-allowlist.json`, run from `tools/`:

```sh
go run ./cmd/gencodes && go run ./cmd/genauditschema && go run ./cmd/gendepthschema
```

CI fails when a generated file differs from a fresh run.

## Rules

- Library code consumers import goes in a public package. Code they must not import goes in `tools/`.
- Keep the root module free of third-party imports. Tests that need a third-party library go in `tools/`.
- Error codes are never renamed or reused. See the README for the registry rules.
- Run `go test ./...` in the root and in `tools/`. CI also runs `golangci-lint` and `go vet`.
