module github.com/zmap/dns

go 1.23.0

toolchain go1.24.2

require (
	// edwards25519 is test-only (the Ed25519 group-equation check in
	// eddsa_test.go). Pinned to v1.1.0 (go 1.20); v1.2.0 declares go 1.24,
	// which would raise this module's go directive and trip the Go 1.24
	// rsa1024min default in unrelated upstream tests (TestSIG0).
	filippo.io/edwards25519 v1.1.0
	github.com/cloudflare/circl v1.6.3
	golang.org/x/crypto v0.40.0
	golang.org/x/net v0.42.0
	golang.org/x/sync v0.16.0
	golang.org/x/sys v0.34.0
	golang.org/x/tools v0.35.0
)

require golang.org/x/mod v0.26.0 // indirect
