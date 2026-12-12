.PHONY: check compatibility typecheck

check:
	python3 -B tests/test_client.py
	node tests/client.mjs
	cmp LICENSE python/LICENSE
	cmp LICENSE typescript/LICENSE
	gitleaks dir --redact --no-banner .

compatibility:
	@test -n "$(PREVIOUS)" && test -f "$(PREVIOUS)/python/src/milliframe/__init__.py" && test -f "$(PREVIOUS)/typescript/src/index.ts" || { echo "Set PREVIOUS to a trusted SDK source checkout"; exit 1; }
	@test "$$(cd "$(PREVIOUS)" && pwd -P)" != "$$(pwd -P)" || { echo "Choose a different source checkout"; exit 1; }
	python3 -B tests/test_client.py "$(PREVIOUS)"
	node --experimental-transform-types tests/client.mjs "$(PREVIOUS)"

TSC ?= tsc
typecheck:
	"$(TSC)" --noEmit --allowImportingTsExtensions --strict --module nodenext --target es2022 typescript/src/index.ts
