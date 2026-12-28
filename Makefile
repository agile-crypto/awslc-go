# awslc-go Makefile
#
#   ci          CI entry point (scripts/ci.sh runs it after its preflight):
#               fmt-check vet build test-race cgocheck2 nocgo api-parity done-when
#   build       compile every package
#   test-race   all tests with the race detector
#   cgocheck2   all tests under the deep cgo pointer checker
#   nocgo       build, vet and test the CGO_ENABLED=0 configuration
#   api-parity  fail if the cgo and CGO_ENABLED=0 builds of ./awslc export different APIs
#   done-when   run the tests the Done-when lines of E1-1 to E1-5 name, and fail unless each one reports PASS
#   vet         go vet
#   fmt-check   fail if any Go source is not gofmt'd
#   leakcheck   all tests with -tags awslc_leakcheck: a test fails when an AddCleanup net ran (an object was
#               dropped without Close) or when an operation leaves AWS-LC allocations behind; both flavours
#   asan        all tests of the default flavour with -asan, against the Clang ASan archive that
#               AWSLC_FLAVOUR=asan scripts/build-awslc.sh builds (its own prefix and GOCACHE); the default
#               flavour only, as a FIPS ASan build has no integrity check
#
# Flavours: FLAVOUR=default (the default) links the symbol-prefixed AWS-LC v5.18.0; FLAVOUR=fips links the
# AWS-LC FIPS 4.0.0 module and adds -tags=awslc_fips to every go command. Each flavour has its own archive
# prefix (so its own include path) and its own GOCACHE: Go's cgo cache kept one archive's object behind an
# include path whose headers had changed (DESIGN 6.2). scripts/ci.sh sets FLAVOUR from AWSLC_FLAVOUR.
#
# The AWS-LC archive comes from scripts/build-awslc.sh. Its awslc-go.pc goes first on PKG_CONFIG_PATH; the
# system path stays after it, so ossl-go (internal/colink) still finds OpenSSL's libcrypto.

.PHONY: help build test-race cgocheck2 nocgo api-parity done-when vet fmt fmt-check ci leakcheck asan fuzz bench

.DEFAULT_GOAL := help

FLAVOUR ?= default
CACHE_HOME := $(or $(XDG_CACHE_HOME),$(HOME)/.cache)
ifeq ($(FLAVOUR),default)
AWSLC_TAG := $(shell sed -n 's/^AWSLC_TAG=//p' AWSLC_VERSION)
AWSLC_PREFIX ?= $(CACHE_HOME)/awslc-go/$(AWSLC_TAG)-default
FLAVOUR_TAGS :=
else ifeq ($(FLAVOUR),fips)
AWSLC_FIPS_COMMIT := $(shell sed -n 's/^AWSLC_FIPS_COMMIT=//p' AWSLC_VERSION)
AWSLC_PREFIX ?= $(CACHE_HOME)/awslc-go/fips-$(shell echo $(AWSLC_FIPS_COMMIT) | cut -c1-8)
export GOFLAGS := $(strip $(GOFLAGS) -tags=awslc_fips)
FLAVOUR_TAGS := awslc_fips,
else
$(error FLAVOUR must be default or fips, not '$(FLAVOUR)')
endif
export GOCACHE := $(CACHE_HOME)/awslc-go/gocache-$(FLAVOUR)

CALLER_PKG_CONFIG_PATH := $(PKG_CONFIG_PATH)
export PKG_CONFIG_PATH := $(AWSLC_PREFIX)/lib/pkgconfig$(if $(PKG_CONFIG_PATH),:$(PKG_CONFIG_PATH))

help: ## Show the targets
	@awk 'BEGIN {FS = ":.*##"} /^[a-zA-Z0-9_-]+:.*##/ { printf "  %-12s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)
	@echo "  FLAVOUR      = $(FLAVOUR)"
	@echo "  AWSLC_PREFIX = $(AWSLC_PREFIX)"
	@echo "  GOCACHE      = $(GOCACHE)"

build: ## Compile every package
	go build ./...

test-race: ## Run all tests with the race detector
	go test -race -count=1 $(TESTFLAGS) ./...

cgocheck2: ## Run all tests under the deep cgo pointer checker
	GOEXPERIMENT=cgocheck2 go test -count=1 $(TESTFLAGS) ./...

nocgo: ## Build, vet and test the CGO_ENABLED=0 configuration
	CGO_ENABLED=0 go build ./...
	CGO_ENABLED=0 go vet ./...
	CGO_ENABLED=0 go test -count=1 $(TESTFLAGS) ./...

api-parity: ## Fail if the cgo and CGO_ENABLED=0 builds export different APIs
	@# go doc -all lists the exported API of each build. Struct bodies are normalised: the cgo types have
	@# unexported fields and the stubs are empty, a difference of implementation, not of API.
	@set -e; cgo=$$(mktemp); nocgo=$$(mktemp); trap 'rm -f "$$cgo" "$$nocgo"' EXIT; \
	go doc -all ./awslc \
		| grep -E '^(func|type|var|const)|^    func' \
		| sed -e 's/^ *//' -e 's/struct{}$$/struct {/' | sort > "$$cgo"; \
	CGO_ENABLED=0 go doc -all ./awslc \
		| grep -E '^(func|type|var|const)|^    func' \
		| sed -e 's/^ *//' -e 's/struct{}$$/struct {/' | sort > "$$nocgo"; \
	[ -s "$$cgo" ] || { echo "api-parity: go doc listed nothing for the cgo build"; exit 1; }; \
	if ! diff -u "$$cgo" "$$nocgo"; then \
		echo; echo "cgo and CGO_ENABLED=0 builds export different APIs (see diff above)"; \
		echo "update awslc/nocgo.go to match"; exit 1; \
	fi; \
	echo "api-parity: cgo and CGO_ENABLED=0 exports match ($$(wc -l < "$$cgo") entries)"

vet: ## go vet
	go vet ./...

fmt: ## Format Go source
	gofmt -w .

fmt-check: ## Fail if any Go source is not gofmt'd
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then echo "not gofmt'd:"; echo "$$unformatted"; exit 1; fi

ci: fmt-check vet build test-race cgocheck2 nocgo api-parity done-when ## CI gate
	@echo "ci: passed"

# leakcheck: the package's TestMain fails the run when any AddCleanup net ran, and TestNoCleanupRan and
# TestAllocationBalance must each report PASS, so that a renamed or skipped test fails the target.
LEAKCHECK_TESTS := TestNoCleanupRan TestAllocationBalance

leakcheck: ## All tests with -tags awslc_leakcheck (both flavours); fail on a net that ran or an unbalanced allocation
	@set -e; out=$$(mktemp); trap 'rm -f "$$out"' EXIT; \
	go test -count=1 -v -tags $(FLAVOUR_TAGS)awslc_leakcheck $(TESTFLAGS) ./... > "$$out" 2>&1 || { cat "$$out"; exit 1; }; \
	grep -E -- '^(ok|FAIL|---) |leakcheck:|F-07:|control:' "$$out" || true; \
	for t in $(LEAKCHECK_TESTS); do \
		grep -q -- "^--- PASS: $$t " "$$out" || { echo "leakcheck: $$t did not report PASS"; cat "$$out"; exit 1; }; \
		echo "leakcheck: $$t PASS ($(FLAVOUR) flavour, $$(go env GOOS)/$$(go env GOARCH))"; \
	done

# asan: the default flavour only (a FIPS ASan build has no integrity check). The archive is the ASan build of
# the same release (AWSLC_FLAVOUR=asan scripts/build-awslc.sh), in its own prefix with its own GOCACHE; cgo
# compiles with the same Clang, as go -asan needs. LeakSanitizer stays on (Go's default for -asan): it reports
# C memory still allocated when the test binary exits.
#
# Every test of ./awslc, ./internal/colink and ./internal/differential runs except ASAN_LEFT_OUT, which the
# gate and leakcheck jobs run instead:
#   - the residue scans (TestResidue*, and package internal/residue, which has no C code): they read every
#     private anonymous mapping, and ASan's shadow memory is one of terabytes;
#   - the three tests of real page locking (TestSecureBufferLockedAndNoDump, TestSecureBufferMlockFailureIsError,
#     TestSecureBufferDroppedStaysMapped): the ASan runtime intercepts mlock and munlock and returns 0 without
#     locking (compiler-rt sanitizer_common_interceptors.inc, "MlockIsUnsupported"), so no page is locked.
ASAN_PREFIX ?= $(CACHE_HOME)/awslc-go/$(shell sed -n 's/^AWSLC_TAG=//p' AWSLC_VERSION)-asan
ASAN_CC ?= clang
ASAN_CXX ?= clang++
ASAN_LEFT_OUT := ^TestResidue|^TestSecureBufferLockedAndNoDump$$|^TestSecureBufferMlockFailureIsError$$|^TestSecureBufferDroppedStaysMapped$$

asan: ## All default-flavour tests with -asan against the Clang ASan archive
	@[ "$(FLAVOUR)" = default ] || { echo "asan: the default flavour only (FLAVOUR=$(FLAVOUR)): a FIPS ASan build has no integrity check"; exit 2; }
	@[ -f "$(ASAN_PREFIX)/lib/pkgconfig/awslc-go.pc" ] || { echo "asan: no $(ASAN_PREFIX)/lib/pkgconfig/awslc-go.pc: run AWSLC_FLAVOUR=asan scripts/build-awslc.sh"; exit 2; }
	@echo "asan: left out (run by the gate and leakcheck jobs): $(ASAN_LEFT_OUT) and ./internal/residue"
	PKG_CONFIG_PATH="$(ASAN_PREFIX)/lib/pkgconfig$(if $(CALLER_PKG_CONFIG_PATH),:$(CALLER_PKG_CONFIG_PATH))" \
	GOCACHE="$(CACHE_HOME)/awslc-go/gocache-asan" CC="$(ASAN_CC)" CXX="$(ASAN_CXX)" \
	go test -asan -count=1 -skip '$(ASAN_LEFT_OUT)' $(TESTFLAGS) ./awslc ./internal/colink ./internal/differential

# fuzz: each Go fuzz target of package awslc for FUZZTIME, one after another (go test -fuzz takes one target
# per run), in the build's flavour. A crasher fails the run and is written to awslc/testdata/fuzz/.
# The campaigns run on FUZZ_GOTOOLCHAIN, not on go.mod's minimum (go 1.25.7, which CI's setup-go installs):
# Go before 1.26.12 and 1.27.5 has a race at the -fuzztime deadline (go.dev/issue/75804), so a campaign that
# found nothing can still end "--- FAIL ... context deadline exceeded" when its time runs out.
FUZZ_TARGETS := FuzzParsePKCS8 FuzzParseSPKI FuzzParseSEC1 FuzzP1363ToDER FuzzOpen FuzzVerify
FUZZTIME ?= 60s
FUZZ_GOTOOLCHAIN ?= go1.26.12

fuzz: ## Run each fuzz target for FUZZTIME (default 60s), on FUZZ_GOTOOLCHAIN
	@set -e; export GOTOOLCHAIN=$(FUZZ_GOTOOLCHAIN); echo "fuzz: $$(go version)"; \
	for f in $(FUZZ_TARGETS); do \
		echo "fuzz: $$f for $(FUZZTIME) ($(FLAVOUR) flavour)"; \
		go test -run '^$$' -fuzz "^$$f$$" -fuzztime $(FUZZTIME) ./awslc; \
	done; echo "fuzz: $(words $(FUZZ_TARGETS)) targets, $(FUZZTIME) each, no crash"

# bench: awslc's benchmarks (awslc/bench_test.go) in both flavours; in the default flavour also the same
# benchmarks through ossl-go (internal/differential/bench_osslgo_test.go), which the FIPS flavour does not
# compile (R17). BENCHTIME sets -benchtime.
BENCHTIME ?= 1s

bench: ## awslc benchmarks; plus ossl-go's from internal/differential in the default flavour
	go test -run '^$$' -bench '^Benchmark(Digest|Sign|Verify|Seal|Open)$$' -benchmem -benchtime $(BENCHTIME) ./awslc
ifeq ($(FLAVOUR),default)
	go test -run '^$$' -bench '^BenchmarkOsslGo(Digest|Sign|Verify|Seal|Open)$$' -benchmem -benchtime $(BENCHTIME) ./internal/differential
else
	@echo "bench: the ossl-go benchmarks (internal/differential, a !awslc_fips file) are not applicable in the FIPS flavour"
endif

# The tests the Done-when lines name: E1-1's, then E1-2's and E1-3's by step, then E1-4's, E1-5's and E1-6's. done-when runs them by name, verbose, and
# fails unless each one reports "--- PASS", so the CI log of every architecture shows each of them ran and
# passed (a renamed or skipped test fails the gate instead of silently dropping out).
DONE_WHEN_TESTS := TestSymbolsArePrefixed TestCoLinkWithOsslGo TestErrorEntriesDecoded \
	TestArenaSecretWiped TestResidueScannerFindsPlantedCopy \
	TestSecureBufferBalance TestSecureBufferGuardPagesFault TestSecureBufferLockedAndNoDump \
	TestSecureBufferWipedOnClose TestSecureBufferMlockFailureIsError TestSecureBufferViewOutlivesHandle \
	TestSecureBufferDroppedStaysMapped \
	TestDigestKAT TestSHA3KAT TestSHAKEKAT TestSumDoesNotChangeState TestXOFNotEmpty \
	TestHMACKAT TestCMACKAT TestHKDFKAT TestPBKDF2KAT TestScryptKAT TestSSKDFKAT TestKBKDFKAT TestKDFCostBounds \
	TestMACResetKeepsKey TestKDFSecretsCrossInOneCall TestKDFRunsOnCallingThread \
	TestResidueHKDFSecret TestResiduePBKDF2Password TestResidueScryptPassword TestResidueMACKeyAfterClose \
	TestWycheproofAESGCM TestWycheproofChaCha20Poly1305 TestWycheproofAESCCM TestWycheproofAESCBCPKCS5 \
	TestKeyWrapRFC3394 TestKeyWrapRFC5649 TestOpenWritesIntoDst TestOracleErrorsAreBare TestLengthOverMaxInt32Rejected \
	TestAEADCloseIsSafeAgainstInFlightOperations TestCipherCloseIsSafeAgainstInFlightOperations \
	TestKeyWrapCloseIsSafeAgainstInFlightOperations TestAEADConcurrentSealOpen TestAEADCtxInSecureBuffer \
	TestResidueAEADOpen TestResidueCipherDecrypt TestResidueAEADKeyAfterClose TestResidueCipherKeyAfterClose \
	TestResidueKeyWrapKeyAfterClose \
	TestShimClearsVectorRegisters TestDigestSizeMatchesC \
	TestResidueKeyWrapPayload TestKeyWrapPaddedMatchesAWSLC TestCCMModeLimit \
	TestParseEncodingForms TestParseRejectsMismatchedPublicKey TestParseRejectsOtherStructure \
	TestEncodingInteropWithOsslGo TestMLDSAPKCS8Forms TestParseMarshalRoundTrip TestParseRawPrivateKeyMLDSASeed \
	TestResidueParsePKCS8 TestResidueMarshalPKCS8 TestResidueParseSEC1 TestResidueMarshalSEC1 \
	TestResidueOpenSSLFreeWipes \
	TestRSADefaultIsPSS TestDefaultDigestBySecurityLevel \
	TestSignDigestVerifiesWithStdlib TestSignDigestInteroperatesWithSign TestSignDigestRejectsWrongLength \
	TestVerifyDigestRejectsWrongDigest TestSignDigestNoDoubleHashEd25519 TestSignDigestRejectsMLDSA \
	TestDigestShimRejectsMLDSAKeyInC TestPQDSASetParamsRejectsWrongKeyType TestKeyCloseDuringSign \
	TestSignOptionsRejectsInapplicableOptions TestSignContextLengthLimit TestConcurrentSignVerifyOnSharedKey \
	TestEd25519RFC8032 TestMLDSAFIPS204KAT TestECDSAP1363 \
	TestSignDeterministicUnavailable TestSecp256k1Available TestEd448X448Unavailable \
	TestSignerOutlivesKeyClose TestDifferentialSignVerify TestDifferentialSignVerifyWithOsslGo \
	TestOAEPMGF1DefaultsToHash TestRSAKEMDefault TestX25519KEMUnavailable TestDecapsulateInto \
	TestDeriveCofactorModeUnavailable TestKEMSetParamsRejectsWrongKeyType TestMLKEMImplicitRejection \
	TestDeriveRejectsMismatchedPeer TestOAEPDecryptErrorIsBare TestOAEPLabelOverMaxInt32Rejected \
	TestHybridKEMNotOffered TestKEMRoundTrip TestKEMRejectsSignatureOnlyKeys TestSignRejectsNonSigningKeys TestMLKEMFIPS203KAT \
	TestWycheproofRSAOAEP TestWycheproofX25519 TestWycheproofECDH TestDeriveLockOrder TestAsymCgoCalls \
	TestSecureExportRoundTrip TestWrappedExportIsRFC5649 TestUnwrapKeyIntoRejectsTampered \
	TestSecureExportRejectsShortBuffer TestResidueSecureExport TestSecureExportCgoCalls \
	TestFIPSModeMatchesTag TestSelfTest TestCheckVersion TestNamesResolve \
	TestEveryShimHasAClass TestStrictRefusedInNonFIPSBuild TestRandomNonceAEADKeySizes \
	TestStructuralVerdictMatchesReality TestTablesMatchLibrary TestRSAKEMNotInTables \
	TestAbuseNilReceivers TestAbuseEmptyAndNilArguments TestAbuseUseAfterClose TestAbuseWrongSizes \
	TestAbuseCrossAlgorithmOptions TestAbuseAEADConstruction TestAbuseCostAndSizeParametersAreBounded \
	TestHostileInputsInChildProcess TestOneCgoCallPerOperation

# E1-5's FIPS-only tests (files with //go:build awslc_fips); the default flavour does not compile them.
FIPS_DONE_WHEN_TESTS := TestFIPSModuleStaticallyLinked TestFIPSBinaryHasNoOpenSSL \
	TestStrictContextRefusesAndWipes TestSealRandomApproved TestStrictKeyEncodingPassesThrough \
	TestStrictBracketExcludesKeyParse TestStrictSignDigestNotApproved TestStrictSignDigestEd25519phApproved \
	TestFIPSTableIsApproved TestStrictSupportsMatchesFIPSTable TestFIPSTableOmitsAES192GCM

# The tests the FIPS flavour does not compile: every test in a //go:build !awslc_fips file, as scripts/ci.sh
# lists them (not applicable, never skipped). The FIPS done-when list is DONE_WHEN_TESTS without them, plus
# the FIPS-only tests; internal/colink has no file in the FIPS build, so its package is left out too.
ifeq ($(FLAVOUR),fips)
NOT_APPLICABLE := $(shell scripts/ci.sh --list-left-out fips | awk '/^  .*: Test/ { print $$2 }')
DONE_WHEN_RUN := $(filter-out $(NOT_APPLICABLE),$(DONE_WHEN_TESTS)) $(FIPS_DONE_WHEN_TESTS)
DONE_WHEN_PKGS := ./awslc ./internal/differential
else
DONE_WHEN_RUN := $(DONE_WHEN_TESTS)
DONE_WHEN_PKGS := ./awslc ./internal/colink ./internal/differential
endif

done-when: ## Run the Done-when tests by name and fail unless each one passed
	@set -e; out=$$(mktemp); trap 'rm -f "$$out"' EXIT; \
	re=$$(echo $(DONE_WHEN_RUN) | sed 's/ /|/g'); \
	go test -race -count=1 -v -run "^($$re)$$" $(DONE_WHEN_PKGS) > "$$out" 2>&1 || { cat "$$out"; exit 1; }; \
	missing=0; for t in $(DONE_WHEN_RUN); do \
		if grep -q -- "^--- PASS: $$t " "$$out"; then echo "done-when: $$t PASS ($(FLAVOUR) flavour, $$(go env GOOS)/$$(go env GOARCH))"; \
		else echo "done-when: $$t did not report PASS"; missing=1; fi; \
	done; \
	for t in $(NOT_APPLICABLE); do echo "done-when: $$t not applicable in the $(FLAVOUR) flavour (a !awslc_fips file)"; done; \
	if [ $$missing -ne 0 ]; then cat "$$out"; exit 1; fi
