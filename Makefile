# SPDX-FileCopyrightText: 2026 Philip Eklöf
#
# SPDX-License-Identifier: MIT

.PHONY: test vet fuzz

test:
	go test -count=1 ./...

vet:
	go vet ./...

FUZZTIME ?= 10s
# Of each input that expands coverage, during which a worker reports nothing,
# so that of few workers, fuzzing mostly stalls at the default of 60s.
FUZZMINIMIZETIME ?= 5s
FUZZ_TESTS := FuzzOpen FuzzLZ4
# All are run, failing at the end if any failed.
fuzz:
	failed=; for t in $(FUZZ_TESTS); do \
		go test . -run '^$$' -fuzz "^$$t\$$" -fuzztime=$(FUZZTIME) -fuzzminimizetime=$(FUZZMINIMIZETIME) -parallel=2 || failed="$$failed $$t"; \
	done; \
	if [ -n "$$failed" ]; then echo "failed:$$failed"; exit 1; fi
