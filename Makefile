GOOSE ?= goose
PREFIX ?= $(HOME)/.local
PLUGIN_DIR ?= $(HOME)/.config/opencode/plugins

.PHONY: check build test install uninstall clean bench site

check:
	$(GOOSE) check gprobe.goose

build:
	$(GOOSE) build gprobe.goose

test: build
	python3 tests/run_tests.py

install: build
	install -d $(PREFIX)/bin
	install -m 755 gprobe $(PREFIX)/bin/gprobe
	install -d $(PLUGIN_DIR)
	install -m 644 opencode-plugin/index.ts $(PLUGIN_DIR)/gprobe.ts

uninstall:
	rm -f $(PREFIX)/bin/gprobe $(PLUGIN_DIR)/gprobe.ts

clean:
	rm -f gprobe

bench: build
	bench/run_bench.sh
	python3 bench/summarize.py

site:
	python3 tools/build_site.py
