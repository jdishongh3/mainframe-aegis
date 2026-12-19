COBC ?= cobc
COBC_FLAGS ?= -x -O3 -Wall -I cobol/copybooks
ABAPLINT ?= ./node_modules/.bin/abaplint
ABAP_TRANSPILE ?= ./node_modules/.bin/abap_transpile

COBOL_LIB = cobol/src/AEGIS-LEDGER.cob \
            cobol/src/AEGIS-SHA256.cob \
            cobol/src/AEGIS-IBAN.cob \
            cobol/src/AEGIS-EBCDIC.cob

.PHONY: all cobol-build cobol-test abap-lint abap-build abap-test e2e clean

all: cobol-build cobol-test abap-lint abap-build abap-test e2e

cobol-build:
	@mkdir -p build
	@awk 'length($$0) > 72 { print FILENAME ":" FNR " exceeds IBM col-72 (" length($$0) ")"; exit 1 }' \
		cobol/copybooks/*.cpy cobol/src/*.cob cobol/test/*.cob
	$(COBC) $(COBC_FLAGS) -o build/aegis-core cobol/src/AEGIS-CORE.cob $(COBOL_LIB)
	$(COBC) $(COBC_FLAGS) -o build/aegis-test cobol/test/AEGIS-TEST.cob $(COBOL_LIB)

cobol-test: cobol-build
	./build/aegis-test

abap-lint:
	$(ABAPLINT)

abap-build:
	@rm -rf build/abap-out
	$(ABAP_TRANSPILE)

abap-test: abap-build
	node build/abap-out/index.mjs

define ABAP_FS_HOST
const fs = require("fs");
globalThis.__aegisHost = {
  async open(name, mode) {
    const flags = mode === "OUTPUT" ? "w+" : (mode === "INPUT" ? "r" : "a+");
    const fd = fs.openSync(name, flags);
    return {
      async read(pos, len) { const b = Buffer.alloc(len); const n = fs.readSync(fd, b, 0, len, pos); return new Uint8Array(b.subarray(0, n)); },
      async write(pos, bytes) { fs.writeSync(fd, Buffer.from(bytes), 0, bytes.length, pos); },
      async size() { return fs.fstatSync(fd).size; },
      async close() { fs.closeSync(fd); }
    };
  },
  async delete(name) { try { fs.unlinkSync(name); return true; } catch { return false; } }
};
endef
export ABAP_FS_HOST

e2e: cobol-build abap-build
	@rm -f build/wire_batch.dat build/receipt_batch.dat
	@node -e 'eval(process.env.ABAP_FS_HOST); (async () => { await import("./build/abap-out/init.mjs"); abap.context.dataset = globalThis.__aegisHost; const { $$main } = await import("./build/abap-out/project/zaegis_e2e_emit.prog.mjs"); await $$main(); console.log(abap.console.get()); })().catch(e => { console.error(e); process.exit(1); });'
	@(cd build && ./aegis-core)
	@node -e 'eval(process.env.ABAP_FS_HOST); (async () => { await import("./build/abap-out/init.mjs"); abap.context.dataset = globalThis.__aegisHost; const { $$main } = await import("./build/abap-out/project/zaegis_e2e_verify.prog.mjs"); await $$main(); console.log(abap.console.get()); })().catch(e => { console.error(e); process.exit(1); });'

clean:
	rm -rf build
