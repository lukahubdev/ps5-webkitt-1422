# ManLapse — WebKit 14.22

## Included
- Matrix-style live interface based on the supplied reference.
- Browser capability diagnostics.
- Evidence ledger preserving the supplied research status distinctions.
- Local file/folder inventory for ELF, BIN and Lua files.
- ELF header inspection: class, endianness, machine, entry point, program-header table bounds.
- SHA-256 calculation using Web Crypto.
- `offsets/14.22.json` with no invented offsets.

## Run
Open `index.html` in a modern browser. For SHA-256, use a secure context (`localhost` or HTTPS) if the browser requires it. No build step or external package is required.

## Important technical limits
This build does not implement AF/ROP, WebKit exploitation, arbitrary memory read/write, kernel R/W, syscall exploitation, automatic console delivery, or ELF/BIN/Lua execution. The browser file picker requires an explicit local selection; a web page cannot silently read an arbitrary local folder.
