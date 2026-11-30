# Speed lab 2 tools (n4-v1.1.0)

Copied from `/workspace/octavo_n4_speed2/tools`. They have hard-coded lab paths
(`/workspace/octavo_n4_speed2/...`), so edit `J=`/`D=` before running them elsewhere.
- `golden.sh BIN OUT`: seals fixed inputs with a fixed test nonce in 6 format/chunk
  settings x 3 thread counts and prints SHA-256s (360 lines); used for byte identity.
- `clibench.py`: paired back-to-back CLI bench (seal/open, SN4F and 0x22).
- `libbench.py` + `n4speed2.rs`: in-process bench (also at `rust/src/bin/n4speed2.rs`).
