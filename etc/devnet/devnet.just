# Local native 200ms L2 devnet (no flashblocks). Expanded by batcher-devnet lane.
set positional-arguments := true

up:
    @echo "devnet: building mako binaries..."
    @just build
    @build/bin/mako --version
    @echo "devnet: full L1+L2+batcher+verifier orchestration tracked in docs/lanes/batcher-devnet.md"

smoke:
    @just test
    @just sim 1

down:
    @rm -rf .devnet
    @echo "devnet: cleaned .devnet/"
