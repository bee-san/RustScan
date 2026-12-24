test:
    cargo test
    cargo clippy -- --deny warnings
    cargo clippy --tests -- --deny warnings
    # The interactive mode is optional.
    cargo test --features tui --bin rustscan --test interactive
    cargo clippy --features tui --tests -- --deny warnings
    # The MCP server is optional.
    cargo test --features mcp --bin rustscan-mcp --test mcp_stdio
    cargo clippy --features mcp -- --deny warnings
    cargo clippy --features mcp --tests -- --deny warnings
    cargo fmt --check
    cargo doc --workspace --all-features --no-deps --document-private-items

fix:
    cargo fmt
    cargo clippy --fix

# release only runs if test runs
release: test
    git checkout master
    git pull
    cargo generate-lockfile
    cargo publish 
    git push
