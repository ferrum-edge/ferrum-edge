## Description

<!-- Provide a brief summary of the changes in this PR -->

Fixes # (issue number)

## Type of Change

<!-- Mark the relevant option with an x -->

- [ ] Bug fix (non-breaking change which fixes an issue)
- [ ] New feature (non-breaking change which adds functionality)
- [ ] Breaking change (fix or feature that would cause existing functionality to not work as expected)
- [ ] Documentation update
- [ ] Performance improvement
- [ ] Code refactoring
- [ ] Test improvement
- [ ] Build/CI improvement

## Changes Made

<!-- Describe what changes were made -->

-
-
-

## Testing

<!-- Describe the testing you have performed -->

- [ ] Unit tests pass (`cargo test --test unit_tests`, `--test unit_plugins_a_tests`, `--test unit_plugins_b_tests`, `--test unit_gateway_core_tests` as touched)
- [ ] Integration tests pass (`cargo test --test integration_tests`)
- [ ] E2E tests pass (`cargo build --bin ferrum-edge && cargo test --test functional_tests -- --ignored`)
- [ ] Clippy passes with zero warnings (`cargo clippy --all-targets -- -D warnings`)
- [ ] Code is formatted (`cargo fmt --check`)

### Test Cases

<!-- List any new or modified test cases -->

1. 
2. 
3. 

## Checklist

- [ ] I have read the [CONTRIBUTING.md](https://github.com/ferrum-edge/ferrum-edge/blob/main/CONTRIBUTING.md) guide
- [ ] I have added tests that prove my fix is effective or that my feature works
- [ ] I have updated the documentation accordingly (if applicable)
- [ ] My code follows the project's style guidelines
- [ ] Breaking changes (config shapes, env vars, schema, defaults) have an entry in `CHANGELOG.md` under `Unreleased`
- [ ] Admin API endpoint, field, status-code, or plugin schema changes are reflected in `openapi.yaml` (N/A if untouched)
- [ ] New `FERRUM_*` env vars are documented in `docs/configuration.md` and `ferrum.conf` (N/A if none)
- [ ] Changes to the edge-owned contracts listed in `README.md` "Contracts" have the required ferrum-contracts update, linked here (N/A if untouched):

## Performance Impact

<!-- If applicable, describe any performance implications -->

- [ ] No performance impact
- [ ] Improved performance
- [ ] Potential performance regression (justification below)

## Additional Notes

<!-- Any additional information that reviewers should know -->

## Screenshots / Logs

<!-- If applicable, add screenshots or log output to help explain your changes -->
