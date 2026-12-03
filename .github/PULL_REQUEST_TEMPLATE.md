<!--
Thanks for contributing to MalTrace.
Keep pull requests focused, and never include malware samples, analysis
reports, API keys, or other sensitive data.
-->

## Summary and motivation

<!-- What does this change do, and why is it needed? -->

## Type of change

- [ ] Bug fix
- [ ] Security fix
- [ ] New feature
- [ ] Refactor (no behavior change)
- [ ] Tests
- [ ] Documentation
- [ ] CI/build or dependency update
- [ ] Other (describe)

## Related issue

<!-- e.g. Closes #123 -->

## Implementation details

<!-- Key decisions, affected modules, trade-offs, and known limitations. -->

## Testing performed

<!-- Commands and exact results. Example:
- `python -m pytest tests/test_analyzer_orchestration.py` — 10 passed
- `python -m pytest` — 219 passed, 16 xfailed
-->

- Command(s):
- Result:
- Test count / xfail changes:
- Manual verification (if any):

## Security considerations

<!-- Complete the items that apply to this change. If an item is unrelated,
mark it N/A with a short reason instead of forcing a checkbox. -->

- [ ] I did not execute or include any malware sample or analysis report
- [ ] I did not include API keys, tokens, `.env` files, or credentials
- [ ] Tests do not make real external API calls and do not require keys
- [ ] Untrusted values are escaped in HTML/Rich output
- [ ] Output file paths are derived from trusted/basename values

## Checklist

- [ ] The change is scoped; no unrelated refactors or formatting churn
- [ ] Tests were added or updated for new or fixed behavior
- [ ] `python -m pytest` passes locally (strict xfail: no XPASS)
- [ ] New known bugs use `@pytest.mark.xfail(strict=True)`; fixed bugs have
      their marker removed
- [ ] Python 3.12 compatibility is preserved
- [ ] Any dependency change is in `pyproject.toml` only
- [ ] Documentation (`Readme.md`, `docs/usage.md`) is updated if behavior or
      CLI changed
- [ ] Security considerations are completed or marked N/A where not applicable
- [ ] No secrets, samples, reports, `.env`, or build artifacts are committed
