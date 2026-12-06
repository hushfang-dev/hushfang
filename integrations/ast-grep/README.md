# Keep secrets wrapped until use

A settings loader can hand a `SecretStr` to another function. Only the code that authenticates a request or signs a message needs the raw value. This optional ast-grep profile turns that design decision into a reviewable list of files in your Python project.

## Install in a consumer project

1. Copy [sgconfig.yml](sgconfig.yml) and [the disclosure rule](rules/secret-reveal-boundary.yml) into the root of your project, preserving the `rules/` directory. If you already have an ast-grep configuration, copy just the rule into one of its existing `ruleDirs`.
2. Edit `ignores` in the rule. Replace the two sample paths with the files where your SDK or cryptographic provider consumes a raw secret. Use `ignores: []` to prohibit the getter everywhere. Paths are relative to the scan root. Run the scan from the repository root.
3. Run the same command locally and in the pull-request job. Findings have error severity and produce a failing exit code.

```sh
npx --yes --package @ast-grep/cli@0.51.3 ast-grep scan --config sgconfig.yml .
```

Inside an allowed HTTP adapter, `client.authenticate(settings.token.get_secret_value())` passes the credential straight to its consumer. In a route handler, pass `settings.token` to the adapter. A call such as `logger.warning("token=%s", settings.token.get_secret_value())` in the route fails the scan. So does taking a reference such as `reveal = token.get_secret_value`.

The rule inspects Python attribute syntax, including multiline calls and class-qualified access. It does not infer types. An unrelated class with the same attribute name also matches. Dynamic lookup, wrapper helpers, and what an allowed adapter does after disclosure require review. Keep allowed modules small and review changes to this policy alongside the code they permit.

[ast-grep rule configuration](https://ast-grep.github.io/reference/yaml.html) · [Mask at the source](https://hushfang.dev/docs/concepts/mask-at-the-source/)
