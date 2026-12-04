# Packaging Hushfang

Hushfang uses the uv build backend. Build its wheel and source distribution from the repository root:

```sh
uv build --no-sources --package hushfang
```

The [Package Hushfang workflow](https://github.com/yupasik/hushfang/actions/workflows/release.yml) has a manual rehearsal. Select **Run workflow** to build both formats, install each one in a fresh environment and test masking a synthetic credential. Download the `hushfang-distributions` artifact to inspect the files. A manual run stops after these checks.

## Publishing a future release

The PyPI project name is `hushfang`. For a first release, its owner configures a pending trusted publisher for GitHub owner `yupasik`, repository `hushfang`, workflow filename `release.yml` and environment `pypi`. GitHub exchanges a short-lived OIDC credential with PyPI. [PyPI's setup guide](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/)

A published GitHub Release with a tag matching the package version, such as `v0.1.0`, triggers the release path. The workflow checks the version, builds and smoke-tests both distributions, runs the full Hushbench matrix and passes the tested files to the publish job. Only that job can request an OIDC token. Hushbench is a separate workspace member and stays available from the checkout. [uv packaging reference](https://docs.astral.sh/uv/guides/package/)
