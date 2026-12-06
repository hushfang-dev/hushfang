#!/usr/bin/env bash
set -euo pipefail
dir=$(mktemp -d)
cd "$dir"
curl --retry 3 -fsSLo gitleaks.tgz https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz
echo '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb  gitleaks.tgz' | sha256sum -c -
tar -xzf gitleaks.tgz gitleaks
curl --retry 3 -fsSLo trivy.tgz https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz
echo 'c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6  trivy.tgz' | sha256sum -c -
tar -xzf trivy.tgz trivy
echo "$dir" >> "$GITHUB_PATH"
