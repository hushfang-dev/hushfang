# Building hushfang.dev

GitHub Pages serves the static site produced by the Hushfang website workflow. The publishing branch is `main`. Each build measures that checkout with the seven Hushbench configurations, runs the offline HTTPX example, and renders the Markdown guides. The Pages build renders the measured JSON with the same renderer used for standalone reports. Each report links to the measured commit and raw JSON. The PyPI package follows its own release workflow.

To preview the site from the repository root:

```sh
task bench:runtimes
task bench:runtimes -- --corpus benchmark/supplemental-http --output hushbench-report/runtimes/http
task bench:runtimes -- --corpus benchmark/supplemental-precision --output hushbench-report/runtimes/precision
uv run --with-editable . --script examples/httpx_failure.py > hushbench-report/httpx.log
uv run --no-project --script website/build.py --reports hushbench-report/runtimes --httpx-log hushbench-report/httpx.log --output hushbench-report/site --revision "$(git rev-parse HEAD)"
python -m http.server --bind 127.0.0.1 --directory hushbench-report/site 8000
```

Open http://127.0.0.1:8000. The same output can be served from the domain root or a GitHub project subdirectory.


## Hushbench navigation and identity

The shared header keeps the Hushfang home link and the same destinations on guides and reports. The Hushbench snake on the right of the report title links to the benchmark index. Breadcrumbs link to parent pages and documentation sections. The header theme button follows the system preference until a reader chooses a theme for this browser. The snake swallows a credential, and seven peaks along its back form a chart. The favicon uses the head from the same artwork. Report section links sit below the title. Standalone HTML embeds both marks and links back to the public site.

The website and reports use IBM Plex Sans for text and navigation, IBM Plex Mono for code and measurements, and Georgia for display headings. The site serves the Latin WOFF2 files locally. Downloadable HTML reports embed the same fonts and their license for offline use. The regular and semibold faces come from Fontsource packages `@fontsource/ibm-plex-sans` 5.3.1 and `@fontsource/ibm-plex-mono` 5.3.2. [IBM Plex license](../benchmark/hushbench/fonts/OFL.txt)
