# Gravitas project website

Published at https://jeethsuresh.github.io/iam-server/ with GitHub Pages. The site is a static documentation surface, separate from the application runtime.

Edit `project.json` and `gravitas.css`, then run:

```sh
python3 website/build.py
python3 website/build.py --check
```

The check verifies generated output, local assets, navigation anchors, source evidence paths and any documented protocol snapshot. `integration.json` is public documentation metadata, not a live PCR registration. Update it alongside integration changes. Protocol providers and consumers must remain distinct. Publish new versions of immutable protocol contracts rather than editing 1.0.0.

Pages uses the GitHub Actions source. Main-branch pushes affecting this directory publish automatically after the site check. Pull requests run validation without deploying. GitHub Releases remains the download destination; the Bazaar button opens an exact catalog listing only when one is configured.
