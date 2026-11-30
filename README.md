# prabhudev797.in

A static site. The host publishes this folder as it is, so the built pages are committed.

## Write a post

```sh
cd tools
npm ci                              # first time only, needs Node 20.9+
npm run new -- "My first trek"      # creates content/blog/my-first-trek/index.md
npm run build                       # writes the pages
npm run serve                       # preview on http://localhost:8080
```

1. Write in `index.md` (Markdown). Remove `draft: true` when it is ready.
2. Put photos (JPG, PNG, WebP) in the post's `photos/` folder and use them on a line of their own:
   `![What the photo shows](photos/top.jpg "Optional caption")`. `cover: photos/top.jpg` in the header sets the card
   and the link preview.
3. Build, check the preview, commit and push.

The build makes the post page, the blog list (12 per page), tags, archive, search, RSS, sitemap and the home page cards.

**Privacy.** This repository is public, so a pushed `draft: true` post can be read on GitHub. Start private posts with
`npm run new -- --private "Title"`: they go to `content/drafts/`, which git ignores. Move the folder to `content/blog/`
to publish. Original photos are ignored too; the published copies are resized and have no GPS data. Keep your own backup
of drafts and originals.

## Where things are

| Path | What |
| --- | --- |
| `content/blog/` | Posts |
| `src/` | Home page content, CSS and JS |
| `tools/` | Build, tests, templates |
| `ambeee/` | Separate app, not part of the build |

The confession pages are offline. Their code is on the `archive/confession` branch.
The host keeps serving deleted files, so the build writes a "Page not found" page at both addresses. To take any page
down, overwrite it in the same way (see the end of `tools/build.mjs`); deleting it is not enough.

Do not edit `index.html`, `404.html`, `sitemap.xml`, `styles.min.css`, `script.min.js` or the pages in `blog/`: the build
writes them again. Run `npm test` in `tools/` for the tests.
