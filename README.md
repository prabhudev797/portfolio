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

## Take a post or photo down

Delete the post's folder in `content/blog/` (or set `draft: true`, or remove one photo from the text), then build, commit
and push. The host keeps serving deleted files, so the build overwrites the old page with "Page not found", the photos with
an empty image, and a deleted source file with a stub. Keep those files and `tools/generated.json`.

To publish that post again, replace the stub and put the photos back (originals in `photos/`, or the old files from git).

**The git history of this public repository still has everything that was ever pushed.**
