# drgate Pro add-on (sealed)

This branch holds only the sealed build of drgate's Pro add-on: the parts that come with the Pro and Team plans.
You don't install these files by hand. `drgate license activate` (or `refresh`) asks the licence server for them. The
server opens them only for a valid Pro or Team licence or a free trial, and drgate checks every file before installing
it. Without the server's key, which exists only inside the licence server, the files can't be opened.

- `drgate-pro.json`: the build's manifest (version, size, and the SHA-256 of the archive and of every file in it)
- `drgate-pro.enc`: the sealed archive

Plans and the 7-day free trial: https://deferred-reality.pages.dev/#plans

The product: https://github.com/dennisgbay22-rgb/deferred-reality

Dennis Norman Brown
