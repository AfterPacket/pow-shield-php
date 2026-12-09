# PoW gateway images

The challenge page shows two pictures.  By default both are **hot-linked**, so a fresh install needs no local files:

| Setting | Default | What it is |
|---------|---------|------------|
| `AB_MEME_SRC` | `https://raw.githubusercontent.com/AfterPacket/pow-shield-php/main/assets/img/clank.jpg` | `clank.jpg` in this directory, as served by GitHub from the `main` branch |
| `AB_FOOTER_GIF` | `https://lassiter.eu/assets/img/5465.gif` | the footer credit GIF (shown at 20 px) |

Hot-linking means the visitor's browser asks GitHub / the author's server for the picture (IP and User-Agent are visible to them; no Referer is sent).
To keep the page fully first-party:

- copy `clank.jpg` to `/assets/img/clank.jpg` in your webroot and set `AB_MEME_SRC=/assets/img/clank.jpg`
- hide the footer GIF with `AB_FOOTER_GIF=none`, or point it at a file of your own (`ahah.gif` in this directory is the old default)

Notes: the footer GIF's host has Cloudflare Hotlink Protection: a request with a foreign Referer gets error 1011, a request without one is served.  The page sends no Referer
(`Referrer-Policy: no-referrer`, `referrerpolicy="no-referrer"` on the image) - keep it that way when you restyle the template.  A same-origin path needs nothing else; an `https://` URL is added (its origin only) to the page's CSP `img-src`; `http://` URLs are refused.
`clank.jpg` is a WebP image that historically kept the `.jpg` name (every browser decodes images by content); it keeps its name so the GitHub URL above stays valid.
